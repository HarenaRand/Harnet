import threading
import time
from datetime import UTC, datetime

import pytest

from harnet.core.capture import CapturedFrame, CaptureStats
from harnet.core.collector import Collector
from harnet.core.models import ObservationTime


class FakeSource:
    def __init__(self, count=0, *, fail=False, idle=False):
        self.count = count
        self.fail = fail
        self.idle = idle
        self.closed = threading.Event()

    def read(self, timeout):
        if self.fail:
            raise OSError("interface disappeared")
        if self.idle:
            self.closed.wait(timeout)
            return None
        if self.count == 0:
            raise EOFError
        self.count -= 1
        return CapturedFrame(
            "test0", 1, ObservationTime(datetime.now(UTC), time.monotonic_ns()), 100, 64, bytes(64)
        )

    def stats(self):
        return CaptureStats(100, 7, 2)

    def close(self):
        self.closed.set()


def test_slow_consumer_drops_without_blocking_and_keeps_loss_counters_separate():
    source = FakeSource(100)
    collector = Collector(source, queue_size=2).start()
    assert source.closed.wait(1)
    stats = collector.stats()
    assert stats.captured == 100
    assert stats.queue_dropped == 98
    assert stats.capture.dropped == 7
    assert collector.read(0) is not None
    assert collector.read(0) is not None
    with pytest.raises(EOFError):
        collector.read(0)
    collector.close()
    collector.close()


def test_idle_worker_stops_without_packets():
    source = FakeSource(idle=True)
    collector = Collector(source).start()
    assert collector.read(0.01) is None
    collector.close()
    assert source.closed.is_set()
    with pytest.raises(RuntimeError, match="not running"):
        collector.read(0)
    with pytest.raises(RuntimeError, match="restarted"):
        collector.start()


def test_worker_failure_reaches_consumer_and_resources_close():
    source = FakeSource(fail=True)
    collector = Collector(source).start()
    assert source.closed.wait(1)
    with pytest.raises(RuntimeError, match="worker failed") as caught:
        collector.read(1)
    assert isinstance(caught.value.__cause__, OSError)
    with pytest.raises(RuntimeError, match="worker failed"):
        collector.close()
    collector.close()


def test_close_before_start_releases_source():
    source = FakeSource()
    collector = Collector(source)
    collector.close()
    assert source.closed.is_set()


def test_shutdown_reports_frames_discarded_from_queue():
    source = FakeSource(3)
    collector = Collector(source).start()
    assert source.closed.wait(1)
    assert collector.read(0) is not None
    collector.close()
    assert collector.stats().shutdown_discarded == 2
    assert collector.stats().queue_dropped == 0


def test_reject_unbounded_queue():
    with pytest.raises(ValueError):
        Collector(FakeSource(), queue_size=0)
