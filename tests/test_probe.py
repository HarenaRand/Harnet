import json
import signal
from datetime import UTC, datetime

import pytest

from harnet.cli import probe
from harnet.core.capture import CapturedFrame, CaptureStats
from harnet.core.collector import CollectorStats
from harnet.core.decoder import InterfaceState
from harnet.core.models import ObservationTime
from harnet.platform.linux.pcap import CapturePermissionError


@pytest.fixture(autouse=True)
def no_system_interface_reads(monkeypatch):
    class Tracker:
        failures = 0

        def __init__(self, interface):
            self.interface = interface

        def refresh(self):
            pass

        def state_at(self, when):
            return InterfaceState(self.interface, available=False)

    monkeypatch.setattr(probe, "InterfaceTracker", Tracker)


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_signal_stops_probe_closes_source_and_restores_handlers(monkeypatch, capsys, signum):
    handlers = {}
    original = {signal.SIGINT: object(), signal.SIGTERM: object()}

    def install(sig, handler):
        previous = handlers.get(sig, original[sig])
        handlers[sig] = handler
        return previous

    class Source:
        link_type = 1
        closed = False

        def read(self, timeout):
            handlers[signum](signum, None)
            return None

        def stats(self):
            return CaptureStats(0, 0, 0)

        def close(self):
            self.closed = True

    source = Source()
    monkeypatch.setattr(probe.signal, "signal", install)
    monkeypatch.setattr(probe.PcapSource, "live", lambda config: source)
    assert probe.run_probe("test0", 30, 256, 2) == 0
    assert source.closed
    assert handlers == original
    summary = json.loads(capsys.readouterr().out)
    assert summary["captured"] == 0
    assert summary["capture"]["dropped"] == 0
    assert summary["ip_accounting"]["frames"] == summary["consumed_frames"] == 0


def test_startup_failure_restores_signal_handlers(monkeypatch):
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def fail(config):
        raise CapturePermissionError("no privileges")

    monkeypatch.setattr(probe.PcapSource, "live", fail)
    with pytest.raises(CapturePermissionError):
        probe.run_probe("test0", 1, 256, 2)
    assert {sig: signal.getsignal(sig) for sig in before} == before


def test_probe_counts_each_consumed_frame_once(monkeypatch, capsys):
    data = bytes.fromhex(
        "450000280001000040060000c0000201c6336402303901bb00000000000000005010000000000000"
    )
    raw = CapturedFrame("test0", 101, ObservationTime(datetime.now(UTC), 100), 40, 40, data)

    class Source:
        link_type = 101
        closed = False

        def close(self):
            self.closed = True

    class Consumer:
        def __init__(self, source, **kwargs):
            self.source = source

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.source.close()

        def read(self, timeout):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            return raw

        def stats(self):
            return CollectorStats(1, 0, 0, CaptureStats(1, 0, 0))

    source = Source()
    monkeypatch.setattr(probe.PcapSource, "live", lambda config: source)
    monkeypatch.setattr(probe, "Collector", Consumer)
    assert probe.run_probe("test0", 30, 256, 2) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["consumed_frames"] == summary["ip_accounting"]["frames"] == 1
    assert summary["ip_accounting"]["direction_unknown_bytes"] == 40
    assert summary["ip_accounting"]["reasons"] == {"interface_unavailable": 1}
    assert source.closed
