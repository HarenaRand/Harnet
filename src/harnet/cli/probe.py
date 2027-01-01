"""Bounded capture smoke test: print aggregate diagnostics only, never frame bytes."""

import json
import signal
import threading
import time
from dataclasses import asdict

from harnet.core.collector import Collector
from harnet.platform.linux.pcap import CaptureConfig, PcapSource


def run_probe(interface: str, duration: float, snaplen: int, queue_size: int) -> int:
    stop = threading.Event()
    previous = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous[signum] = signal.signal(signum, lambda *_: stop.set())
    consumed = truncated = 0
    try:
        source = PcapSource.live(CaptureConfig(interface, snaplen=snaplen))
        with Collector(source, queue_size=queue_size) as collector:
            deadline = time.monotonic() + duration
            while not stop.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                frame = collector.read(min(0.1, remaining))
                if frame is not None:
                    consumed += 1
                    truncated += int(frame.truncated)
        print(
            json.dumps(
                {
                    "interface": interface,
                    "link_type": source.link_type,
                    "snaplen": snaplen,
                    "consumed_frames": consumed,
                    "truncated_frames": truncated,
                    **asdict(collector.stats()),
                }
            )
        )
        return 0
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
