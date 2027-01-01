"""Opt-in smoke test. No traffic is generated and no packets are written to disk."""

import os
import time

import pytest

from harnet.platform.linux.pcap import CaptureConfig, PcapSource


@pytest.mark.live
@pytest.mark.skipif(
    not os.environ.get("HARNET_LIVE_INTERFACE"),
    reason="Set HARNET_LIVE_INTERFACE explicitly and run with capture privileges",
)
def test_live_capture_metadata_statistics_and_bounded_read():
    interface = os.environ["HARNET_LIVE_INTERFACE"]
    with PcapSource.live(CaptureConfig(interface, snaplen=128)) as source:
        start = time.monotonic()
        frame = source.read(0.2)
        assert time.monotonic() - start < 1
        if frame is not None:
            assert frame.captured_length <= 128
            assert frame.original_length >= frame.captured_length
            assert frame.interface == interface
        assert source.stats().received is not None
        assert source.stats().dropped is not None
    assert source.stats().received is not None
    source.close()
