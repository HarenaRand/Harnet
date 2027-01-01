import json
import signal

import pytest

from harnet.cli import probe
from harnet.core.capture import CaptureStats
from harnet.platform.linux.pcap import CapturePermissionError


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


def test_startup_failure_restores_signal_handlers(monkeypatch):
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def fail(config):
        raise CapturePermissionError("no privileges")

    monkeypatch.setattr(probe.PcapSource, "live", fail)
    with pytest.raises(CapturePermissionError):
        probe.run_probe("test0", 1, 256, 2)
    assert {sig: signal.getsignal(sig) for sig in before} == before
