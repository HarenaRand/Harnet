import pytest

from harnet.cli.main import main


def test_default_cli_explains_current_scope(capsys):
    assert main([]) == 0
    assert "not implemented yet" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == "harnet 0.1.0"


@pytest.mark.parametrize("duration", ["0", "-1", "nan", "inf", "3601"])
def test_probe_rejects_invalid_duration(duration, capsys):
    with pytest.raises(SystemExit) as result:
        main(["capture-probe", "--interface", "test0", "--duration", duration])
    assert result.value.code == 2
    assert "duration must" in capsys.readouterr().err


def test_probe_reports_capture_failure(monkeypatch, capsys):
    from harnet.cli import probe
    from harnet.platform.linux.pcap import CapturePermissionError

    def fail(*args):
        raise CapturePermissionError("Capture permission denied")

    monkeypatch.setattr(probe, "run_probe", fail)
    with pytest.raises(SystemExit) as result:
        main(["capture-probe", "--interface", "test0"])
    assert result.value.code == 1
    assert "permission denied" in capsys.readouterr().err
