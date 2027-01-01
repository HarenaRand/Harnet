import pytest

from harnet.cli.main import main


def test_default_cli_explains_current_scope(capsys):
    assert main([]) == 0
    assert "pas encore implémentée" in capsys.readouterr().out


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == "harnet 0.1.0"
