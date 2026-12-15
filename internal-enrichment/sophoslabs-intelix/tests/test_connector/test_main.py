"""The entry point must never print secrets when the configuration is invalid."""

import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import main
import pytest

SRC = os.path.join(os.path.dirname(__file__), "..", "..", "src")


def test_invalid_config_does_not_leak_client_secret():
    # INTELIX_CLIENT_ID is missing: pydantic's error would embed the raw secret.
    result = subprocess.run(
        [sys.executable, "main.py"],
        cwd=SRC,
        env={
            "PATH": os.environ.get("PATH", ""),
            "OPENCTI_URL": "http://localhost:8080",
            "OPENCTI_TOKEN": "super-secret-token",
            "CONNECTOR_ID": "abc",
            "INTELIX_CLIENT_SECRET": "super-secret-client-secret",
        },
        capture_output=True,
        text=True,
        timeout=60,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "intelix.client_id" in output
    assert "super-secret-token" not in output
    assert "super-secret-client-secret" not in output


def test_main_reports_config_errors_without_secrets(monkeypatch, capsys):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "super-secret-token")
    monkeypatch.setenv("CONNECTOR_ID", "abc")
    monkeypatch.setenv("INTELIX_CLIENT_SECRET", "super-secret-client-secret")
    monkeypatch.delenv("INTELIX_CLIENT_ID", raising=False)

    with pytest.raises(SystemExit) as exc_info:
        main.main()

    output = capsys.readouterr()
    output = output.out + output.err
    assert exc_info.value.code == 1
    assert "intelix.client_id" in output
    assert "super-secret-token" not in output
    assert "super-secret-client-secret" not in output


def test_main_builds_and_starts_the_connector():
    settings = MagicMock()
    with (
        patch("main.ConnectorSettings", return_value=settings),
        patch("main.OpenCTIConnectorHelper") as helper_cls,
        patch("main.ConnectorStart") as connector_cls,
    ):
        main.main()

    helper_cls.assert_called_once_with(config=settings.to_helper_config())
    connector_cls.assert_called_once_with(
        settings=settings, helper=helper_cls.return_value
    )
    connector_cls.return_value.start.assert_called_once_with()


def test_main_exits_with_error_on_unexpected_failure(capsys):
    with (
        patch("main.ConnectorSettings", return_value=MagicMock()),
        patch("main.OpenCTIConnectorHelper"),
        patch("main.ConnectorStart", side_effect=ValueError("boom")),
    ):
        with pytest.raises(SystemExit) as exc_info:
            main.main()

    assert exc_info.value.code == 1
    assert "boom" in capsys.readouterr().err
