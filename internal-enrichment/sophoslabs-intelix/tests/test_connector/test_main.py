"""The entry point must never print secrets when the configuration is invalid."""

import os
import subprocess
import sys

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
