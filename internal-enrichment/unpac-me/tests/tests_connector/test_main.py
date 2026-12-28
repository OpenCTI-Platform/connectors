"""The entry point must never print secrets when the configuration is invalid."""

import os
import subprocess
import sys

SRC = os.path.join(os.path.dirname(__file__), "..", "..", "src")


def test_invalid_config_does_not_leak_token():
    # OPENCTI_URL is missing: pydantic's error would embed the raw token.
    result = subprocess.run(
        [sys.executable, "main.py"],
        cwd=SRC,
        env={
            "PATH": os.environ.get("PATH", ""),
            "OPENCTI_TOKEN": "super-secret-token",
            "CONNECTOR_ID": "abc",
            "UNPAC_ME_API_KEY": "super-secret-key",
        },
        capture_output=True,
        text=True,
        timeout=60,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "opencti.url" in output
    assert "super-secret-token" not in output
    assert "super-secret-key" not in output
