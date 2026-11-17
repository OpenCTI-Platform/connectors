"""Helpers shared by the connector-flags tests."""

import json
from pathlib import Path

MANIFEST_RELATIVE_PATH = Path("__metadata__") / "connector_manifest.json"


def manifest_text(flag: str = "manager_supported", value: str = "false") -> str:
    """A realistic manifest (indent=2, no trailing newline) with one flag value."""
    return json.dumps(
        {
            "title": "Test",
            "slug": "test",
            "verified": False,
            flag: json.loads(value),
            "container_type": "EXTERNAL_IMPORT",
        },
        indent=2,
    )
