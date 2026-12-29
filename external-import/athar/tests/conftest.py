import io
import os
import sys
import tarfile
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from athar_client import RuleSet  # noqa: E402
from connector import ConnectorSettings  # noqa: E402

FAMILY_ID = "0ce69e91-baee-4475-81ee-4b8eca1a6c3b"
VARIANT_ID = "e16df89b-108c-4364-8b69-d5bc6ef04b5f"
PANEL_ID = "fac9cf6d-d211-424d-a609-156add00174b"


def make_rule(
    rule_id: str = FAMILY_ID,
    title: str = "Console",
    category: str = "offensive-tool",
    status: str = "experimental",
    family: str = "artex",
    confidence: str = "high",
    variant_of: str | None = None,
) -> str:
    related = (
        f"related:\n  - id: {variant_of}\n    type: variant-of\n" if variant_of else ""
    )
    return f"""title: {title}
id: {rule_id}
status: {status}
{related}author: Jane Doe
date: 2026-11-24
references:
  - https://example.com/report
tags:
  - attack.t1588.002
  - attack.command_and_control
target:
  protocol: http
detection:
  selection:
    http.title|contains: '{title}'
  condition: selection
identifies:
  family: {family}
  product: Product of {family}
  category: {category}
confidence: {confidence}
"""


def make_tarball(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, content in files.items():
            data = content.encode()
            member = tarfile.TarInfo(f"Athar-abc/{path}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def make_rule_set(*rules: str) -> RuleSet:
    return RuleSet.from_tarball(
        make_tarball({f"rules/c/r{i}.yml": rule for i, rule in enumerate(rules)})
    )


def make_settings(**athar: Any) -> ConnectorSettings:
    class FakeSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "athar": athar,
                }
            )

    return FakeSettings()


@pytest.fixture
def settings() -> ConnectorSettings:
    return make_settings()
