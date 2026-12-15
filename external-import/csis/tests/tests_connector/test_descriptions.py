import pytest
from connector.descriptions import merge_section, strip_section


@pytest.mark.parametrize("stored", [None, "", "### CSIS\n\nOld text."])
def test_merge_section_alone(stored) -> None:
    assert merge_section(stored, "New text.") == "### CSIS\n\nNew text."


def test_merge_section_keeps_other_text_and_moves_section_last() -> None:
    stored = "Analyst note.\n\n### CSIS\n\nOld text.\n\n### ThreatFox\n\nTraffic seen on port 443"

    assert merge_section(stored, "New text.") == (
        "Analyst note.\n\n### ThreatFox\n\nTraffic seen on port 443"
        "\n\n### CSIS\n\nNew text."
    )


def test_strip_section_without_section_returns_stored_text() -> None:
    assert strip_section("  Analyst note.\n\n**Bold**\n") == "Analyst note.\n\n**Bold**"
