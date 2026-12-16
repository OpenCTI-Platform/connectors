"""Tests for actor records that do not carry every description field."""

import json
from pathlib import Path
from typing import Any

import pytest
from crowdstrike_feeds_connector.actor.builder import ActorBundleBuilder
from stix2 import TLP_AMBER, Identity, IntrusionSet, MarkingDefinition

# =====================
# Fixtures
# =====================


@pytest.fixture
def fake_actor_data() -> dict:
    """Load fake actor data from JSON file."""
    faker_dir = Path(__file__).parent.parent / "faker"
    with open(faker_dir / "api_actor.json", "r") as f:
        data = json.load(f)
        return data["body"]["resources"][0]


@pytest.fixture
def author_identity() -> Identity:
    """Fixture for author identity."""
    return Identity(  # pylint: disable=W9101 # it's a test no real ingest
        name="CrowdStrike",
        identity_class="organization",
    )


@pytest.fixture
def tlp_marking() -> MarkingDefinition:
    """Fixture for TLP marking."""
    return TLP_AMBER


# =====================
# Helper
# =====================


def _build_intrusion_set(
    actor_data: dict[str, Any],
    author: Identity,
    tlp_marking: MarkingDefinition,
) -> IntrusionSet:
    """Build a single IntrusionSet via ActorBundleBuilder and return it."""
    builder = ActorBundleBuilder(
        actor=actor_data,
        author=author,
        source_name="CrowdStrike",
        object_markings=[tlp_marking],
        confidence_level=75,
    )
    bundle = builder.build()
    intrusion_sets = [obj for obj in bundle.objects if isinstance(obj, IntrusionSet)]
    assert len(intrusion_sets) == 1, "Expected exactly one IntrusionSet in bundle"
    return intrusion_sets[0]


# =====================
# ActorBundleBuilder tests
# =====================


def test_actor_builder_falls_back_when_rich_text_description_is_absent(
    fake_actor_data: dict,
    author_identity: Identity,
    tlp_marking: MarkingDefinition,
) -> None:
    """
    Feature: Actor Import Resilience
      As a Threat Intel Analyst
      I want actors to import when the API omits a description field
      So that one incomplete record does not stop the whole actor import

    Scenario: The actor record has no rich_text_description key
    """
    actor = dict(fake_actor_data)
    actor["description"] = None
    del actor["rich_text_description"]

    intrusion_set = _build_intrusion_set(actor, author_identity, tlp_marking)

    assert intrusion_set.description == fake_actor_data["short_description"]


def test_actor_builder_imports_actor_without_any_description(
    fake_actor_data: dict,
    author_identity: Identity,
    tlp_marking: MarkingDefinition,
) -> None:
    """
    Feature: Actor Import Resilience
      As a Threat Intel Analyst
      I want an actor with no description at all to still be imported
      So that I keep the actor and its relationships in the platform

    Scenario: The actor record has none of the three description keys
    """
    actor = dict(fake_actor_data)
    for key in ("description", "rich_text_description", "short_description"):
        del actor[key]

    intrusion_set = _build_intrusion_set(actor, author_identity, tlp_marking)

    assert intrusion_set.name == fake_actor_data["name"]
    assert "description" not in intrusion_set
