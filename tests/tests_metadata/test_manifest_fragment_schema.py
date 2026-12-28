"""Tests for the manifest fragment JSON schema used by the fragment generator.

The generator copies the manifest keys it does not handle explicitly into the
fragment, and warns about every fragment key the schema does not declare. These
tests check that `error_observability` is declared, required and validated.
"""

import json
from pathlib import Path

import jsonschema
import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = (
    REPOSITORY_ROOT
    / "shared"
    / "tools"
    / "composer"
    / "generate_manifest_fragment"
    / "connector_manifest_schema.json"
)


def load_schema() -> dict:
    """Load the manifest fragment JSON schema."""
    with open(SCHEMA_PATH, encoding="utf-8") as schema_file:
        return json.load(schema_file)


def build_valid_fragment() -> dict:
    """Return the smallest fragment that satisfies the schema."""
    return {
        "id": "template-7.260601.0",
        "title": "Template",
        "slug": "template",
        "description": "Template description",
        "short_description": "Template short description",
        "logo": "data:image/png;base64,AAAA",
        "use_cases": ["Adversary & Campaign Insights"],
        "solution_categories": ["Threat Intelligence Feed"],
        "license_type": "Free",
        "contact": "",
        "verified": False,
        "last_verified_date": None,
        "subscription_link": None,
        "source_code": "https://github.com/OpenCTI-Platform/connectors/tree/master/external-import/template",
        "manager_supported": False,
        "error_observability": False,
        "min_version": "7.260507.0",
        "version": "7.260601.0",
        "image_name": "opencti/connector-template",
        "image_type": "EXTERNAL_IMPORT",
        "platform": "OpenCTI",
        "integration_type": "connector",
        "additional_properties": {
            "playbook_supported": False,
            "max_confidence_level": 50,
        },
        "config_schema": {},
    }


def test_fragment_schema_rejects_a_fragment_without_error_observability():
    # Given a valid fragment from which the flag is removed
    fragment = build_valid_fragment()
    del fragment["error_observability"]

    # When validating it against the schema
    # Then the fragment is rejected (the key is required)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=fragment, schema=load_schema())


@pytest.mark.parametrize("value", [True, False])
def test_fragment_schema_accepts_a_boolean_error_observability(value):
    # Given a valid fragment with a boolean flag
    fragment = build_valid_fragment() | {"error_observability": value}

    # When validating it against the schema
    jsonschema.validate(instance=fragment, schema=load_schema())

    # Then no error is raised


@pytest.mark.parametrize("value", ["true", "yes", 1, None])
def test_fragment_schema_rejects_a_non_boolean_error_observability(value):
    # Given a valid fragment whose flag is not a boolean
    fragment = build_valid_fragment() | {"error_observability": value}

    # When validating it against the schema
    # Then the fragment is rejected
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=fragment, schema=load_schema())


def test_fragment_schema_declares_error_observability():
    # Given a fragment carrying the flag, as the generator copies it from the manifest
    fragment = build_valid_fragment() | {"error_observability": True}

    # When listing the fragment keys the schema does not declare
    # (what `warn_unchecked_keys` warns about)
    undeclared_keys = set(fragment) - set(load_schema()["properties"])

    # Then the flag is not one of them
    assert "error_observability" not in undeclared_keys
