"""Shared identity, extension definitions and compliance helpers."""

import json

from stix2 import Bundle
from stix2 import properties as p
from stix2.v21 import IntrusionSet

from shared.stix_compliance import compliance_errors, strip_temporary_properties
from shared.stix_extensions import (
    DEFINITIONS_DATE,
    SHARED_IDENTITY,
    ExtensionType,
    SharedExtension,
    bundle_header,
)

SAMPLE = SharedExtension(
    id="extension-definition--00000000-0000-4000-8000-000000000001",
    name="sample",
    description="A sample extension, for the tests.",
    extension_type=ExtensionType.PROPERTY_EXTENSION,
    properties=[
        ("level", p.IntegerProperty(min=0, max=5, required=True)),
        ("tags", p.ListProperty(p.StringProperty)),
        ("ratio", p.FloatProperty(min=0, max=1)),
        ("flag", p.BooleanProperty()),
    ],
)
OTHER = SharedExtension(
    id="extension-definition--00000000-0000-4000-8000-000000000002",
    name="other",
    description="Another sample extension.",
    extension_type=ExtensionType.NEW_SCO,
    properties=[("value", p.StringProperty(required=True))],
    object_type="sample-observable",
)


def test_shared_identity_is_a_fixed_system_identity() -> None:
    assert SHARED_IDENTITY.identity_class == "system"
    assert SHARED_IDENTITY.id == "identity--1aa56ba5-6f6f-41a4-a2af-ba4219bb5cbf"
    assert SHARED_IDENTITY.created == DEFINITIONS_DATE


def test_definition_is_created_by_the_shared_identity() -> None:
    definition = SAMPLE.definition()

    assert definition.id == SAMPLE.id
    assert definition.created_by_ref == SHARED_IDENTITY.id
    assert definition.extension_types == ["property-extension"]
    assert definition.version == "1.0.0"


def test_definition_is_identical_every_time() -> None:
    assert SAMPLE.definition().serialize() == SAMPLE.definition().serialize()


def test_definition_carries_the_json_schema() -> None:
    schema = json.loads(SAMPLE.definition().schema)

    assert schema["required"] == ["level"]
    assert schema["properties"]["level"] == {"type": "integer", "minimum": 0, "maximum": 5}
    assert schema["properties"]["tags"] == {"type": "array", "items": {"type": "string"}}
    assert schema["properties"]["ratio"]["type"] == "number"
    assert schema["properties"]["flag"] == {"type": "boolean"}


def test_definitions_pass_the_validator() -> None:
    bundle = Bundle(objects=bundle_header([SAMPLE, OTHER]))

    assert compliance_errors(bundle) == []


def test_bundle_header_holds_the_identity_then_each_definition_once() -> None:
    header = bundle_header([SAMPLE, OTHER, SAMPLE])

    assert [obj.id for obj in header] == [SHARED_IDENTITY.id, SAMPLE.id, OTHER.id]


def test_bundle_header_is_empty_without_extensions() -> None:
    assert bundle_header([]) == []


def test_strip_temporary_properties_keeps_the_others() -> None:
    payload = {
        "type": "bundle",
        "objects": [{"type": "x", "name": "a", "x_temporary_origins": ["fr"], "x_other": 1}],
    }

    assert strip_temporary_properties(payload)["objects"] == [
        {"type": "x", "name": "a", "x_other": 1}
    ]


def test_temporary_properties_are_ignored_by_the_compliance_check() -> None:
    intrusion_set = IntrusionSet(name="APT", x_temporary_origins=["fr"], allow_custom=True)
    bundle = Bundle(objects=[intrusion_set], allow_custom=True)

    assert compliance_errors(bundle) == []


def test_other_custom_properties_fail_the_compliance_check() -> None:
    intrusion_set = IntrusionSet(name="APT", origins=["fr"], allow_custom=True)
    bundle = Bundle(objects=[intrusion_set], allow_custom=True)

    assert compliance_errors(bundle) != []
