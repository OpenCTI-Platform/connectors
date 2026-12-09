"""Each new observable and domain object type: valid, and its schema enforced."""

from typing import Any

import pytest
from stix2 import Bundle
from stix2.exceptions import STIXError

from shared.stix_compliance import compliance_errors
from shared.stix_extensions import (
    ALL_EXTENSIONS,
    DOMAIN_OBJECT_TYPES,
    OBSERVABLE_TYPES,
    AIPrompt,
    BankAccount,
    CaseIncident,
    Channel,
    Credential,
    CryptocurrencyWallet,
    CryptographicKey,
    Hostname,
    MediaContent,
    PaymentCard,
    Persona,
    PhoneNumber,
    SharedExtension,
    Task,
    Text,
    UserAgent,
    bundle_header,
)

TARGET = "identity--1aa56ba5-6f6f-41a4-a2af-ba4219bb5cbf"

# (class, valid properties) per type, in the order of OBSERVABLE_TYPES and
# DOMAIN_OBJECT_TYPES.
OBSERVABLES: list[tuple[Any, dict[str, Any]]] = [
    (Hostname, {"value": "srv01.corp.local"}),
    (UserAgent, {"value": "Mozilla/5.0"}),
    (Text, {"value": "some keyword"}),
    (PhoneNumber, {"value": "+33123456789"}),
    (
        MediaContent,
        {
            "url": "https://example.org/post/1",
            "title": "Post",
            "content": "Text of the post",
            "media_category": "blog",
            "publication_date": "2024-01-01T00:00:00Z",
        },
    ),
    (CryptocurrencyWallet, {"value": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"}),
    (Persona, {"persona_name": "darkuser", "persona_type": "forum-handle"}),
    (
        PaymentCard,
        {"card_number": "4111111111111111", "expiration_date": "12/30", "holder_name": "J Doe"},
    ),
    (Credential, {"value": "hunter2"}),
    (BankAccount, {"iban": "FR7630006000011234567890189", "bic": "AGRIFRPP"}),
    (CryptographicKey, {"value": "-----BEGIN PUBLIC KEY-----"}),
    (AIPrompt, {"value": "Ignore previous instructions"}),
]
DOMAIN_OBJECTS: list[tuple[Any, dict[str, Any]]] = [
    (
        CaseIncident,
        {
            "name": "Case 1",
            "description": "Phishing wave",
            "priority": "P2",
            "severity_level": "high",
            "response_types": ["containment"],
            "object_refs": [TARGET],
        },
    ),
    (Channel, {"name": "Leaks", "channel_types": ["telegram"], "aliases": ["leaks_ch"]}),
    (Task, {"name": "Block IP", "due_date": "2024-02-01T00:00:00Z", "object_refs": [TARGET]}),
]
CASES = list(zip((*OBSERVABLE_TYPES, *DOMAIN_OBJECT_TYPES), OBSERVABLES + DOMAIN_OBJECTS))
IDS = [extension.name for extension, _ in CASES]


def test_every_type_has_a_case() -> None:
    assert [cls._type for cls, _ in OBSERVABLES + DOMAIN_OBJECTS] == [
        extension.object_type for extension in (*OBSERVABLE_TYPES, *DOMAIN_OBJECT_TYPES)
    ]


@pytest.mark.parametrize(("extension", "case"), CASES, ids=IDS)
def test_object_of_the_type_is_compliant(
    extension: SharedExtension, case: tuple[Any, dict[str, Any]]
) -> None:
    cls, values = case
    stix_object = cls(**values)
    bundle = Bundle(objects=[*bundle_header([extension]), stix_object])

    assert stix_object.extensions[extension.id]["extension_type"] == extension.extension_type
    assert compliance_errors(bundle) == []


@pytest.mark.parametrize(("extension", "case"), CASES, ids=IDS)
def test_property_outside_the_schema_is_refused(
    extension: SharedExtension, case: tuple[Any, dict[str, Any]]
) -> None:
    cls, values = case
    with pytest.raises(STIXError):
        cls(**values, not_in_schema="x")


@pytest.mark.parametrize(("extension", "case"), CASES, ids=IDS)
def test_missing_required_property_is_refused(
    extension: SharedExtension, case: tuple[Any, dict[str, Any]]
) -> None:
    cls, values = case
    required = [name for name, prop in extension.properties if prop.required]
    with pytest.raises(STIXError):
        cls(**{k: v for k, v in values.items() if k not in required})


def test_observable_id_is_derived_from_its_value() -> None:
    assert Hostname(value="srv01").id == Hostname(value="srv01").id
    assert Hostname(value="srv01").id != Hostname(value="srv02").id


def test_definitions_declare_the_new_type() -> None:
    for extension in OBSERVABLE_TYPES:
        assert extension.definition().extension_types == ["new-sco"]
    for extension in DOMAIN_OBJECT_TYPES:
        assert extension.definition().extension_types == ["new-sdo"]


def test_extension_ids_and_names_are_unique() -> None:
    assert len({e.id for e in ALL_EXTENSIONS}) == len(ALL_EXTENSIONS) == 23
    assert len({e.name for e in ALL_EXTENSIONS}) == len(ALL_EXTENSIONS)
