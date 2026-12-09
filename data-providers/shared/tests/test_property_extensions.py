"""Each property extension: valid on its object, and its schema enforced."""

import base64
from typing import Any

import pytest
from stix2 import Bundle
from stix2.exceptions import STIXError
from stix2.v21 import (
    ExternalReference,
    File,
    Identity,
    Indicator,
    IPv4Address,
    Report,
    Vulnerability,
)

from shared.stix_compliance import compliance_errors
from shared.stix_extensions import (
    ALIASES,
    ATTACHED_CONTENT,
    FILE_NAMES,
    INDICATOR_DETECTION,
    OBSERVABLE_COMMON,
    ORGANIZATION_PROFILE,
    PROPERTY_EXTENSIONS,
    SCORE,
    VULNERABILITY_ASSESSMENT,
    AttachedFile,
    SharedExtension,
    bundle_header,
)

PATTERN = {"pattern": "[ipv4-addr:value = '198.51.100.1']", "pattern_type": "stix"}


def _ext(extension: SharedExtension, **values: Any) -> dict[str, Any]:
    return {extension.id: {"extension_type": "property-extension", **values}}


# One valid object per extension: (extension, factory building the object
# from the extension's values, valid values).
CASES: list[tuple[SharedExtension, Any, dict[str, Any]]] = [
    (
        OBSERVABLE_COMMON,
        lambda ext: IPv4Address(value="198.51.100.1", extensions=ext),
        {
            "description": "C2 server",
            "labels": ["c2"],
            "external_references": [
                ExternalReference(source_name="vendor", url="https://example.org/1")
            ],
        },
    ),
    (SCORE, lambda ext: Indicator(**PATTERN, extensions=ext), {"score": 80}),
    (
        INDICATOR_DETECTION,
        lambda ext: Indicator(**PATTERN, extensions=ext),
        {"main_observable_type": "ipv4-addr", "detection": True},
    ),
    (
        VULNERABILITY_ASSESSMENT,
        lambda ext: Vulnerability(name="CVE-2024-0001", extensions=ext),
        {
            "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_v3_base_score": 9.8,
            "cvss_v3_base_severity": "CRITICAL",
            "cvss_v2_base_score": 7.5,
            "cvss_v4_base_score": 9.3,
            "epss_score": 0.97,
            "epss_percentile": 0.99,
            "known_exploited": True,
            "cwe": ["CWE-79"],
            "ssvc_exploitation": "active",
            "affected_products": ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"],
        },
    ),
    (
        ALIASES,
        lambda ext: Identity(name="ACME", identity_class="organization", extensions=ext),
        {"aliases": ["Acme Corp"]},
    ),
    (
        ORGANIZATION_PROFILE,
        lambda ext: Identity(name="ACME", identity_class="organization", extensions=ext),
        {"organization_type": "vendor", "reliability": "B"},
    ),
    (
        FILE_NAMES,
        lambda ext: File(name="a.exe", extensions=ext),
        {"additional_names": ["b.exe"]},
    ),
    (
        ATTACHED_CONTENT,
        lambda ext: Report(
            name="Report",
            published="2024-01-01T00:00:00Z",
            object_refs=["identity--1aa56ba5-6f6f-41a4-a2af-ba4219bb5cbf"],
            extensions=ext,
        ),
        {
            "content": "<p>Body</p>",
            "content_mime_type": "text/html",
            "files": [
                AttachedFile(
                    name="report.pdf",
                    mime_type="application/pdf",
                    data=base64.b64encode(b"%PDF").decode(),
                )
            ],
        },
    ),
]
IDS = [extension.name for extension, _, _ in CASES]


def test_every_property_extension_has_a_case() -> None:
    assert sorted(IDS) == sorted(extension.name for extension in PROPERTY_EXTENSIONS)


@pytest.mark.parametrize(("extension", "build", "values"), CASES, ids=IDS)
def test_object_carrying_the_extension_is_compliant(
    extension: SharedExtension, build: Any, values: dict[str, Any]
) -> None:
    stix_object = build(_ext(extension, **values))
    bundle = Bundle(objects=[*bundle_header([extension]), stix_object])

    assert compliance_errors(bundle) == []


@pytest.mark.parametrize(("extension", "build", "values"), CASES, ids=IDS)
def test_property_outside_the_schema_is_refused(
    extension: SharedExtension, build: Any, values: dict[str, Any]
) -> None:
    with pytest.raises(STIXError):
        build(_ext(extension, **values, not_in_schema="x"))


@pytest.mark.parametrize(
    ("extension", "build", "values"),
    [
        (SCORE, CASES[1][1], {"score": 101}),
        (VULNERABILITY_ASSESSMENT, CASES[3][1], {"cvss_v3_base_score": 11.0}),
        (VULNERABILITY_ASSESSMENT, CASES[3][1], {"epss_score": 2.0}),
        (ALIASES, CASES[4][1], {}),
    ],
    ids=["score-above-100", "cvss-above-10", "epss-above-1", "aliases-missing"],
)
def test_invalid_value_is_refused(
    extension: SharedExtension, build: Any, values: dict[str, Any]
) -> None:
    with pytest.raises(STIXError):
        build(_ext(extension, **values))


def test_extension_names_carry_no_opencti_vocabulary() -> None:
    for extension in PROPERTY_EXTENSIONS:
        names = [extension.name, *(name for name, _ in extension.properties)]
        assert not [name for name in names if "opencti" in name or name.startswith("x_")]
