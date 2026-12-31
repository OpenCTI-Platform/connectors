import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from shared.stix_compliance import compliance_errors
from shared.transformer import TransformError
from stix2 import Bundle

from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.provider import Cvelistv5CveDataProvider
from cvelistv5_cve.transform import (
    IdentitiesCreator,
    NotesCreator,
    SoftwareCreator,
    VulnerabilityCreator,
    link_notes_to_vulnerability,
    link_software_to_identity,
    link_software_to_vulnerability,
)

FIXTURES = Path(__file__).parent / "fixtures"
CREATED = datetime(2025, 1, 10, 9, tzinfo=UTC)
MODIFIED = datetime(2025, 2, 1, 10, tzinfo=UTC)
ALL_CREATORS = [VulnerabilityCreator(), IdentitiesCreator(), SoftwareCreator(), NotesCreator()]


def cve(name: str = "full", **cna: Any) -> CveRecord:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text())
    if cna:
        data["containers"] = {**data.get("containers", {}), "cna": {**data["containers"]["cna"], **cna}}
    return CveRecord.model_validate(data)


def with_description(**cna: Any) -> CveRecord:
    """Minimal record with a description, and the given CNA fields."""
    data = json.loads((FIXTURES / "minimal.json").read_text())
    data["cveMetadata"]["datePublished"] = "2025-01-10T09:00:00Z"
    data["containers"] = {"cna": {"descriptions": [{"lang": "en", "value": "A flaw."}], **cna}}
    return CveRecord.model_validate(data)


def run(item: CveRecord) -> Bundle:
    return Cvelistv5CveDataProvider(client=None).transform(item)  # type: ignore[arg-type]


def objects_bundle(item: CveRecord) -> Bundle:
    return Bundle(objects=[obj for creator in ALL_CREATORS for obj in creator.transform(item)])


def of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    return [obj for obj in bundle.get("objects", []) if obj["type"] == stix_type]


def label(obj: Any) -> str:
    if obj["type"] == "software":
        return f"{obj['name']}|{obj['version']}"
    return str(obj["name"])


def links(bundle: Bundle) -> set[tuple[str, str, str | None]]:
    by_id = {obj["id"]: obj for obj in bundle.get("objects", [])}
    return {
        (label(by_id[r["source_ref"]]), label(by_id[r["target_ref"]]), r.get("description"))
        for r in of_type(bundle, "relationship")
    }


# --- vulnerability


def test_vulnerability_properties() -> None:
    (vuln,) = VulnerabilityCreator().transform(cve())
    assert vuln["name"] == "CVE-2025-0001"
    assert vuln["description"] == "A buffer overflow in Widget allows code execution."
    assert vuln["created"] == CREATED
    assert vuln["modified"] == MODIFIED
    assert vuln["labels"] == [
        "CWE-120",
        "Buffer Copy without Checking Size of Input",
        "CWE-787",
        "Out-of-bounds Write",
        "Memory corruption",
    ]


def test_vulnerability_references() -> None:
    (vuln,) = VulnerabilityCreator().transform(cve())
    refs = [(r["source_name"], r.get("url")) for r in vuln["external_references"]]
    assert refs[:3] == [
        ("ACME-2025-01", "https://example.com/advisory"),
        ("patch", "https://example.com/patch"),
        ("https://example.com/blog", "https://example.com/blog"),
    ]


def test_vulnerability_carries_cvss_as_one_external_reference_per_field() -> None:
    (vuln,) = VulnerabilityCreator().transform(cve())
    cvss = {
        r["source_name"]: r["description"]
        for r in vuln["external_references"]
        if r["source_name"].startswith("x_opencti_cvss")
    }
    assert len(cvss) == 11 + 14
    assert cvss["x_opencti_cvss_base_score"] == "9.8"
    assert cvss["x_opencti_cvss_base_severity"] == "CRITICAL"
    assert cvss["x_opencti_cvss_attack_vector"] == "NETWORK"
    assert cvss["x_opencti_cvss_scope"] == "UNCHANGED"
    assert cvss["x_opencti_cvss_confidentiality_impact"] == "HIGH"
    assert cvss["x_opencti_cvss_vector_string"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert cvss["x_opencti_cvss_v4_base_score"] == "9.3"
    assert cvss["x_opencti_cvss_v4_attack_requirements"] == "NONE"
    assert cvss["x_opencti_cvss_v4_confidentiality_impact_v"] == "HIGH"
    assert cvss["x_opencti_cvss_v4_confidentiality_impact_s"] == "NONE"
    assert cvss["x_opencti_cvss_v4_vector_string"].startswith("CVSS:4.0/")
    assert all("external_id" not in r for r in vuln["external_references"][3:])


def test_vendor_type_is_an_external_reference() -> None:
    for identity in IdentitiesCreator().transform(cve()):
        (ref,) = identity["external_references"]
        assert (ref["source_name"], ref["description"]) == ("x_opencti_organization_type", "vendor")


def test_cvss_v3_0_used_when_no_v3_1_and_adp_metrics_as_fallback() -> None:
    v30 = {"cvssV3_0": {"vectorString": "CVSS:3.0/AV:N", "baseScore": 5.0}}
    (vuln,) = VulnerabilityCreator().transform(with_description(metrics=[v30]))
    assert [(r["source_name"], r["description"]) for r in vuln["external_references"]] == [
        ("x_opencti_cvss_base_score", "5.0"),
        ("x_opencti_cvss_vector_string", "CVSS:3.0/AV:N"),
    ]

    (vuln,) = VulnerabilityCreator().transform(cve("full", metrics=[]))
    assert not any(r["source_name"].startswith("x_opencti_cvss") for r in vuln["external_references"])
    adp = CveRecord.model_validate(
        {
            "cveMetadata": {"cveId": "CVE-1", "state": "PUBLISHED", "datePublished": "2025-01-01T00:00:00Z"},
            "containers": {
                "cna": {"descriptions": [{"lang": "en", "value": "x"}]},
                "adp": [{"metrics": [v30]}],
            },
        }
    )
    (vuln,) = VulnerabilityCreator().transform(adp)
    assert [r["source_name"] for r in vuln["external_references"]] == [
        "x_opencti_cvss_base_score",
        "x_opencti_cvss_vector_string",
    ]


def test_description_falls_back_to_the_first_one() -> None:
    (vuln,) = VulnerabilityCreator().transform(
        with_description(descriptions=[{"lang": "de", "value": "Fehler"}, {"lang": "fr", "value": "Erreur"}])
    )
    assert vuln["description"] == "Fehler"


def test_dates_fall_back_on_reserved() -> None:
    item = with_description()
    item.cve_metadata.date_published = datetime(2025, 1, 1, tzinfo=UTC)
    item.cve_metadata.date_reserved = datetime(2025, 1, 2)  # no time zone: UTC
    (vuln,) = VulnerabilityCreator().transform(item)
    assert vuln["created"] == datetime(2025, 1, 1, tzinfo=UTC)
    assert vuln["modified"] == datetime(2025, 1, 2, tzinfo=UTC)


@pytest.mark.parametrize("state", ["REJECTED", "RESERVED"])
def test_skipped_states_build_nothing(state: str) -> None:
    item = cve()
    item.cve_metadata.state = state
    assert run(item).get("objects", []) == []


def test_record_without_description_builds_nothing() -> None:
    assert run(cve(descriptions=[])).get("objects", []) == []


# --- identities


def test_vendors_are_organizations_once_each() -> None:
    identities = IdentitiesCreator().transform(cve())
    assert [(i["name"], i["identity_class"], i["description"]) for i in identities] == [
        ("Acme", "organization", "Software Vendor"),
        ("Unknown", "organization", "Software Vendor"),
    ]
    assert all(i["created"] == CREATED and i["modified"] == MODIFIED for i in identities)


# --- software


def test_software_affected_and_fixed() -> None:
    software = SoftwareCreator().transform(cve())
    assert {(s["name"], s["version"], s["vendor"], s.get("cpe")) for s in software} == {
        ("Widget 1.0", "<1.4", "Acme", None),
        ("Widget 2.0", "2.0", "Acme", None),
        ("Widget 1.4", "1.4", "Acme", None),
        ("Widget 2.3", "2.3", "Acme", None),
        ("Widget 3.0", "3.0", "Acme", None),
        ("Gadget", "5.1-beta1", "Acme", "cpe:2.3:a:acme:gadget:5.1:beta1:*:*:*:*:*:*"),
        ("Gadget", "5.2", "Acme", "cpe:2.3:a:acme:gadget:5.2:*:*:*:*:*:*:*"),
        ("libfoo 0.9", "<=0.9.5", "Unknown", None),
    }


def test_software_present_twice_is_built_once() -> None:
    item = with_description(
        affected=[
            {"vendor": "A", "product": "P", "versions": [{"version": "1", "status": "affected"}]},
            {"vendor": "A", "product": "P", "versions": [{"version": "1", "status": "affected"}]},
        ]
    )
    assert len(SoftwareCreator().transform(item)) == 1
    assert len(IdentitiesCreator().transform(item)) == 1


def test_software_without_version_is_unspecified_and_nameless_product_skipped() -> None:
    item = with_description(
        affected=[
            {"vendor": "A", "product": "P", "versions": [{"status": "affected"}]},
            {"vendor": "B", "versions": [{"version": "1", "status": "affected"}]},
        ]
    )
    (software,) = SoftwareCreator().transform(item)
    assert (software["name"], software["version"]) == ("P", "unspecified")
    assert [i["name"] for i in IdentitiesCreator().transform(item)] == ["A"]


def test_non_release_values_name_no_fix() -> None:
    item = with_description(
        affected=[
            {
                "product": "P",
                "versions": [
                    {"version": "0", "status": "affected", "lessThan": "*"},
                    {"version": "a1b2", "status": "affected", "lessThan": "c3d4", "versionType": "git"},
                    {"version": "unspecified", "status": "unaffected"},
                ],
            }
        ]
    )
    # only the two affected entries: no fixed release (0, *, git commits, unspecified)
    assert [s["version"] for s in SoftwareCreator().transform(item)] == ["<*", "<c3d4"]


# --- notes


def test_notes() -> None:
    notes = NotesCreator().transform(cve())
    assert sorted((n["abstract"], n["content"], tuple(n["labels"])) for n in notes) == [
        ("CVE-2025-0001 - configuration", "Only when TLS is off.", ("configuration",)),
        ("CVE-2025-0001 - exploit", "Public proof of concept.", ("exploit",)),
        ("CVE-2025-0001 - solution", "Upgrade to 1.4.", ("solution",)),
        ("CVE-2025-0001 - workaround", "Disable the parser.", ("workaround",)),
    ]
    assert all(n["created"] == CREATED and n["modified"] == MODIFIED for n in notes)


def test_same_content_in_two_sections_is_one_note() -> None:
    item = with_description(
        workarounds=[{"value": "Same."}], solutions=[{"value": "Same."}]
    )
    assert len(NotesCreator().transform(item)) == 1


# --- links


def test_software_to_vulnerability() -> None:
    item = cve()
    bundle = objects_bundle(item)
    found = link_software_to_vulnerability(item, bundle)
    by_id = {o["id"]: o for o in bundle.get("objects", [])}
    assert {(r["relationship_type"], r["description"]) for r in found} == {
        ("related-to", "has"),
        ("related-to", "remediates"),
    }
    assert sum(r["description"] == "has" for r in found) == 5
    assert sum(r["description"] == "remediates" for r in found) == 3
    assert all(r["created"] == CREATED and r["modified"] == MODIFIED for r in found)
    assert all("start_time" not in r and "stop_time" not in r for r in found)
    assert all(by_id[r["target_ref"]]["type"] == "vulnerability" for r in found)
    assert all(by_id[r["source_ref"]]["type"] == "software" for r in found)


def test_software_to_identity() -> None:
    bundle = run(cve())
    edges = {(s, t) for s, t, d in links(bundle) if d == "This software is maintained by"}
    assert ("Widget 1.0|<1.4", "Acme") in edges
    assert ("Gadget|5.2", "Acme") in edges
    assert ("libfoo 0.9|<=0.9.5", "Unknown") in edges
    assert len(edges) == 8
    assert not any(t == "Unknown" for s, t in edges if s.startswith("Widget"))


def test_software_in_both_roles_gives_both_relationships() -> None:
    item = with_description(
        affected=[
            {
                "vendor": "A",
                "product": "P",
                "versions": [{"version": "1.4", "status": "affected"}, {"version": "1.4", "status": "unaffected"}],
            }
        ]
    )
    bundle = run(item)
    assert {(s, t, d) for s, t, d in links(bundle) if t == "CVE-2025-0001"} == {
        ("P 1.4|1.4", "CVE-2025-0001", "has"),
        ("P 1.4|1.4", "CVE-2025-0001", "remediates"),
    }
    assert len(of_type(bundle, "software")) == 1  # same values, same observable


def test_notes_point_at_the_vulnerability() -> None:
    bundle = run(cve())
    (vuln,) = of_type(bundle, "vulnerability")
    notes = of_type(bundle, "note")
    assert len(notes) == 4
    assert all(n["object_refs"] == [vuln["id"]] for n in notes)
    assert all(n["created"] == CREATED and n["modified"] == MODIFIED for n in notes)


def test_links_without_objects_link_nothing() -> None:
    item = cve()
    empty = Bundle(objects=[])
    assert link_software_to_vulnerability(item, empty) == []
    assert link_software_to_identity(item, empty) == []
    assert link_notes_to_vulnerability(item, empty) == []


def test_links_without_the_vulnerability_or_vendors() -> None:
    item = cve()
    full = objects_bundle(item)
    no_vuln = Bundle(objects=[o for o in full["objects"] if o["type"] != "vulnerability"])
    assert link_software_to_vulnerability(item, no_vuln) == []
    assert link_notes_to_vulnerability(item, no_vuln) == []
    no_vendor = Bundle(objects=[o for o in full["objects"] if o["type"] != "identity"])
    assert link_software_to_identity(item, no_vendor) == []


# --- bundle


class FailingCreator(NotesCreator):
    def transform(self, item: CveRecord) -> Any:
        raise RuntimeError("boom")


def test_creator_without_data_builds_nothing() -> None:
    item = with_description()
    for creator in (IdentitiesCreator(), SoftwareCreator(), NotesCreator()):
        assert creator.transform(item) == []


def test_compulsory_creator_failure_fails_the_element() -> None:
    provider = Cvelistv5CveDataProvider(client=None)  # type: ignore[arg-type]
    provider.get_object_creators = lambda: [VulnerabilityCreator(), FailingCreator()]  # type: ignore[method-assign]
    with pytest.raises(TransformError):
        provider.transform(cve())


def test_minimal_record_gives_an_empty_bundle() -> None:
    assert run(cve("minimal")).get("objects", []) == []


def test_minimal_with_description_gives_the_vulnerability() -> None:
    bundle = run(with_description())
    assert [o["type"] for o in bundle["objects"]] == ["vulnerability"]
    assert compliance_errors(bundle) == []


def test_no_author_marking_confidence_header() -> None:
    bundle = run(cve())
    types = {o["type"] for o in bundle["objects"]}
    assert "marking-definition" not in types and "extension-definition" not in types
    for obj in bundle["objects"]:
        for prop in ("created_by_ref", "object_marking_refs", "granular_markings", "confidence", "extensions"):
            assert prop not in obj
    assert [i["name"] for i in of_type(bundle, "identity")] == ["Acme", "Unknown"]


def test_transform_twice_gives_the_same_objects() -> None:
    def shape(bundle: Bundle) -> list[dict[str, Any]]:
        out = []
        for obj in bundle["objects"]:
            data = json.loads(obj.serialize())
            for key in ("id", "source_ref", "target_ref", "object_refs"):
                data.pop(key, None)
            out.append(data)
        return sorted(out, key=lambda d: json.dumps(d, sort_keys=True))

    assert shape(run(cve())) == shape(run(cve()))


def test_all_objects_come_from_the_record_dates() -> None:
    for obj in run(cve())["objects"]:
        if obj["type"] != "software":
            assert obj["created"] == CREATED and obj["modified"] == MODIFIED


def test_full_record_is_compliant() -> None:
    assert compliance_errors(run(cve())) == []
