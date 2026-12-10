import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from shared.stix_compliance import compliance_errors
from shared.stix_extensions import INDICATOR_DETECTION, OBSERVABLE_COMMON, SHARED_IDENTITY
from shared.transformer import TransformError
from stix2 import Bundle

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.provider import CrowdStrikeIndicatorsDataProvider
from crowdstrike_indicator.transform import (
    IndicatorCreator,
    IntrusionSetsCreator,
    MalwareCreator,
    ObservableCreator,
    SectorsCreator,
    VulnerabilitiesCreator,
    link_intrusion_sets_to_indicator,
    link_malware_to_indicator,
    link_observable_to_indicator,
    link_vulnerabilities_to_indicator,
)

FIXTURES = Path(__file__).parent / "fixtures"

PUBLISHED = datetime.fromtimestamp(1765000000, tz=UTC)
UPDATED = datetime.fromtimestamp(1765000100, tz=UTC)
FIRST_SEEN = datetime.fromtimestamp(1200000000, tz=UTC)
LAST_SEEN = datetime.fromtimestamp(1700000000, tz=UTC)

ALL_CREATORS = [
    IndicatorCreator(),
    ObservableCreator(),
    IntrusionSetsCreator(),
    MalwareCreator(),
    VulnerabilitiesCreator(),
    SectorsCreator(),
]


def record(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text())
    return data


def indicator(name: str = "full", **changes: Any) -> CrowdStrikeIndicator:
    return CrowdStrikeIndicator.model_validate({**record(name), **changes})


def run(item: CrowdStrikeIndicator) -> Bundle:
    provider = CrowdStrikeIndicatorsDataProvider(client=None)  # type: ignore[arg-type]
    return provider.transform(item)


def objects_bundle(item: CrowdStrikeIndicator) -> Bundle:
    """The bundle of every created object, without relationship."""
    return Bundle(objects=[obj for creator in ALL_CREATORS for obj in creator.transform(item)])


def objects(bundle: Bundle) -> list[Any]:
    found: list[Any] = bundle.get("objects", [])
    return found


def of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    return [obj for obj in objects(bundle) if obj["type"] == stix_type]


def label(obj: Any) -> str:
    if obj["type"] in ("indicator", "intrusion-set", "malware", "vulnerability", "identity"):
        return str(obj["name"])
    return str(obj["type"])


def links(bundle: Bundle, relationship_type: str) -> set[tuple[str, str]]:
    """(source label, target label) of each relationship of the type."""
    by_id = {obj["id"]: obj for obj in objects(bundle)}
    return {
        (label(by_id[rel["source_ref"]]), label(by_id[rel["target_ref"]]))
        for rel in of_type(bundle, "relationship")
        if rel["relationship_type"] == relationship_type
    }


# --- IndicatorCreator


def test_indicator_from_full_record() -> None:
    (stix_indicator,) = IndicatorCreator().transform(indicator())

    assert stix_indicator["name"] == "evil.example"
    assert stix_indicator["pattern"] == "[domain-name:value = 'evil.example']"
    assert stix_indicator["pattern_type"] == "stix"
    assert stix_indicator["valid_from"] == PUBLISHED
    assert stix_indicator["created"] == PUBLISHED
    assert stix_indicator["modified"] == UPDATED
    # threat_types, domain_types and ip_address_types, once each case aside.
    assert stix_indicator["indicator_types"] == ["Criminal", "ActorControlled"]
    # C2 and Delivery mapped; Unknown skipped.
    assert [(p["kill_chain_name"], p["phase_name"]) for p in stix_indicator["kill_chain_phases"]] == [
        ("lockheed-martin-cyber-kill-chain", "command-and-control"),
        ("lockheed-martin-cyber-kill-chain", "delivery"),
    ]
    # Normalized label names, promoted ones (malware, ATT&CK, actor, threat type) removed.
    assert stix_indicator["labels"] == ["Malicious Confidence/High", "Kill Chain/C2"]
    detection = stix_indicator["extensions"][INDICATOR_DETECTION.id]
    assert detection["main_observable_type"] == "domain-name"
    assert "detection" not in detection
    assert "x_opencti_score" not in stix_indicator


def test_indicator_threat_types_fall_back_on_labels() -> None:
    item = indicator(threat_types=[], domain_types=[], ip_address_types=[])

    (stix_indicator,) = IndicatorCreator().transform(item)

    assert stix_indicator["indicator_types"] == ["Botnet"]


def test_indicator_labels_fall_back_on_promoted_labels() -> None:
    item = indicator(labels=[{"name": "Malware/Emotet"}])

    (stix_indicator,) = IndicatorCreator().transform(item)

    assert stix_indicator["labels"] == ["Malware/Emotet"]


def test_indicator_created_is_last_updated_when_published_later() -> None:
    item = indicator(published_date=1765000200)

    (stix_indicator,) = IndicatorCreator().transform(item)

    assert stix_indicator["created"] == UPDATED
    assert stix_indicator["modified"] == UPDATED
    assert stix_indicator["valid_from"] == datetime.fromtimestamp(1765000200, tz=UTC)


def test_indicator_without_publication_date_is_not_built() -> None:
    assert IndicatorCreator().transform(indicator(published_date=None)) == []


# --- ObservableCreator


def test_observable_from_full_record() -> None:
    (observable,) = ObservableCreator().transform(indicator())

    assert observable["type"] == "domain-name"
    assert observable["value"] == "evil.example"
    common = observable["extensions"][OBSERVABLE_COMMON.id]
    assert common["labels"] == ["Malicious Confidence/High", "Kill Chain/C2"]
    assert "x_opencti_score" not in observable


def test_observable_without_labels_has_no_extension() -> None:
    (observable,) = ObservableCreator().transform(indicator(labels=[]))

    assert "extensions" not in observable


OBSERVABLES = [
    ("domain", "evil.example", "domain-name", "[domain-name:value = 'evil.example']"),
    ("email_address", "a@evil.example", "email-addr", "[email-addr:value = 'a@evil.example']"),
    ("email_subject", "Invoice", "email-message", "[email-message:subject = 'Invoice']"),
    ("file_name", "evil.exe", "file", "[file:name = 'evil.exe']"),
    ("file_path", "evil.dll", "file", "[file:name = 'evil.dll']"),
    ("hash_md5", "d41d8cd98f00b204e9800998ecf8427e", "file", "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']"),
    ("hash_sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", "file", "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']"),
    ("hash_sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "file", "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']"),
    ("ip_address", "192.0.2.1", "ipv4-addr", "[ipv4-addr:value = '192.0.2.1']"),
    ("ip_address", "2001:db8::1", "ipv6-addr", "[ipv6-addr:value = '2001:db8::1']"),
    ("ip_address_block", "192.0.2.0/24", "ipv4-addr", "[ipv4-addr:value = '192.0.2.0/24']"),
    ("ip_address_block", "2001:db8::/32", "ipv6-addr", "[ipv6-addr:value = '2001:db8::/32']"),
    ("mutex_name", "Global\\evil", "mutex", "[mutex:name = 'Global\\\\evil']"),
    ("url", "http://evil.example/a", "url", "[url:value = 'http://evil.example/a']"),
    ("user_agent", "EvilBot/1.0", "user-agent", "[user-agent:value = 'EvilBot/1.0']"),
    ("bitcoin_address", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "cryptocurrency-wallet", "[cryptocurrency-wallet:value = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT']"),
    ("coin_address", "0xabc", "cryptocurrency-wallet", "[cryptocurrency-wallet:value = '0xabc']"),
]  # fmt: skip


@pytest.mark.parametrize(("cs_type", "value", "stix_type", "pattern"), OBSERVABLES)
def test_each_indicator_type(cs_type: str, value: str, stix_type: str, pattern: str) -> None:
    item = indicator(type=cs_type, indicator=value)

    bundle = run(item)

    (observable,) = [obj for obj in objects(bundle) if obj["type"] == stix_type]
    (stix_indicator,) = of_type(bundle, "indicator")
    assert stix_indicator["pattern"] == pattern
    assert stix_indicator["extensions"][INDICATOR_DETECTION.id]["main_observable_type"] == stix_type
    assert links(bundle, "related-to") >= {(value, stix_type)}
    assert compliance_errors(bundle) == []


@pytest.mark.parametrize(
    ("cs_type", "value", "expected"),
    [
        ("hash_md5", "d41d8cd98f00b204e9800998ecf8427e", {"hashes": {"MD5": "d41d8cd98f00b204e9800998ecf8427e"}}),
        ("file_path", "evil.dll", {"name": "evil.dll"}),
        ("mutex_name", "evil", {"name": "evil"}),
        ("email_subject", "Invoice", {"subject": "Invoice", "is_multipart": False}),
        ("ip_address_block", "192.0.2.0/24", {"value": "192.0.2.0/24"}),
    ],
)  # fmt: skip
def test_observable_properties(cs_type: str, value: str, expected: dict[str, Any]) -> None:
    (observable,) = ObservableCreator().transform(indicator(type=cs_type, indicator=value))

    assert {key: observable[key] for key in expected} == expected


def test_invalid_ip_builds_neither_indicator_nor_observable() -> None:
    bundle = run(indicator(type="ip_address", indicator="not-an-ip"))

    assert of_type(bundle, "indicator") == []
    assert of_type(bundle, "ipv4-addr") == of_type(bundle, "ipv6-addr") == []
    # The other objects are kept, without relationship (no indicator).
    assert {m["name"] for m in of_type(bundle, "malware")} == {"X-Agent", "Emotet"}
    assert of_type(bundle, "relationship") == []


@pytest.mark.parametrize("cs_type", ["password", "username", None])
def test_unsupported_type_builds_nothing(cs_type: str | None) -> None:
    item = indicator(type=cs_type)

    for creator in ALL_CREATORS:
        assert creator.transform(item) == []
    assert objects(run(item)) == []


# --- IntrusionSetsCreator


def test_intrusion_set_from_resolved_actor() -> None:
    (intrusion_set,) = IntrusionSetsCreator().transform(indicator())

    assert intrusion_set["name"] == "FANCY BEAR"
    assert intrusion_set["description"] == "An adversary."
    # aliases is preferred over known_as, then the name without spaces.
    assert intrusion_set["aliases"] == ["Sednit", "FANCYBEAR"]
    assert intrusion_set["first_seen"] == FIRST_SEEN
    assert intrusion_set["last_seen"] == LAST_SEEN
    assert intrusion_set["goals"] == ["Espionage"]
    assert intrusion_set["primary_motivation"] == "State-Sponsored"
    assert intrusion_set["secondary_motivations"] == ["Espionage"]
    assert intrusion_set["labels"] == ["State-Sponsored", "Espionage", "targeted"]
    (reference,) = intrusion_set["external_references"]
    assert reference["source_name"] == "CrowdStrike"
    assert reference["external_id"] == "12345"
    assert reference["url"] == "https://falcon.crowdstrike.com/intelligence/actors/fancy-bear/"
    assert intrusion_set["created"] == PUBLISHED
    assert intrusion_set["modified"] == UPDATED


def test_intrusion_set_known_as_and_short_description() -> None:
    actor = {**record("full")["resolved_actors"][0], "aliases": None, "description": None}

    (intrusion_set,) = IntrusionSetsCreator().transform(indicator(resolved_actors=[actor]))

    assert intrusion_set["aliases"] == ["APT28", "Sofacy", "FANCYBEAR"]
    assert intrusion_set["description"] == "Short."


def test_intrusion_set_one_activity_date_stands_for_both() -> None:
    actor = {**record("full")["resolved_actors"][0], "last_activity_date": 0}

    (intrusion_set,) = IntrusionSetsCreator().transform(indicator(resolved_actors=[actor]))

    assert intrusion_set["first_seen"] == FIRST_SEEN
    assert intrusion_set["last_seen"] == datetime.fromtimestamp(1200000001, tz=UTC)


def test_intrusion_set_minimal_actor() -> None:
    (intrusion_set,) = IntrusionSetsCreator().transform(
        indicator(resolved_actors=[{"name": "WICKED PANDA"}])
    )

    assert intrusion_set["aliases"] == ["WICKEDPANDA"]
    for absent in ("description", "first_seen", "labels", "external_references", "goals"):
        assert absent not in intrusion_set


def test_two_actors_of_one_name_give_one_intrusion_set() -> None:
    actor = record("full")["resolved_actors"][0]
    item = indicator(resolved_actors=[actor, {**actor, "id": 999}])

    bundle = run(item)

    assert [i["name"] for i in of_type(bundle, "intrusion-set")] == ["FANCY BEAR"]
    assert links(bundle, "indicates") >= {("evil.example", "FANCY BEAR")}
    assert len([r for r in of_type(bundle, "relationship") if label_target(bundle, r) == "FANCY BEAR"]) == 1


def label_target(bundle: Bundle, rel: Any) -> str:
    by_id = {obj["id"]: obj for obj in objects(bundle)}
    return label(by_id[rel["target_ref"]])


# --- MalwareCreator, VulnerabilitiesCreator, SectorsCreator


def test_malware_from_labels_built_once() -> None:
    malware = MalwareCreator().transform(indicator())

    # Malware/X-Agent and malware/x-agent give one family.
    assert [(m["name"], m["is_family"]) for m in malware] == [("X-Agent", True), ("Emotet", True)]
    assert all(m["created"] == PUBLISHED and m["modified"] == UPDATED for m in malware)


def test_vulnerabilities_built_once() -> None:
    vulnerabilities = VulnerabilitiesCreator().transform(indicator())

    assert [v["name"] for v in vulnerabilities] == ["CVE-2023-1234", "CVE-2024-0001"]


def test_sectors_built_once_with_their_vocabulary_value() -> None:
    sectors = SectorsCreator().transform(indicator())

    assert [(s["name"], s["identity_class"], s.get("sectors")) for s in sectors] == [
        ("Government", "class", ["government"]),
        ("Retail Banking", "class", None),
    ]


@pytest.mark.parametrize(
    ("creator", "changes"),
    [
        (IntrusionSetsCreator(), {"resolved_actors": []}),
        (MalwareCreator(), {"labels": [{"name": "MaliciousConfidence/High"}]}),
        (VulnerabilitiesCreator(), {"vulnerabilities": []}),
        (SectorsCreator(), {"targets": []}),
    ],
)
def test_creator_without_data_builds_nothing(creator: Any, changes: dict[str, Any]) -> None:
    assert creator.transform(indicator(**changes)) == []


# --- link functions


def test_links_of_full_record() -> None:
    bundle = run(indicator())

    assert links(bundle, "related-to") == {
        ("evil.example", "domain-name"),
        ("evil.example", "CVE-2023-1234"),
        ("evil.example", "CVE-2024-0001"),
    }
    assert links(bundle, "indicates") == {
        ("evil.example", "FANCY BEAR"),
        ("evil.example", "X-Agent"),
        ("evil.example", "Emotet"),
    }
    relationships = of_type(bundle, "relationship")
    assert len(relationships) == 6
    for rel in relationships:
        assert rel["created"] == PUBLISHED
        assert rel["modified"] == UPDATED
        assert "start_time" not in rel and "stop_time" not in rel
    # Sectors are linked to nothing, as in the connector.
    sector_ids = {s["id"] for s in of_type(bundle, "identity")}
    assert not any({r["source_ref"], r["target_ref"]} & sector_ids for r in relationships)


def test_link_observable_to_indicator() -> None:
    bundle = objects_bundle(indicator())

    (rel,) = link_observable_to_indicator(indicator(), bundle)

    assert rel["relationship_type"] == "related-to"
    assert rel["source_ref"] == of_type(bundle, "indicator")[0]["id"]
    assert rel["target_ref"] == of_type(bundle, "domain-name")[0]["id"]


def test_link_intrusion_sets_to_indicator() -> None:
    bundle = objects_bundle(indicator())

    (rel,) = link_intrusion_sets_to_indicator(indicator(), bundle)

    assert rel["relationship_type"] == "indicates"
    assert rel["source_ref"] == of_type(bundle, "indicator")[0]["id"]
    assert rel["target_ref"] == of_type(bundle, "intrusion-set")[0]["id"]


def test_link_malware_to_indicator_once_per_family() -> None:
    item = indicator()
    bundle = objects_bundle(item)
    names = {m["id"]: m["name"] for m in of_type(bundle, "malware")}

    rels = link_malware_to_indicator(item, bundle)

    assert sorted(names[r["target_ref"]] for r in rels) == ["Emotet", "X-Agent"]
    assert {r["relationship_type"] for r in rels} == {"indicates"}
    assert {r["source_ref"] for r in rels} == {of_type(bundle, "indicator")[0]["id"]}


def test_link_vulnerabilities_to_indicator_once_per_name() -> None:
    item = indicator()
    bundle = objects_bundle(item)
    names = {v["id"]: v["name"] for v in of_type(bundle, "vulnerability")}

    rels = link_vulnerabilities_to_indicator(item, bundle)

    assert sorted(names[r["target_ref"]] for r in rels) == ["CVE-2023-1234", "CVE-2024-0001"]
    assert {r["relationship_type"] for r in rels} == {"related-to"}


@pytest.mark.parametrize(
    "link",
    [
        link_observable_to_indicator,
        link_intrusion_sets_to_indicator,
        link_malware_to_indicator,
        link_vulnerabilities_to_indicator,
    ],
)
def test_link_without_objects_links_nothing(link: Any) -> None:
    assert link(indicator(), Bundle()) == []


def test_link_without_its_target_links_nothing() -> None:
    item = indicator()
    bundle = Bundle(objects=IndicatorCreator().transform(item))

    assert link_malware_to_indicator(item, bundle) == []
    assert link_intrusion_sets_to_indicator(item, bundle) == []
    assert link_vulnerabilities_to_indicator(item, bundle) == []
    assert link_observable_to_indicator(item, bundle) == []


# --- failures


def test_nice_to_have_failure_keeps_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(IndicatorCreator, "transform", fail)

    bundle = run(indicator())

    assert of_type(bundle, "indicator") == []
    assert len(of_type(bundle, "domain-name")) == 1
    assert len(of_type(bundle, "malware")) == 2
    assert of_type(bundle, "relationship") == []


def test_observable_failure_keeps_the_indicator(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(ObservableCreator, "transform", fail)

    bundle = run(indicator())

    assert len(of_type(bundle, "indicator")) == 1
    assert ("evil.example", "domain-name") not in links(bundle, "related-to")
    assert len(links(bundle, "indicates")) == 3


def test_compulsory_failure_fails_the_element() -> None:
    with pytest.raises(TransformError):
        run(indicator(resolved_actors=[{"id": 1}]))  # an actor without name


# --- bundle


def test_minimal_record_gives_an_empty_bundle() -> None:
    # No type: the connector discards the indicator; nothing is built.
    bundle = run(indicator("minimal"))

    # Nothing to validate: compliance_errors needs a bundle with objects.
    assert objects(bundle) == []


def test_minimal_record_with_a_type_gives_its_observable() -> None:
    # No publication date: the connector builds the observable, not the indicator.
    bundle = run(indicator("minimal", type="domain"))

    assert [obj["type"] for obj in objects(bundle)] == ["domain-name"]
    assert of_type(bundle, "domain-name")[0]["value"] == "evil.example"
    assert compliance_errors(bundle) == []


def test_minimal_record_with_type_and_date() -> None:
    bundle = run(indicator("minimal", type="domain", published_date=1765000000))

    assert sorted(obj["type"] for obj in objects(bundle)) == [
        "domain-name",
        "indicator",
        "relationship",
    ]
    assert compliance_errors(bundle) == []


@pytest.mark.parametrize(
    "item",
    [indicator(), indicator("minimal", type="domain")],
    ids=["full", "minimal with a type"],
)
def test_compliance(item: CrowdStrikeIndicator) -> None:
    assert compliance_errors(run(item)) == []


def test_no_author_marking_nor_confidence() -> None:
    bundle = run(indicator())

    for obj in objects(bundle):
        for prop in ("created_by_ref", "object_marking_refs", "confidence", "granular_markings"):
            assert prop not in obj
    assert of_type(bundle, "marking-definition") == []


def test_no_header() -> None:
    bundle = run(indicator())

    assert of_type(bundle, "extension-definition") == []
    assert all(obj["id"] != SHARED_IDENTITY.id for obj in objects(bundle))


def test_dates_come_from_the_record() -> None:
    bundle = run(indicator())

    for obj in objects(bundle):
        if "created" in obj:
            assert obj["created"] == PUBLISHED
            assert obj["modified"] == UPDATED


def test_same_record_twice_gives_the_same_objects() -> None:
    def without_ids(bundle: Bundle) -> list[str]:
        by_id = {obj["id"]: obj for obj in objects(bundle)}
        rows = []
        for obj in objects(bundle):
            data = {key: value for key, value in obj.items() if key != "id"}
            if obj["type"] == "relationship":
                data["source_ref"] = label(by_id[obj["source_ref"]])
                data["target_ref"] = label(by_id[obj["target_ref"]])
            rows.append(json.dumps(data, sort_keys=True, default=str))
        return sorted(rows)

    assert without_ids(run(indicator())) == without_ids(run(indicator()))
