import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from shared.stix_compliance import compliance_errors
from shared.transformer import TransformError
from stix2 import Bundle

from rosti_reports.models import RostiReport
from rosti_reports.provider import RostiReportsDataProvider
from rosti_reports.transform import (
    AttackPatternsCreator,
    CampaignsCreator,
    CoursesOfActionCreator,
    DomainNamesCreator,
    EmailAddressesCreator,
    FilesCreator,
    IndicatorCreator,
    IntrusionSetsCreator,
    IPv4AddressesCreator,
    IPv6AddressesCreator,
    MutexesCreator,
    ReportCreator,
    UrlsCreator,
    VulnerabilitiesCreator,
    link_domain_name_to_ipv4_addr,
    link_domain_name_to_ipv6_addr,
    link_indicator_to_domain_name,
    link_indicator_to_email_addr,
    link_indicator_to_file,
    link_indicator_to_ipv4_addr,
    link_indicator_to_ipv6_addr,
    link_indicator_to_mutex,
    link_indicator_to_url,
    link_objects_to_report,
)

FIXTURES = Path(__file__).parent / "fixtures"
UPDATED = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)
PUBLISHED = datetime(2026, 12, 1, tzinfo=UTC)

PROVIDER = RostiReportsDataProvider(client=None)  # type: ignore[arg-type]
ALL_CREATORS = PROVIDER.get_object_creators()

HASH_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
HASH_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def record(name: str = "full") -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text())
    return data


def report(name: str = "full", **changes: Any) -> RostiReport:
    return RostiReport.model_validate({**record(name), **changes})


def with_iocs(*iocs: dict[str, Any], **changes: Any) -> RostiReport:
    return report("minimal", iocs=list(iocs), **changes)


def ioc(ioc_type: str, value: str, **extra: Any) -> dict[str, Any]:
    return {"id": f"{ioc_type}-{value}", "type": ioc_type, "value": value, **extra}


def run(item: RostiReport) -> Bundle:
    return PROVIDER.transform(item)


def objects_bundle(item: RostiReport) -> Bundle:
    return Bundle(objects=[obj for creator in ALL_CREATORS for obj in creator.transform(item)])


def objects(bundle: Bundle) -> list[Any]:
    found: list[Any] = bundle.get("objects", [])
    return found


def of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    return [obj for obj in objects(bundle) if obj["type"] == stix_type]


def by_name(items: list[Any]) -> dict[str, Any]:
    return {obj["name"]: obj for obj in items}


def reference(obj: Any, source_name: str) -> str | None:
    for ref in obj.get("external_references", []):
        if ref["source_name"] == source_name:
            return str(ref.get("description"))
    return None


def label(obj: Any) -> str:
    for key in ("value", "name"):
        if key in obj:
            return str(obj[key])
    return str(obj["type"])


def links(bundle: Bundle, relationship_type: str) -> set[tuple[str, str]]:
    by_id = {obj["id"]: obj for obj in objects(bundle)}
    return {
        (label(by_id[rel["source_ref"]]), label(by_id[rel["target_ref"]]))
        for rel in of_type(bundle, "relationship")
        if rel["relationship_type"] == relationship_type
    }


# --- report


def test_report_properties() -> None:
    [stix_report] = ReportCreator().transform(report())

    assert stix_report["name"] == "Operation Example"
    assert stix_report["report_types"] == ["threat-report"]
    assert stix_report["published"] == PUBLISHED
    assert stix_report["labels"] == ["apt", "ransomware"]
    assert stix_report["description"] == (
        "Published by Example Blog.\nAuthors: Ada, Bob.\n"
        "Original report: https://blog.example.com/operation-example"
    )
    refs = {ref["source_name"]: ref for ref in stix_report["external_references"]}
    assert refs["Example Blog"]["url"] == "https://blog.example.com/operation-example"
    assert refs["Rösti"]["external_id"] == "rep-1"
    assert refs["Rösti"]["url"] == "https://rosti.dev/reports/rep-1"


def test_report_without_url_nor_source() -> None:
    [stix_report] = ReportCreator().transform(report("minimal"))

    assert "description" not in stix_report
    assert [ref["source_name"] for ref in stix_report["external_references"]] == ["Rösti"]
    assert stix_report["published"] == UPDATED


def test_report_refs_list_every_other_object_and_relationship() -> None:
    bundle = run(report())

    [stix_report] = of_type(bundle, "report")
    others = {obj["id"] for obj in objects(bundle) if obj["type"] != "report"}
    assert set(stix_report["object_refs"]) == others
    assert len(of_type(bundle, "report")) == 1


def test_report_alone_refers_to_itself() -> None:
    [stix_report] = of_type(run(report("minimal")), "report")

    assert stix_report["object_refs"] == [stix_report["id"]]


# --- indicators


def indicators(item: RostiReport | None = None) -> dict[str, Any]:
    return by_name(IndicatorCreator().transform(item or report()))


def test_single_ioc_indicator() -> None:
    found = indicators()["192.0.2.1"]

    assert found["pattern"] == "[ipv4-addr:value = '192.0.2.1']"
    assert found["pattern_type"] == "stix"
    assert found["valid_from"] == datetime(2026, 11, 20, tzinfo=UTC)
    assert found["labels"] == ["apt", "proxy-tor"]
    assert found["indicator_types"] == ["anonymization", "malicious-activity"]
    assert found["description"] == "C2 server\nFalse-positive risk: medium (shared hosting)."


def test_indicator_without_tags_is_unknown() -> None:
    found = indicators()["2001:db8::1"]

    assert found["indicator_types"] == ["unknown"]
    assert "labels" not in found
    assert "description" not in found


def test_domain_ip_ioc_indicator_describes_the_resolution() -> None:
    found = indicators()["evil.example:198.51.100.7"]

    assert found["pattern"] == "[domain-name:value = 'evil.example']"
    assert found["description"] == "False-positive risk: 0.\nResolved to 198.51.100.7."
    assert found["indicator_types"] == ["compromised"]


def test_url_pattern_is_escaped() -> None:
    found = indicators()["http://evil.example/a?b='c'"]

    assert found["pattern"] == "[url:value = 'http://evil.example/a?b=\\'c\\'']"


def test_file_group_is_one_indicator() -> None:
    found = indicators()[HASH_SHA256]

    assert found["pattern"] == (
        f"[file:hashes.'MD5' = '{HASH_MD5}' OR file:hashes.'SHA-256' = '{HASH_SHA256}']"
    )
    assert found["valid_from"] == datetime(2026, 11, 25, tzinfo=UTC)
    assert found["labels"] == ["lookup"]
    assert found["indicator_types"] == ["benign"]
    assert "Full path: C:\\Windows\\evil.exe" in found["description"]
    assert "False-positive risk of d41d8cd98f00b204e9800998ecf8427e: small." in found["description"]


def test_network_group_is_one_indicator_named_after_the_first_type() -> None:
    found = indicators()["c2.example"]

    assert found["pattern"] == (
        "[domain-name:value = 'c2.example'] OR [ipv4-addr:value = '203.0.113.9']"
    )


def test_yara_indicator() -> None:
    found = indicators()["Evil_Rule"]

    assert found["pattern"] == "rule Evil_Rule { condition: true }"
    assert found["pattern_type"] == "yara"
    assert found["valid_from"] == PUBLISHED
    assert found["indicator_types"] == ["malicious-activity"]
    assert found["labels"] == ["apt", "yara"]
    assert reference(found, "x_opencti_detection") == "true"
    assert reference(found, "x_opencti_score") is None


def test_user_agent_and_wallet_keep_their_indicator() -> None:
    found = indicators()

    assert found["EvilAgent/1.0"]["pattern"] == "[user-agent:value = 'EvilAgent/1.0']"
    assert "cryptocurrency-wallet:value" in found["1BoatSLRHtKNngkdXEeobR76b53LETtpyT"]["pattern"]


def test_invalid_and_unsupported_iocs_build_nothing() -> None:
    item = with_iocs(
        ioc("ip", "not-an-ip"),
        ioc("port", "443"),
        ioc("md5", "zz"),
        ioc("domain", "nodot"),
        ioc("email", "nope"),
        ioc("weird", "x"),
    )

    assert IndicatorCreator().transform(item) == []


def test_opencti_score_and_detection_as_external_references() -> None:
    found = indicators()

    assert reference(found["192.0.2.1"], "x_opencti_score") == "40"
    assert reference(found["192.0.2.1"], "x_opencti_detection") == "true"
    assert reference(found["2001:db8::1"], "x_opencti_score") is None
    assert reference(found["2001:db8::1"], "x_opencti_detection") == "false"
    # a group takes the lowest score; detection needs every IOC suitable for IDS
    assert reference(found[HASH_SHA256], "x_opencti_score") == "60"
    assert reference(found[HASH_SHA256], "x_opencti_detection") == "false"
    assert reference(found["evil.example:198.51.100.7"], "x_opencti_score") == "80"


def test_indicator_built_once_per_pattern() -> None:
    item = with_iocs(ioc("ip", "192.0.2.1"), ioc("ip", "192.0.2.1", id="other"))

    assert len(IndicatorCreator().transform(item)) == 1


# --- observables


def test_observable_values() -> None:
    item = report()

    assert {o["value"] for o in IPv4AddressesCreator().transform(item)} == {
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.9",
    }
    assert [o["value"] for o in IPv6AddressesCreator().transform(item)] == ["2001:db8::1"]
    assert {o["value"] for o in DomainNamesCreator().transform(item)} == {"evil.example", "c2.example"}
    assert [o["value"] for o in UrlsCreator().transform(item)] == ["http://evil.example/a?b='c'"]
    assert [o["value"] for o in EmailAddressesCreator().transform(item)] == ["bad@evil.example"]
    assert [o["name"] for o in MutexesCreator().transform(item)] == ["Global\\Mutex1"]


def test_combined_file_holds_hashes_and_the_first_name() -> None:
    [found] = FilesCreator().transform(report())

    assert found["hashes"] == {"MD5": HASH_MD5, "SHA-256": HASH_SHA256}
    assert found["name"] == "evil.exe"


def test_file_names_only_and_sha224() -> None:
    item = with_iocs(
        ioc("filename", "a.exe", entity_ref="g"),
        ioc("filename", "b.exe", entity_ref="g"),
        ioc("sha224", "a" * 56),
    )

    files = FilesCreator().transform(item)

    assert [f["name"] for f in files] == ["a.exe"]  # the other name and SHA-224: no File
    assert len(IndicatorCreator().transform(item)) == 2


def test_observable_in_two_iocs_is_built_once() -> None:
    item = with_iocs(
        ioc("ip", "192.0.2.1"),
        ioc("domain:ip", "evil.example:192.0.2.1"),
        ioc("ip:port", "192.0.2.1:443"),
    )

    assert len(IPv4AddressesCreator().transform(item)) == 1
    assert len(IndicatorCreator().transform(item)) == 2  # the first and the third share a pattern


def test_no_observable_for_user_agent_and_wallet() -> None:
    item = with_iocs(ioc("user-agent", "UA/1"), ioc("blockchain", "wallet"))

    assert [obj["type"] for obj in objects(objects_bundle(item))] == [
        "report",
        "indicator",
        "indicator",
    ]


# --- MITRE and CVE


def test_attack_pattern_with_mitre_reference() -> None:
    [found] = AttackPatternsCreator().transform(report())

    assert found["name"] == "Command and Scripting Interpreter"
    assert found["external_references"][0]["source_name"] == "mitre-attack"
    assert found["external_references"][0]["external_id"] == "T1059"


def test_course_of_action_intrusion_set_campaign() -> None:
    item = report()

    [coa] = CoursesOfActionCreator().transform(item)
    [group] = IntrusionSetsCreator().transform(item)
    [campaign] = CampaignsCreator().transform(item)

    assert (coa["name"], coa["external_references"][0]["external_id"]) == ("Execution Prevention", "M1038")
    assert group["name"] == "APT28"
    assert campaign["name"] == "Example Campaign"


def test_software_tactics_are_not_built() -> None:
    names = {label(obj) for obj in objects(objects_bundle(report()))}

    assert "Mimikatz" not in names and "Execution" not in names


def test_mitre_entries_built_once() -> None:
    mitre = [
        {"id": "T1", "description": "A", "object_type": "techniques"},
        {"id": "T1", "description": "A", "object_type": "techniques"},
        {"id": "G1", "description": "G", "object_type": "groups"},
        {"id": "G2", "description": "G", "object_type": "groups"},
    ]
    item = report("minimal", mitre_ids=mitre)

    assert len(AttackPatternsCreator().transform(item)) == 1
    assert len(IntrusionSetsCreator().transform(item)) == 1


def test_vulnerability() -> None:
    [found] = VulnerabilitiesCreator().transform(report())

    assert found["name"] == "CVE-2024-0001"
    assert found["description"] == "A flaw."
    assert found["external_references"][0]["source_name"] == "cve"
    assert found["external_references"][0]["external_id"] == "CVE-2024-0001"
    assert found["external_references"][0]["url"] == "https://www.cve.org/CVERecord?id=CVE-2024-0001"


def test_vulnerability_built_once() -> None:
    item = report("minimal", cve=[{"id": "CVE-1"}, {"id": "CVE-1"}, {}])

    assert len(VulnerabilitiesCreator().transform(item)) == 1


# --- links


def test_indicator_related_to_observables() -> None:
    bundle = run(report())

    related = links(bundle, "related-to")
    assert ("192.0.2.1", "192.0.2.1") in related
    assert ("2001:db8::1", "2001:db8::1") in related
    assert ("http://evil.example/a?b='c'", "http://evil.example/a?b='c'") in related
    assert ("bad@evil.example", "bad@evil.example") in related
    assert ("Global\\Mutex1", "Global\\Mutex1") in related
    assert (HASH_SHA256, "evil.exe") in related
    # a domain:ip IOC states both of its observables
    assert ("evil.example:198.51.100.7", "evil.example") in related
    assert ("evil.example:198.51.100.7", "198.51.100.7") in related
    # a network group states each of its observables
    assert ("c2.example", "c2.example") in related and ("c2.example", "203.0.113.9") in related
    # no observable for the YARA rule, the user agent and the wallet
    assert not {s for s, _ in related} & {"Evil_Rule", "EvilAgent/1.0"}
    assert len(related) == 10


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        (link_indicator_to_ipv4_addr, {"192.0.2.1", "198.51.100.7", "203.0.113.9"}),
        (link_indicator_to_ipv6_addr, {"2001:db8::1"}),
        (link_indicator_to_domain_name, {"evil.example", "c2.example"}),
        (link_indicator_to_url, {"http://evil.example/a?b='c'"}),
        (link_indicator_to_email_addr, {"bad@evil.example"}),
        (link_indicator_to_mutex, {"Global\\Mutex1"}),
        (link_indicator_to_file, {"evil.exe"}),
    ],
)
def test_each_indicator_link_targets_its_type(link: Any, expected: set[str]) -> None:
    item = report()
    bundle = objects_bundle(item)
    by_id = {obj["id"]: obj for obj in objects(bundle)}

    found = link(item, bundle)

    assert {label(by_id[rel["target_ref"]]) for rel in found} == expected
    assert all(rel["relationship_type"] == "related-to" for rel in found)
    assert all(by_id[rel["source_ref"]]["type"] == "indicator" for rel in found)


def test_resolves_to() -> None:
    bundle = run(report())

    assert links(bundle, "resolves-to") == {
        ("evil.example", "198.51.100.7"),
        ("c2.example", "203.0.113.9"),
    }


def test_resolves_to_ipv6_and_one_relationship_for_a_value_in_two_iocs() -> None:
    item = with_iocs(
        ioc("domain:ip", "evil.example:2001:db8::5", id="a"),
        ioc("domain:ip", "evil.example:2001:db8::5", id="b", entity_ref="x"),
        ioc("ip", "192.0.2.9", id="c", entity_ref="x"),
    )
    bundle = objects_bundle(item)

    v4 = link_domain_name_to_ipv4_addr(item, bundle)
    v6 = link_domain_name_to_ipv6_addr(item, bundle)

    assert len(v4) == 1  # the group of b and c: one domain, one IPv4 address
    assert len(v6) == 1  # a and b state the same resolution
    assert len(link_indicator_to_domain_name(item, bundle)) == 2  # two indicators, one domain


def test_several_domains_in_a_group_resolve_nothing() -> None:
    item = with_iocs(
        ioc("domain", "a.example", entity_ref="g"),
        ioc("domain", "b.example", entity_ref="g"),
        ioc("ip", "192.0.2.1", entity_ref="g"),
    )

    assert links(run(item), "resolves-to") == set()


def test_relationship_dates_come_from_the_record_without_activity_dates() -> None:
    for rel in of_type(run(report()), "relationship"):
        assert rel["created"] == PUBLISHED
        assert rel["modified"] == UPDATED
        assert "start_time" not in rel and "stop_time" not in rel


@pytest.mark.parametrize(
    "link",
    [
        link_indicator_to_ipv4_addr,
        link_indicator_to_ipv6_addr,
        link_indicator_to_domain_name,
        link_indicator_to_url,
        link_indicator_to_email_addr,
        link_indicator_to_mutex,
        link_indicator_to_file,
        link_domain_name_to_ipv4_addr,
        link_domain_name_to_ipv6_addr,
        link_objects_to_report,
    ],
)
def test_link_without_objects_links_nothing(link: Any) -> None:
    assert link(report(), Bundle()) == []


def test_link_without_its_indicator_links_nothing() -> None:
    item = report()
    bundle = Bundle(objects=IPv4AddressesCreator().transform(item))

    assert link_indicator_to_ipv4_addr(item, bundle) == []
    assert link_domain_name_to_ipv4_addr(item, bundle) == []


# --- creators without data, failures, minimal record


@pytest.mark.parametrize(
    "creator",
    [c for c in ALL_CREATORS if not isinstance(c, ReportCreator)],
)
def test_creator_without_data_builds_nothing(creator: Any) -> None:
    assert creator.transform(report("minimal")) == []


def test_nice_to_have_failure_keeps_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(IndicatorCreator, "transform", fail)

    bundle = run(report())

    assert of_type(bundle, "indicator") == []
    assert len(of_type(bundle, "domain-name")) == 2
    assert links(bundle, "related-to") == set()
    assert len(links(bundle, "resolves-to")) == 2


def test_observable_failure_keeps_the_indicators(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(FilesCreator, "transform", fail)

    bundle = run(report())

    assert of_type(bundle, "file") == []
    assert len(of_type(bundle, "indicator")) == 11
    assert (HASH_SHA256, "evil.exe") not in links(bundle, "related-to")


def test_compulsory_failure_fails_the_element(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(ReportCreator, "transform", fail)

    with pytest.raises(TransformError):
        run(report())


def test_minimal_record_gives_its_report() -> None:
    bundle = run(report("minimal"))

    assert [obj["type"] for obj in objects(bundle)] == ["report"]
    assert objects(bundle)[0]["name"] == "Minimal"


def test_report_without_date_nor_ioc_date_uses_the_record_dates() -> None:
    bundle = run(with_iocs(ioc("ip", "192.0.2.1"), ioc("md5", HASH_MD5)))

    [found] = [obj for obj in of_type(bundle, "indicator") if obj["name"] == "192.0.2.1"]
    assert found["valid_from"] == UPDATED
    assert found["created"] == UPDATED


# --- discrepancies


def test_opencti_properties_carried_as_external_references_only_where_possible() -> None:
    bundle = run(report())

    for found in of_type(bundle, "indicator"):
        assert reference(found, "x_opencti_detection") in ("true", "false")
    for stix_type in ("ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "mutex", "file"):
        for found in of_type(bundle, stix_type):
            assert "external_references" not in found and "labels" not in found
            assert not any(key.startswith("x_") for key in found)
    assert not any("x_opencti" in str(obj.get("labels", [])) for obj in objects(bundle))


def test_object_types_stix_does_not_define_are_not_built() -> None:
    types = {obj["type"] for obj in objects(run(report()))}

    assert not types & {"user-agent", "cryptocurrency-wallet"}


def test_based_on_is_built_as_related_to() -> None:
    types = {rel["relationship_type"] for rel in of_type(run(report()), "relationship")}

    assert types == {"related-to", "resolves-to"}


# --- bundle


@pytest.mark.parametrize("name", ["full", "minimal"])
def test_compliance(name: str) -> None:
    assert compliance_errors(run(report(name))) == []


def test_no_author_marking_nor_confidence() -> None:
    bundle = run(report())

    for obj in objects(bundle):
        assert "created_by_ref" not in obj
        assert "object_marking_refs" not in obj
        assert "confidence" not in obj
    assert of_type(bundle, "marking-definition") == []


def test_no_header() -> None:
    bundle = run(report())

    assert of_type(bundle, "identity") == []
    assert of_type(bundle, "extension-definition") == []
    assert not any("extensions" in obj for obj in objects(bundle))


def test_dates_come_from_the_record() -> None:
    for obj in objects(run(report())):
        if obj["type"] in ("ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "mutex", "file"):
            continue
        assert obj["created"] == PUBLISHED
        assert obj["modified"] == UPDATED


def test_created_is_not_after_modified_when_the_date_is_later() -> None:
    [found] = ReportCreator().transform(report(date="2027-01-01"))

    assert found["created"] == UPDATED == found["modified"]


def test_same_record_twice_gives_the_same_objects() -> None:
    def shape(bundle: Bundle) -> list[Any]:
        by_id = {obj["id"]: obj for obj in objects(bundle)}
        shapes = []
        for obj in objects(bundle):
            data = {k: v for k, v in obj.items() if k not in ("id", "object_refs")}
            if obj["type"] == "relationship":
                data["source_ref"] = label(by_id[obj["source_ref"]])
                data["target_ref"] = label(by_id[obj["target_ref"]])
            shapes.append(json.dumps(data, sort_keys=True, default=str))
        return sorted(shapes)

    assert shape(run(report())) == shape(run(report()))
