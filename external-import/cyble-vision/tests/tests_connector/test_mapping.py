import copy
import json
from pathlib import Path

from connector.mappers import map_alert
from connectors_sdk.models import OrganizationAuthor, TLPMarking

AUTHOR = OrganizationAuthor(name="Cyble")
MARKING = TLPMarking(level="amber")
ALERT = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "ssl_expiry.json").read_text()
)


def ids(alert):
    return [
        entity.to_stix2_object()["id"] for entity in map_alert(alert, AUTHOR, MARKING)
    ]


def test_ids_are_deterministic_across_runs():
    assert ids(copy.deepcopy(ALERT)) == ids(copy.deepcopy(ALERT))


def test_ids_survive_a_triage_change():
    triaged = copy.deepcopy(ALERT)
    triaged["status"] = "RESOLVED"
    triaged["assignee_id"] = "0b3d2f1e-0000-0000-0000-000000000000"
    triaged["updated_at"] = "2026-10-05T11:00:00.123+00:00"
    assert ids(triaged) == ids(copy.deepcopy(ALERT))


def test_unknown_service_falls_back_instead_of_failing():
    unknown = copy.deepcopy(ALERT)
    unknown["service"] = "some_future_module"
    unknown["data"] = {"data": {"title": "Something new", "unmapped_field": 123}}

    objects = [
        entity.to_stix2_object() for entity in map_alert(unknown, AUTHOR, MARKING)
    ]
    types = [obj["type"] for obj in objects]
    incident = next(obj for obj in objects if obj["type"] == "incident")
    note = next(obj for obj in objects if obj["type"] == "note")
    assert types == ["incident", "note"]
    assert "cyble:some_future_module" in incident["labels"]
    assert incident["external_references"][0]["external_id"] == unknown["id"]
    assert "unmapped_field" in note["content"]


def test_no_indicator_is_created_for_customer_owned_assets():
    types = {
        entity.to_stix2_object()["type"] for entity in map_alert(ALERT, AUTHOR, MARKING)
    }
    assert "indicator" not in types


def test_certificate_without_hashes_is_skipped():
    no_hash = copy.deepcopy(ALERT)
    no_hash["data"]["data"].pop("hash", None)
    no_hash["data"]["data"].pop("fingerprint_sha256", None)
    no_hash["data"]["data"].pop("detail", None)
    types = [
        entity.to_stix2_object()["type"]
        for entity in map_alert(no_hash, AUTHOR, MARKING)
    ]
    assert "x509-certificate" not in types
    assert "domain-name" in types


def test_hacktivism_includes_payload_and_relationships():
    alert = json.loads(
        (Path(__file__).parents[1] / "fixtures" / "hacktivism.json").read_text()
    )
    objects = [entity.to_stix2_object() for entity in map_alert(alert, AUTHOR, MARKING)]
    types = [obj["type"] for obj in objects]
    incident = next(obj for obj in objects if obj["type"] == "incident")

    assert "defacedWebsite" in incident["name"]
    assert "DimasHxR" in incident["description"]
    assert "203.0.113.13" in incident["description"]
    assert "url" in types
    assert "ipv4-addr" in types
    assert "intrusion-set" in types
    assert "note" in types
    assert types.count("relationship") >= 3
    note = next(obj for obj in objects if obj["type"] == "note")
    assert "DimasHxR" in note["content"]
    assert incident["id"] in note.get("object_refs", [])


def _stix(name):
    alert = json.loads((Path(__file__).parents[1] / "fixtures" / name).read_text())
    return [entity.to_stix2_object() for entity in map_alert(alert, AUTHOR, MARKING)]


def _related_ids(objects, source_id):
    return {
        obj["target_ref"]
        for obj in objects
        if obj["type"] == "relationship" and obj["source_ref"] == source_id
    }


def test_phishing_alert_has_an_incident_linked_to_its_indicator():
    objects = _stix("phishing.json")
    incident = next(obj for obj in objects if obj["type"] == "incident")
    indicator = next(obj for obj in objects if obj["type"] == "indicator")
    domain = next(obj for obj in objects if obj["type"] == "domain-name")
    note = next(obj for obj in objects if obj["type"] == "note")

    assert incident["incident_type"] == "phishing"
    assert {indicator["id"], domain["id"]} <= _related_ids(objects, incident["id"])
    assert note["object_refs"] == [incident["id"]]


def test_ip_risk_score_alert_has_an_incident():
    objects = _stix("ip_risk_score.json")
    incident = next(obj for obj in objects if obj["type"] == "incident")
    ip = next(obj for obj in objects if obj["type"] == "ipv4-addr")
    assert ip["id"] in _related_ids(objects, incident["id"])


def test_cve_alert_keeps_an_incident_and_links_the_shared_vulnerability():
    objects = _stix("new_vulnerability.json")
    incident = next(obj for obj in objects if obj["type"] == "incident")
    vulnerability = next(obj for obj in objects if obj["type"] == "vulnerability")

    assert vulnerability["id"] in _related_ids(objects, incident["id"])
    assert "description" not in vulnerability


def test_note_id_survives_a_severity_change():
    def note_id(alert):
        return next(
            entity.to_stix2_object()["id"]
            for entity in map_alert(alert, AUTHOR, MARKING)
            if entity.to_stix2_object()["type"] == "note"
        )

    triaged = copy.deepcopy(ALERT)
    triaged["user_severity"] = "CRITICAL"
    triaged["true_positive"] = not ALERT.get("true_positive")
    assert note_id(triaged) == note_id(copy.deepcopy(ALERT))


def test_list_valued_ip_becomes_an_ip_observable():
    objects = _stix("web_applications.json")
    ips = [obj["value"] for obj in objects if obj["type"] == "ipv4-addr"]
    domains = [obj["value"] for obj in objects if obj["type"] == "domain-name"]
    assert ips == ["203.0.113.18"]
    assert not any("[" in value for value in domains)


def test_leaked_credentials_url_comes_from_the_payload():
    urls = [
        obj["value"] for obj in _stix("leaked_credentials.json") if obj["type"] == "url"
    ]
    assert urls == ["https://host29.example1.com/storage/manual-book/ss.php"]


def test_tor_exposure_url_is_extracted():
    urls = [obj["value"] for obj in _stix("tor_links.json") if obj["type"] == "url"]
    assert urls == [
        "http://grqwuipwwfuu5mkyyqfea32kbkvwvxm36hau6bvkzoozchf57moj6yqd.onion/sources"
    ]


def test_domain_watchlist_emits_the_watched_domain():
    objects = _stix("domain_watchlist.json")
    incident = next(obj for obj in objects if obj["type"] == "incident")
    domain = next(obj for obj in objects if obj["type"] == "domain-name")
    assert domain["value"] == "example46.com"
    assert domain["id"] in _related_ids(objects, incident["id"])


def test_phishing_indicator_is_explicit_and_based_on_the_observable():
    objects = _stix("phishing.json")
    indicator = next(obj for obj in objects if obj["type"] == "indicator")
    domain = next(obj for obj in objects if obj["type"] == "domain-name")
    indicators = [obj for obj in objects if obj["type"] == "indicator"]

    assert len(indicators) == 1
    assert not domain.get("x_opencti_create_indicator")
    assert any(
        obj["type"] == "relationship"
        and obj["relationship_type"] == "based-on"
        and obj["source_ref"] == indicator["id"]
        and obj["target_ref"] == domain["id"]
        for obj in objects
    )


def test_same_name_and_time_alerts_get_distinct_incidents():
    other = copy.deepcopy(ALERT)
    # Same first eight characters: a prefix suffix would still collide.
    other["id"] = ALERT["id"][:8] + "-0000-5000-8000-000000000000"

    def incident(alert):
        return next(
            entity.to_stix2_object()
            for entity in map_alert(alert, AUTHOR, MARKING)
            if entity.to_stix2_object()["type"] == "incident"
        )

    first, second = incident(copy.deepcopy(ALERT)), incident(other)
    assert first["id"] != second["id"]
    assert first["name"].endswith(f"[{ALERT['id']}]")


def test_failing_service_mapper_falls_back_to_a_generic_incident(monkeypatch):
    from connector.mappers import registry

    class _Broken:
        def map(self, payload, context):
            raise KeyError("unexpected payload shape")

    warnings = []

    class _Logger:
        def warning(self, message, meta=None):
            warnings.append((message, meta))

    monkeypatch.setitem(registry.MAPPERS, ALERT["service"], _Broken())
    objects = [
        entity.to_stix2_object()
        for entity in map_alert(copy.deepcopy(ALERT), AUTHOR, MARKING, logger=_Logger())
    ]
    incident = next(obj for obj in objects if obj["type"] == "incident")
    note = next(obj for obj in objects if obj["type"] == "note")

    assert incident["external_references"][0]["external_id"] == ALERT["id"]
    assert note["object_refs"] == [incident["id"]]
    assert warnings and warnings[0][1]["alert_id"] == ALERT["id"]


def test_unrecognised_timestamp_still_imports_the_alert():
    """A bad envelope timestamp must not bypass the fallback and drop the alert."""
    warnings = []

    class _Logger:
        def warning(self, message, meta=None):
            warnings.append(meta)

    alert = copy.deepcopy(ALERT)
    alert["updated_at"] = "last Tuesday"
    objects = [
        entity.to_stix2_object()
        for entity in map_alert(alert, AUTHOR, MARKING, logger=_Logger())
    ]

    assert any(obj["type"] == "incident" for obj in objects)
    assert warnings == [
        {"alert_id": ALERT["id"], "field": "updated_at", "value": "last Tuesday"}
    ]


def _phishing_with(domain):
    alert = json.loads(
        (Path(__file__).parents[1] / "fixtures" / "phishing.json").read_text()
    )
    alert["domain"] = domain
    return [entity.to_stix2_object() for entity in map_alert(alert, AUTHOR, MARKING)]


def test_indicator_pattern_follows_the_observable_type():
    objects = _phishing_with("203.0.113.7")
    indicator = next(obj for obj in objects if obj["type"] == "indicator")

    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.7']"
    assert indicator["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert any(obj["type"] == "ipv4-addr" for obj in objects)


def test_domain_indicator_sets_its_main_observable_type():
    objects = _stix("phishing.json")
    indicator = next(obj for obj in objects if obj["type"] == "indicator")

    assert indicator["pattern"].startswith("[domain-name:value = '")
    assert indicator["x_opencti_main_observable_type"] == "Domain-Name"


def test_indicator_pattern_value_is_escaped():
    from connector.mappers.observables import stix_pattern_value

    assert stix_pattern_value("a'b\\c") == "a\\'b\\\\c"


def test_no_indicator_without_an_observable():
    objects = _phishing_with("not a domain")
    types = {obj["type"] for obj in objects}

    assert "indicator" not in types
    assert "incident" in types


def test_values_that_are_not_hostnames_do_not_become_domains():
    from connector.mappers.observables import is_hostname

    for value in ["invoice.pdf", "bob@example.com", "host:8443", "1.2.3.4:8080"]:
        assert not is_hostname(value), value
    for value in ["example.com", "a-b.example.co.uk", "abcdefghijklmnop.onion"]:
        assert is_hostname(value), value


def test_ip_risk_score_indicator_carries_the_vision_score():
    objects = _stix("ip_risk_score.json")
    ip = next(obj for obj in objects if obj["type"] == "ipv4-addr")
    indicator = next(obj for obj in objects if obj["type"] == "indicator")

    assert ip["x_opencti_score"] == 45
    assert indicator["x_opencti_score"] == 45
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.14']"
    assert not ip.get("x_opencti_create_indicator")


def test_shared_vulnerability_carries_no_tenant_context():
    objects = _stix("new_vulnerability.json")
    vulnerability = next(obj for obj in objects if obj["type"] == "vulnerability")

    for key in ("labels", "external_references", "object_marking_refs"):
        assert not vulnerability.get(key), key


def test_note_id_survives_vision_ai_processing():
    def note(alert):
        return next(
            entity.to_stix2_object()
            for entity in map_alert(alert, AUTHOR, MARKING)
            if entity.to_stix2_object()["type"] == "note"
        )

    processed = copy.deepcopy(ALERT)
    processed.update(
        llm_processed=True,
        llm_explanation="Expired certificate on a customer asset.",
        processed_by_agentic_ai=True,
        risk_score=72,
        tags=["reviewed"],
        content_updated_on="2026-04-11T00:00:00Z",
        workflow_id="wf-1",
    )

    assert note(processed)["id"] == note(copy.deepcopy(ALERT))["id"]


def test_certificate_hash_field_is_not_mapped_as_md5():
    objects = _stix("ssl_expiry.json")
    certificate = next(obj for obj in objects if obj["type"] == "x509-certificate")

    assert certificate["hashes"]["MD5"] == "e77b0fabfe1290474dd1ca5dab1d07e8"
    assert "67d849fecece5ce22e43467ba3b9f7a1" not in certificate.serialize()
