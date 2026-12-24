"""ThreatMon alarm -> OpenCTI Incident / Case-Incident mapping."""

import json
from datetime import datetime, timezone

import pytest
from connector.converters.alarms import (
    AlarmConverter,
    AlarmOptions,
    finding_rows,
    mask,
    severity_rank,
)
from connector.data_processors.indicators_processor import threatmon_author
from mock.mock_external import alarm, breach_alarm
from pycti import Incident as PyctiIncident

WHEN = datetime(2026, 12, 15, 16, 40, 11, 392897, tzinfo=timezone.utc)


def convert(raw, **options):
    return AlarmConverter(threatmon_author(), AlarmOptions(**options)).convert(raw)


def stix(result, stix_type):
    out = []
    for obj in result.objects:
        data = json.loads(obj.to_stix2_object().serialize())
        if data["type"] == stix_type:
            out.append(data)
    return out


def test_phishing_alarm_becomes_an_incident_with_related_observables():
    result = convert(alarm(23183318, WHEN))
    (incident,) = stix(result, "incident")
    assert incident["name"] == "[ThreatMon #23183318] Phishing Domain Detected"
    # Stable ID: the same alarm read again (status change) updates the incident.
    assert incident["id"] == PyctiIncident.generate_id(
        name="ThreatMon alarm 23183318", created=None
    )
    assert incident["severity"] == "high"
    assert incident["incident_type"] == "phishing"
    assert incident["source"] == "ThreatMon"
    assert set(incident["labels"]) == {"Brand Intelligence", "Phishing Monitoring"}
    ref = incident["external_references"][0]
    assert ref["external_id"] == "23183318"
    assert (
        ref["url"]
        == "https://dashboard.threatmonit.io/alerts/dashboard?alertCode=23183318"
    )
    assert "- Status: Open" in incident["description"]
    assert "### Mitigation" in incident["description"]
    assert "confidence" not in incident

    assert [d["value"] for d in stix(result, "domain-name")] == ["examp1e-login.com"]
    assert [u["value"] for u in stix(result, "url")] == [
        "https://examp1e-login.com/signin"
    ]
    # The customer's own Asset is not an observable.
    assert all(d["value"] != "example.com" for d in stix(result, "domain-name"))
    rels = stix(result, "relationship")
    assert len(rels) == 2
    assert all(
        r["relationship_type"] == "related-to" and r["target_ref"] == incident["id"]
        for r in rels
    )
    # Customer data: AMBER+STRICT by default.
    marking = next(o for o in result.objects if getattr(o, "level", None))
    assert marking.level.value == "amber+strict"


@pytest.mark.parametrize("as_case", [False, True])
def test_id_only_depends_on_the_alarm_code(as_case):
    stix_type = "case-incident" if as_case else "incident"
    first = stix(convert(alarm(7, WHEN, title="Old title"), as_case=as_case), stix_type)
    edited = alarm(7, WHEN, title="New title", status="Resolved")
    (again,) = stix(convert(edited, as_case=as_case), stix_type)
    (other,) = stix(convert(alarm(8, WHEN), as_case=as_case), stix_type)
    assert first[0]["id"] == again["id"] != other["id"]
    assert again["name"] == "[ThreatMon #7] New title"


def test_case_mode_creates_a_case_incident_holding_the_observables():
    result = convert(alarm(1, WHEN, severity="Critical"), as_case=True)
    (case,) = stix(result, "case-incident")
    assert case["severity"] == "critical" and case["priority"] == "P1"
    observable_ids = {
        o["id"] for o in stix(result, "domain-name") + stix(result, "url")
    }
    assert observable_ids and observable_ids <= set(case["object_refs"])
    assert not stix(result, "incident")


def test_breach_alarm_masks_passwords_and_never_makes_them_observables():
    result = convert(breach_alarm(5714860, WHEN))
    (incident,) = stix(result, "incident")
    assert "Winter2026!" not in json.dumps(
        [json.loads(o.to_stix2_object().serialize()) for o in result.objects]
    )
    assert "Wi*********" in incident["description"]
    assert incident["incident_type"] == "data-leak"
    assert sorted(e["value"] for e in stix(result, "email-addr")) == [
        "user0@example.com",
        "user1@example.com",
        "user2@example.com",
    ]
    # findingCode is shown (portal Finding Code), findingId is not.
    assert "findingCode" in incident["description"]
    assert "findingId" not in incident["description"]


def test_junk_values_do_not_become_observables():
    raw = alarm(
        2,
        WHEN,
        details=[
            {
                "Phishing Domain": "test 07.08",
                "Phishing URL": "test 07.08",
                "Attacker IP": "TEST 78.174.79.92",
            }
        ],
    )
    result = convert(raw)
    assert not stix(result, "domain-name") and not stix(result, "url")
    # The IP is extracted from the text.
    assert [i["value"] for i in stix(result, "ipv4-addr")] == ["78.174.79.92"]


def test_private_ips_are_not_observables():
    result = convert(alarm(3, WHEN, details=[{"Attacker IP": "10.0.0.5"}]))
    assert not stix(result, "ipv4-addr")


def test_observables_are_capped():
    rows = [{"Phishing Domain": f"host{i}.example.net"} for i in range(80)]
    result = convert(alarm(4, WHEN, details=rows), max_observables=50)
    assert len(stix(result, "domain-name")) == 50
    (incident,) = stix(result, "incident")
    assert "Findings (80), first 20 shown" in incident["description"]


def test_cap_holds_inside_a_field_with_many_ips():
    ips = " ".join(f"8.8.{i // 250}.{i % 250 + 1}" for i in range(400))
    result = convert(alarm(5, WHEN, details=[{"Attacker IP": ips}]), max_observables=50)
    assert len(stix(result, "ipv4-addr")) == 50


@pytest.mark.parametrize(
    "items, details",
    [
        ('[[{"key": "Phishing Domain", "value": "evil.example.org"}]]', None),
        ("[[{'key': 'Phishing Domain', 'value': 'evil.example.org'}]]", ""),
        ([{"key": "Phishing Domain", "value": "evil.example.org"}], []),
        (None, '{"Phishing Domain": "evil.example.org"}'),
    ],
)
def test_items_and_details_in_odd_shapes_are_read(items, details):
    rows = finding_rows({"items": items, "details": details})
    assert rows == [{"Phishing Domain": "evil.example.org"}]


@pytest.mark.parametrize(
    "key, value, expected",
    [
        ("Password", "Winter2026!", "Wi*********"),
        ("Cookie", "abc", "ab****"),
        ("API Key", "sk_live_abcdef", "sk************"),
        ("API-Key", "abcdef", "ab****"),
        ("api_key", "abcdef", "ab****"),
        ("Access Key", "AKIAXYZ", "AK*****"),
        ("Private Key", "-----BEGIN", "--********"),
        ("Monkey", "banana", "banana"),
        ("Card Number", "4111 1111 1111 1234", "************1234"),
        ("Identity", "12345678901", "[redacted]"),
        ("Phone Number", "+90 555 000 00 00", "[redacted]"),
        ("Asset", "example.com", "example.com"),
        ("Whois Info", "x" * 500, "x" * 199 + "…"),
    ],
)
def test_mask(key, value, expected):
    assert mask(key, value) == expected


@pytest.mark.parametrize(
    "value, rank",
    [
        ("Information", 0),
        ("Info", 0),
        ("Informational", 0),
        ("low", 1),
        ("Medium", 2),
        ("HIGH", 3),
        ("Critical", 4),
        (None, 0),
    ],
)
def test_severity_rank(value, rank):
    assert severity_rank(value) == rank


def test_information_severity_maps_to_low():
    (incident,) = stix(convert(alarm(5, WHEN, severity="Information")), "incident")
    assert incident["severity"] == "low"


def test_last_update_before_alarm_date_is_tolerated():
    raw = alarm(22810382, WHEN, lastUpdateDate="2026-12-15T16:18:00Z")  # seen live
    (incident,) = stix(convert(raw), "incident")
    assert incident["last_seen"] >= incident["first_seen"]


def test_fingerprint_ignores_last_update_date_only():
    a = alarm(6, WHEN)
    b = {**a, "lastUpdateDate": "2026-12-20T00:00:00Z"}  # mass refresh, same content
    c = {**a, "status": "Resolved"}
    assert convert(a).fingerprint == convert(b).fingerprint
    assert convert(a).fingerprint != convert(c).fingerprint


def test_string_alarm_code_and_missing_code():
    (incident,) = stix(convert(alarm("7", WHEN)), "incident")
    assert incident["name"].startswith("[ThreatMon #7]")
    assert convert({"title": "x"}).skipped == "no alarm code"


def test_alarm_url_template():
    (incident,) = stix(
        convert(alarm(8, WHEN), alarm_url="https://portal.example/a/{alarm_code}"),
        "incident",
    )
    assert incident["external_references"][0]["url"] == "https://portal.example/a/8"


@pytest.mark.parametrize(
    "sub_category,title,expected",
    [
        ("Phishing Monitoring", "Phishing Domain Detected", "phishing"),
        ("Phishing Monitoring", "Suspicious Domain Detected", "typosquatting"),
        ("Underground Posts Monitoring", "Ransomware Incident Detected", "ransomware"),
        (
            "Underground Posts Monitoring",
            "Data Breach Involvement Detected",
            "data-leak",
        ),
        ("Underground Posts Monitoring", "Company Selling Data Detected", "cybercrime"),
        (
            "Code Repository Monitoring",
            "Source Code/Data Leak Detected: Postman",
            "data-leak",
        ),
        (
            "Executive Monitoring",
            "VIP/C-Level Credential Leaked in Combolist",
            "data-leak",
        ),
        ("Reputation Monitoring", "Blacklisted Domain Detected", "reputation-damage"),
        ("Torrent / P2P Monitoring", "Torrent Activity Detected", "alert"),
        # Strategic intelligence about a region, not an incident of the company.
        ("Global Attack Monitoring", "Regional Ransomware Activity Detected", "alert"),
        ("Security Misconfiguration", "Misconfiguration Detected: TLS 1.0", "alert"),
        ("", "", "alert"),
    ],
)
def test_incident_type_and_case_response_type(sub_category, title, expected):
    raw = alarm(5, WHEN, subCategory=sub_category, title=title, alarmType=title)
    (incident,) = stix(convert(raw), "incident")
    assert incident["incident_type"] == expected
    (case,) = stix(convert(raw, as_case=True), "case-incident")
    # The Case response type vocabulary only has data-leak and ransomware.
    if expected in ("data-leak", "ransomware"):
        assert case["response_types"] == [expected]
    else:
        assert "response_types" not in case


def test_company_assets_are_not_linked_to_incidents_as_threats():
    # OpenCTI shows an Incident's related domains and IPs as adversary
    # infrastructure (Diamond view): the company's own assets stay in the
    # description, while the case mode keeps them in the case.
    raw = alarm(
        6,
        WHEN,
        subCategory="Botnet Monitoring",
        details=[
            {
                "findingId": 60,
                "Asset": "example.com",
                "Domain": "example.com",
                "Machine IP": "8.8.4.4",
                "Attacker IP": "8.8.8.8",
                "Phishing Domain": "examp1e-login.com",
            }
        ],
        items=[],
    )
    result = convert(raw)
    domains = {o["value"] for o in stix(result, "domain-name")}
    ips = {o["value"] for o in stix(result, "ipv4-addr")}
    assert domains == {"examp1e-login.com"}
    assert ips == {"8.8.8.8"}
    (incident,) = stix(result, "incident")
    assert "example.com" in incident["description"]
    assert "8.8.4.4" in incident["description"]
    case_result = convert(raw, as_case=True)
    assert {o["value"] for o in stix(case_result, "domain-name")} == {
        "example.com",
        "examp1e-login.com",
    }
    assert {o["value"] for o in stix(case_result, "ipv4-addr")} == {
        "8.8.4.4",
        "8.8.8.8",
    }
