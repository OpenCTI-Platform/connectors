from datetime import timedelta

import pytest
from conftest import load_fixture
from connector.helpers import country, html_to_text
from connector.mapper import (
    MappingContext,
    UnsupportedIocType,
    map_ioc,
)
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from connectors_sdk.models.enums import TLPLevel


def to_stix2_objects(objects):
    return [
        o.to_stix2_object() if hasattr(o, "to_stix2_object") else o for o in objects
    ]


def _context(**overrides):
    values = {
        "author": OrganizationAuthor(name="Cyble"),
        "marking": TLPMarking(level=TLPLevel.AMBER),
        "create_observables": True,
        "indicator_validity": timedelta(days=30),
        **overrides,
    }
    return MappingContext(**values)


def _iocs(fixture="iocs_page_all_types.json"):
    return {i["ioc"]: i for i in load_fixture(fixture)["data"]["iocs"]}


class _Profiles:
    def __init__(self, actors=None, malware=None):
        self._actors = actors or {}
        self._malware = malware or {}

    def actor(self, name):
        return self._actors.get(name)

    def malware(self, name):
        return self._malware.get(name)


def _stix(ioc, profiles=None, **ctx):
    return to_stix2_objects(map_ioc(ioc, _context(**ctx), profiles))


def _profile(kind):
    return load_fixture("profiles.json")[kind]["data"]


def _by_type(objects, stix_type):
    return [o for o in objects if o["type"] == stix_type]


def test_sample_domain_maps_to_indicator_observable_and_link():
    ioc = _iocs("iocs_page_sample.json")["tj.tajikistandip.com"]
    objects = _stix(ioc)

    (indicator,) = _by_type(objects, "indicator")
    assert indicator["name"] == "tj.tajikistandip.com"
    assert indicator["pattern"] == "[domain-name:value = 'tj.tajikistandip.com']"
    assert indicator["x_opencti_score"] == 100
    assert indicator["confidence"] == 80
    assert indicator["labels"] == ["Malicious", "OS: WIN"]
    assert indicator["valid_from"].timestamp() == 1796338805
    assert indicator["valid_until"].timestamp() == 1796338805 + 30 * 86400
    assert "Cyble Research Intelligence Labs" in indicator["description"]
    assert "First seen by Cyble: 2026-08-01" in indicator["description"]

    (domain,) = _by_type(objects, "domain-name")
    assert domain["value"] == "tj.tajikistandip.com"
    rels = _by_type(objects, "relationship")
    (based_on,) = [r for r in rels if r["relationship_type"] == "based-on"]
    assert based_on["source_ref"] == indicator["id"]
    assert based_on["target_ref"] == domain["id"]

    # The IOC's target countries, regions and industries are linked to the
    # Indicator.
    locations = {o["id"]: o["name"] for o in _by_type(objects, "location")}
    assert set(locations.values()) == {
        "Asia & Pacific (APAC)",
        "Middle East & Africa (MEA)",
        "Afghanistan",
        "Kyrgyzstan",
        "Kazakhstan",
        "Syrian Arab Republic",
        "Tajikistan",
        "Uzbekistan",
    }
    related = [r for r in rels if r["relationship_type"] == "related-to"]
    sectors = {o["id"] for o in _by_type(objects, "identity")}
    assert sectors  # the sample's target industries
    assert {r["target_ref"] for r in related} == set(locations) | sectors
    assert {r["source_ref"] for r in related} == {indicator["id"]}


@pytest.mark.parametrize(
    "value, stix_type, pattern",
    [
        ("198.51.100.7", "ipv4-addr", "[ipv4-addr:value = '198.51.100.7']"),
        ("2001:db8::7", "ipv6-addr", "[ipv6-addr:value = '2001:db8::7']"),
        (
            "http://malicious.example/payload.exe",
            "url",
            "[url:value = 'http://malicious.example/payload.exe']",
        ),
        (
            "0123456789abcdef0123456789abcdef",
            "file",
            "[file:hashes.'MD5' = '0123456789abcdef0123456789abcdef']",
        ),
        (
            "0123456789abcdef0123456789abcdef01234567",
            "file",
            "[file:hashes.'SHA-1' = '0123456789abcdef0123456789abcdef01234567']",
        ),
        (
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "file",
            "[file:hashes.'SHA-256' = "
            "'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']",
        ),
        (
            "phisher@malicious.example",
            "email-addr",
            "[email-addr:value = 'phisher@malicious.example']",
        ),
        (
            "bc1qexampleexampleexampleexample0000000",
            "cryptocurrency-wallet",
            "[cryptocurrency-wallet:value = 'bc1qexampleexampleexampleexample0000000']",
        ),
    ],
)
def test_each_ioc_type(value, stix_type, pattern):
    objects = _stix(_iocs()[value])
    (indicator,) = _by_type(objects, "indicator")
    assert indicator["pattern"] == pattern
    assert indicator["confidence"] == 50
    assert len(_by_type(objects, stix_type)) == 1


def test_values_are_kept_as_sent():
    ioc = {**_iocs()["198.51.100.7"], "ioc": "Mixed.Case.Example", "ioc_type": "Domain"}
    (indicator,) = _by_type(_stix(ioc), "indicator")
    assert indicator["pattern"] == "[domain-name:value = 'Mixed.Case.Example']"


def test_same_ioc_gives_same_ids_whatever_the_score():
    ioc = _iocs()["198.51.100.7"]
    first = _stix({**ioc, "risk_score": 80})
    second = _stix({**ioc, "risk_score": 90})
    assert [o["id"] for o in first] == [o["id"] for o in second]
    assert _by_type(second, "indicator")[0]["x_opencti_score"] == 90


def test_without_profiles_threats_are_named_only():
    objects = _stix(_iocs()["actor-infra.example"])
    (indicator,) = _by_type(objects, "indicator")
    (actor,) = _by_type(objects, "threat-actor")
    (malware,) = _by_type(objects, "malware")
    assert actor["name"] == "Example Actor"
    assert "description" not in actor
    assert malware["name"] == "Example Stealer"
    assert malware["is_family"] is True

    rels = _by_type(objects, "relationship")
    indicates = {r["target_ref"] for r in rels if r["relationship_type"] == "indicates"}
    assert indicates == {actor["id"], malware["id"]}
    assert all(
        r["source_ref"] == indicator["id"]
        for r in rels
        if r["relationship_type"] == "indicates"
    )

    # The IOC's targets hang off the Indicator, not off the threats.
    locations = {o["name"] for o in _by_type(objects, "location")}
    assert locations == {"India", "United States", "Europe & UK"}
    sectors = {o["name"] for o in _by_type(objects, "identity")}
    assert sectors == {"BFSI"}
    related = [r for r in rels if r["relationship_type"] == "related-to"]
    assert len(related) == 4
    assert {r["source_ref"] for r in related} == {indicator["id"]}
    assert not [r for r in rels if r["relationship_type"] == "targets"]


def test_actor_profile_details():
    profiles = _Profiles(actors={"Example Actor": _profile("actor")})
    objects = _stix(_iocs()["actor-infra.example"], profiles)
    by_id = {o["id"]: o for o in objects}
    (actor,) = _by_type(objects, "threat-actor")
    assert actor["name"] == "Example Actor"
    assert actor["aliases"] == ["Storm-0000"]
    assert actor["labels"] == ["APT"]
    assert actor["first_seen"].timestamp() == 1751328000
    assert actor["last_seen"].timestamp() == 1797061758
    assert actor["description"].startswith(
        "**Example Actor** is a synthetic test group."
    )
    assert "- Uses & abuses cloud apps" in actor["description"]
    assert actor["description"].endswith("Sponsor: Example State")

    rels = [
        r for r in _by_type(objects, "relationship") if r["source_ref"] == actor["id"]
    ]
    links = {(r["relationship_type"], by_id[r["target_ref"]]["name"]) for r in rels}
    assert links == {
        ("located-at", "China"),
        ("targets", "Aerospace & Defense"),
        ("targets", "Telecommunication"),
        ("uses", "EXAMPLELOADER"),
    }


def test_malware_profile_details():
    profiles = _Profiles(malware={"Example Stealer": _profile("malware")})
    objects = _stix(_iocs()["actor-infra.example"], profiles)
    by_id = {o["id"]: o for o in objects}
    (malware,) = _by_type(objects, "malware")
    assert malware["description"] == "Example Stealer is a synthetic test malware."
    assert malware["malware_types"] == ["remote-access-trojan"]
    assert malware["labels"] == ["Stealer", "Windows"]
    assert malware["implementation_languages"] == ["javascript"]
    assert malware["last_seen"].timestamp() == 1795996800

    rels = _by_type(objects, "relationship")
    targets = {
        by_id[r["target_ref"]]["name"]
        for r in rels
        if r["relationship_type"] == "targets" and r["source_ref"] == malware["id"]
    }
    assert targets == {"India"}
    users = {
        by_id[r["source_ref"]]["name"]
        for r in rels
        if r["relationship_type"] == "uses" and r["target_ref"] == malware["id"]
    }
    assert users == {"Other Actor"}


def test_profile_name_is_used_and_ioc_spelling_kept_as_alias():
    profile = {**_profile("malware"), "name": "Example Stealer Family"}
    profiles = _Profiles(malware={"Example Stealer": profile})
    (malware,) = _by_type(_stix(_iocs()["actor-infra.example"], profiles), "malware")
    assert malware["name"] == "Example Stealer Family"
    assert malware["aliases"] == ["Example Stealer"]


def test_html_to_text():
    assert html_to_text("<p>A &amp; B</p><p>C</p>") == "A & B\n\nC"
    assert html_to_text("") is None
    assert html_to_text(None) is None


def test_whitelisted_ioc_only_revokes_the_indicator():
    objects = _stix(_iocs()["whitelisted.example"])
    (indicator,) = objects
    assert indicator["type"] == "indicator"
    assert indicator["revoked"] is True


def test_observables_can_be_disabled():
    objects = _stix(_iocs()["198.51.100.7"], create_observables=False)
    assert [o["type"] for o in objects] == ["indicator"]


def test_no_validity_means_no_valid_until():
    objects = _stix(_iocs()["198.51.100.7"], indicator_validity=None)
    assert "valid_until" not in _by_type(objects, "indicator")[0]


def test_unsupported_type_raises():
    with pytest.raises(UnsupportedIocType):
        map_ioc(_iocs()["203.0.113.9:443"], _context())


def test_missing_value_raises():
    with pytest.raises(ValueError):
        map_ioc({"ioc": " ", "ioc_type": "Domain"}, _context())


@pytest.mark.parametrize(
    "code, name",
    [("CD", "Congo, The Democratic Republic of the"), ("CG", "Congo")],
)
def test_congo_codes(code, name):
    ctx = _context()
    assert country(code, ctx).name == name
    assert country(name, ctx).aliases == [code]
