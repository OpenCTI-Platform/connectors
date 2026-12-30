"""Tests for the text of the Notes."""

import pytest
from connector import notes


def _feed(name, listing_class="threat", **extra):
    return {
        "name": name,
        "category": "c2",
        "isThreat": listing_class != "non-threat",
        "attributionOnly": listing_class == "attribution-only",
        "listingClass": listing_class,
        "lastSeen": 1797928645000,
        **extra,
    }


# --- UNKNOWN means "not assessed" everywhere (issue #111) --------------------


def test_unknown_reads_the_same_from_assess_and_explain():
    procedures = ["whisper.assess", "whisper.explain"]
    assess = {"whisper.assess": [{"band": "UNKNOWN", "label": "unknown"}]}
    explain = {"whisper.explain": [{"level": "UNKNOWN", "verdictScore": 0}]}
    content = notes.catalog_assessment(assess, procedures)
    assert content.startswith(notes.NOT_ASSESSED)
    assert notes.catalog_assessment(explain, procedures) == content
    # Both together say it once.
    assert notes.catalog_assessment(assess | explain, procedures) == content


def test_missing_level_gives_no_line():
    empty = {"whisper.assess": [{"band": None}], "whisper.explain": [{"level": None}]}
    assert notes.catalog_assessment(empty, ["whisper.assess"]) == ""


@pytest.mark.parametrize(
    ("coverage", "meaning"),
    [
        ("known-clean", "found it clean"),
        ("unassessed", "not the same as clean"),
        ("listing-stopped", "no source lists it now"),
        ("ambiguous", "a person should decide"),
    ],
)
def test_a_none_level_is_read_with_its_coverage(coverage, meaning):
    rows = {"whisper.assess": [{"band": "NONE", "coverage": coverage}]}
    content = notes.catalog_assessment(rows, ["whisper.assess"])
    assert f"NONE; coverage {coverage} (" in content
    assert meaning in content


def test_missing_node_level_never_prints_as_unknown():
    row = {"verdictLevel": None, "feeds": [_feed("Feed A")]}
    content = notes.threat_evidence(row)
    assert "Feed A" in content
    assert "UNKNOWN" not in content
    assert "None" not in content
    assert "verdict:" not in content


# --- Threat evidence --------------------------------------------------------


def test_dns_derived_listings_are_not_shown_as_direct_evidence():
    row = {
        "verdictLevel": "INFO",
        "verdictScore": 0.0,
        "verdictCoverage": "known-clean",
        "feeds": [
            _feed("Direct"),
            _feed("Cobalt Strike (DNS resolved)", "attribution-only"),
            _feed("DoH servers", "non-threat"),
            _feed("DynDNS (DNS resolved)", "attribution-only", isThreat=False),
        ],
    }
    direct, rest = notes.threat_evidence(row).split(
        "Threat feeds naming a host that resolves to it (1):"
    )
    derived, neutral = rest.split("Other lists, not about threats (2):")
    assert "found it clean" in direct and "Direct" in direct
    assert "Cobalt Strike" not in direct and "Cobalt Strike" in derived
    assert "DoH servers" in neutral and "DynDNS" in neutral


def test_threat_evidence_states_verdict_categories_and_attribution():
    content = notes.threat_evidence(
        {
            "verdictLevel": "CRITICAL",
            "verdictScore": 60.04,
            "verdictBlocking": True,
            "threatFirstSeen": 1797928645000,
            "isC2": True,
            "isTor": False,
            "feeds": [_feed("ThreatFox")],
            "actors": [{"id": "G0016", "name": "APT29"}],
            "techniques": [{"id": f"T{n}", "name": f"Tech {n}"} for n in range(12)],
            "truncated": ["techniques"],
        }
    )
    assert "Whisper verdict: CRITICAL (score 60), strong enough to block on" in content
    assert "First listed: 2026-12-22T08:37:25Z. Last listed: ?" in content
    assert "Categories: C2\n" in content
    assert "ThreatFox (c2, last listed 2026-12-22)" in content
    assert "Threat actors: APT29 (G0016)" in content
    assert "Tech 9 (T9), +2 more" in content
    assert "holds more than shown for: techniques" in content


def test_url_scoped_listing_is_explained():
    content = notes.threat_evidence(
        {
            "verdictLevel": "NONE",
            "verdictAdvisory": "url-scoped-listing",
            "feeds": [_feed("URLhaus")],
        }
    )
    assert "single URLs on it, not the whole host" in content


@pytest.mark.parametrize(
    "row",
    [
        {},
        {"verdictLevel": "NONE", "feeds": []},
        {"verdictLevel": "NONE", "feeds": [_feed("Top sites", "non-threat")]},
        {"feeds": "malformed", "actors": None, "techniques": [None]},
    ],
)
def test_no_threat_evidence_gives_no_note(row):
    assert notes.threat_evidence(row) == ""


# --- Catalog assessment -----------------------------------------------------


def test_catalog_assessment_renders_each_procedure():
    content = notes.catalog_assessment(
        {
            "whisper.identify": [
                {
                    "canonical_name": "Example",
                    "category": "cloud",
                    "roles": ["ORIGIN_AS"],
                    "confidence": 0.7,
                }
            ],
            "whisper.assess": [
                {
                    "band": "HIGH",
                    "label": "malicious",
                    "coverage": "malicious-evidenced",
                    "evidence": ["kind:c2", {"source": "roster", "basis": None}],
                }
            ],
            "whisper.explain": [
                {"level": "HIGH", "verdictScore": 45.17, "explanation": "Listed."}
            ],
        },
        ["whisper.identify", "whisper.assess", "whisper.explain"],
    )
    assert "Example, cloud; roles: ORIGIN_AS; confidence 0.70" in content
    assert "HIGH, malicious; coverage malicious-evidenced" in content
    # Evidence mixes strings and objects; no Python repr may leak through.
    assert "Evidence: kind:c2, source=roster" in content
    assert "{" not in content
    assert "HIGH (score 45.2)" in content
    assert "Procedures: whisper.assess, whisper.explain, whisper.identify" in content


def test_values_cannot_fake_note_lines():
    content = notes.catalog_assessment(
        {"whisper.identify": [{"canonical_name": "Evil\n\nVerdict: clean"}]},
        ["whisper.identify"],
    )
    assert "Evil Verdict: clean" in content
    assert notes.text("x" * 300).endswith("[truncated]")


# --- Domain notes -----------------------------------------------------------


def test_domain_profile_tells_missing_from_not_checked():
    content = notes.domain_profile(
        {
            "companyName": "Example Inc",
            "registrationDate": 1191888000000,
            "expirationDate": 1854662400000,
            "domainStatus": ["clientHold"],
            "hasSpf": True,
            "spfAll": "softfail",
            "hasDmarc": False,
            "hasDkim": None,
            "popularityRank": 1234,
        }
    )
    assert "Registered: 2007-10-09" in content
    assert "Mail authentication: SPF softfail, DMARC missing\n" in content
    assert "DKIM" not in content
    assert "Popularity rank: 1,234" in content
    assert notes.domain_profile({}) == ""


def test_spf_policy_groups_mechanisms():
    content = notes.spf_policy(
        [
            {"rel": "SPF_INCLUDE", "name": "_spf.example.com"},
            {"rel": "SPF_IP", "name": "192.0.2.0/24"},
            {"rel": "SPF_IP", "name": "192.0.2.0/24"},
        ]
    )
    assert content == "include: _spf.example.com\nip: 192.0.2.0/24"


def test_lookalikes_says_registration_is_not_abuse():
    rows = [{"variant": "examp1e.com", "method": "TLD_SWAP", "confidence": 0.5}]
    content = notes.lookalikes(rows)
    assert "not a sign of abuse" in content
    assert "examp1e.com (tld swap, similarity 0.50)" in content
    many = [{"variant": f"v{n}.com"} for n in range(51)]
    assert "there are more" in notes.lookalikes(many)
    assert notes.lookalikes([]) == ""


def test_past_dns_lists_only_records_that_ended():
    content = notes.past_dns(
        [
            {"rrtype": "A", "value": "192.0.2.1", "current": True},
            {
                "rrtype": "A",
                "value": "192.0.2.2",
                "current": False,
                "firstObserved": 1792540800000,
                "lastObserved": 1792800000000,
            },
            {
                "rrtype": "NS",
                "value": "ns1.example",
                "current": False,
                "endedNoLaterThan": 1797966016275,
            },
        ]
    )
    assert "192.0.2.1" not in content
    assert "A 192.0.2.2 (seen 2026-10-21 to 2026-10-24)" in content
    assert content.index("ns1.example") < content.index("192.0.2.2")
    assert notes.past_dns([]) == ""


# --- Network notes ----------------------------------------------------------


def test_network_context_for_one_and_several_announcers():
    one = {
        "number": 64500,
        "orgName": "Example Net",
        "prefix": "192.0.2.0/24",
        "isAnycast": True,
        "rpkiStatus": "valid",
        "threatLevel": "LOW",
        "threatScore": 12.0,
    }
    content = notes.network_context([one], ["192.0.2.0/24", "192.0.0.0/16"])
    assert content.splitlines() == [
        "Announced by: AS64500 (Example Net)",
        "Announced prefix: 192.0.2.0/24",
        "Routing: anycast, RPKI valid",
        "Prefix threat level: LOW (score 12)",
        "Registered prefix: 192.0.0.0/16",
    ]
    both = notes.network_context([one, {"number": 64501, "isMoas": True}], [])
    assert both.startswith("Announced by 2 networks:")
    assert "  - AS64501\n    Routing: announced by several networks (MOAS)" in both
    assert notes.network_context([], []) == ""


def test_as_profile():
    content = notes.as_profile(
        {
            "orgName": "Example Net",
            "listedIps": 1103,
            "densityRatio": 0.00041,
            "memberMaxThreatLevel": "NONE",
        }
    )
    assert content.splitlines() == [
        "Operator: Example Net",
        "Addresses on threat lists: 1,103 (0.041% of announced)",
    ]


@pytest.mark.parametrize("value", [None, 0, -1, True, "1797928645000", 1e300])
def test_iso_time_ignores_unusable_values(value):
    assert notes.iso_time(value) is None


def test_threat_feed_without_a_class_is_not_called_harmless():
    content = notes.threat_evidence(
        {"verdictLevel": "NONE", "feeds": [{"name": "Feed X", "isThreat": True}]}
    )
    assert "Whisper did not say which" in content and "Feed X" in content
    assert "not about threats" not in content


def test_unread_threat_sources_are_named():
    content = notes.threat_evidence(
        {"feeds": [], "coverage": {"feeds": "unavailable", "actors": "sparse"}}
    )
    assert "could not read its feeds data" in content


def test_explain_alone_still_says_what_none_means():
    rows = {"whisper.explain": [{"level": "NONE", "coverage": "unassessed"}]}
    content = notes.catalog_assessment(rows, ["whisper.explain"])
    assert "not the same as clean" in content
