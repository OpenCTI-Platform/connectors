from datetime import datetime, timezone

import pytest
from conftest import FAMILY_ID, PANEL_ID, VARIANT_ID, make_rule, make_rule_set
from connector.converter import RuleConverter
from connectors_sdk.models.enums import TLPLevel


def convert(rule_set, rule_id=FAMILY_ID, attack_patterns=True, **options):
    converter = RuleConverter(
        tlp_level=TLPLevel.CLEAR,
        git_ref="main",
        import_attack_patterns=attack_patterns,
        rules=rule_set.rules,
    )
    return [
        item.to_stix2_object()
        for item in converter.convert(rule_set.rules[rule_id], **options)
    ]


def of_type(objects, kind):
    return [item for item in objects if item["type"] == kind]


def test_indicator_carries_the_rule_unchanged():
    objects = convert(make_rule_set(make_rule()))
    indicator = objects[0]

    assert indicator["pattern"] == make_rule()
    assert indicator["pattern_type"] == "athar"
    assert indicator["x_opencti_stix_ids"] == [f"indicator--{FAMILY_ID}"]
    assert indicator["x_opencti_detection"] is False
    assert indicator["x_opencti_score"] == 80
    assert indicator["valid_from"] == datetime(2026, 11, 24, tzinfo=timezone.utc)
    assert "Jane Doe" in indicator["description"]
    assert "Detection Rule License 1.1" in indicator["description"]
    assert indicator["revoked"] is False


@pytest.mark.parametrize(
    "confidence, score", [("certain", 80), ("medium", 60), ("low", 30)]
)
def test_score_follows_confidence(confidence, score):
    objects = convert(make_rule_set(make_rule(confidence=confidence)))

    assert objects[0]["x_opencti_score"] == score


def test_indicates_the_software_and_the_techniques():
    objects = convert(make_rule_set(make_rule()))

    assert [m["name"] for m in of_type(objects, "malware")] == ["ARTEX"]
    assert of_type(objects, "tool") == []
    assert [
        (a["name"], a["x_mitre_id"]) for a in of_type(objects, "attack-pattern")
    ] == [("Tool", "T1588.002")]
    assert {r["relationship_type"] for r in of_type(objects, "relationship")} == {
        "indicates"
    }
    assert len(of_type(objects, "relationship")) == 2


def test_attack_patterns_can_be_left_out():
    objects = convert(make_rule_set(make_rule()), attack_patterns=False)

    assert of_type(objects, "attack-pattern") == []


def test_malware_panel_indicates_a_malware():
    rule = make_rule(category="malware-panel", family="meduza")

    objects = convert(make_rule_set(rule))

    assert [m["name"] for m in of_type(objects, "malware")] == ["Product of meduza"]


def test_variant_is_derived_from_its_family_and_shares_its_software():
    rules = make_rule_set(
        make_rule(family="zed"),
        make_rule(VARIANT_ID, title="Variant", family="zed", variant_of=FAMILY_ID),
    )

    objects = convert(rules, VARIANT_ID)

    derived = [
        r
        for r in of_type(objects, "relationship")
        if r["relationship_type"] == "derived-from"
    ]
    assert derived[0]["target_ref"] == convert(rules)[0]["id"]


def test_revoked_rule_keeps_its_id_and_gets_no_link():
    rules = make_rule_set(make_rule(PANEL_ID))
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)

    objects = convert(rules, PANEL_ID, revoked_at=now)

    assert len(objects) == 1
    assert objects[0]["revoked"] is True
    assert objects[0]["valid_until"] == now
    assert objects[0]["id"] == convert(rules, PANEL_ID)[0]["id"]


def test_a_technique_without_a_known_name_is_left_out():
    rule = make_rule().replace("attack.t1588.002", "attack.t9999")
    objects = convert(make_rule_set(rule))

    assert of_type(objects, "attack-pattern") == []


def test_a_revoked_rule_drops_the_score_so_the_platform_applies_it():
    objects = convert(make_rule_set(make_rule()), revoked_at=datetime.now(timezone.utc))

    assert objects[0]["revoked"] is True
    assert objects[0]["x_opencti_score"] == 0


def test_category_and_status_labels_are_prefixed():
    labels = convert(make_rule_set(make_rule()))[0]["labels"]

    assert labels == ["athar:offensive-tool", "athar:experimental"]
