"""Tests for the Kaspersky Master YARA report identity (issue #8004)."""

import json
from datetime import datetime, timedelta, timezone
from typing import List
from unittest.mock import MagicMock

import pytest
import stix2
from kaspersky.master_yara.builder import YaraRuleGroupBundleBuilder
from kaspersky.master_yara.importer import MasterYaraImporter
from kaspersky.models import YaraRule
from pycti import Identity, Report

_REPORT_NAME = "APT campaign report"


def _rule_text(name: str, report: str = None, last_modified: str = None) -> str:
    meta = [f'description = "{name} description"']
    if report is not None:
        meta.append(f'report = "{report}"')
    if last_modified is not None:
        meta.append(f'last_modified = "{last_modified}"')
    meta_lines = "\n".join(f"        {line}" for line in meta)
    return (
        f"rule {name}\n"
        "{\n"
        "    meta:\n"
        f"{meta_lines}\n"
        "    condition:\n"
        "        true\n"
        "}\n"
    )


def _make_author() -> stix2.Identity:
    return stix2.Identity(
        id=Identity.generate_id("Kaspersky", "organization"),
        name="Kaspersky",
        identity_class="organization",
    )


def _make_importer(
    master_yara: str, include_report: bool = True, new_rule_names: List[str] = None
) -> MasterYaraImporter:
    helper = MagicMock()
    helper.connect_confidence_level = 50

    client = MagicMock()
    client.get_master_yara.return_value = master_yara

    importer = MasterYaraImporter(
        helper,
        client,
        _make_author(),
        stix2.TLP_AMBER,
        master_yara_fetch_weekday=None,
        master_yara_include_report=include_report,
        master_yara_report_type="threat-report",
        master_yara_report_status=1,
    )

    # The real updater queries OpenCTI through `helper.api`.
    importer.yara_rule_updater = MagicMock()
    importer.yara_rule_updater.update_existing.side_effect = lambda rules: [
        rule for rule in rules if new_rule_names is None or rule.name in new_rule_names
    ]
    return importer


def _sent_bundle(importer: MasterYaraImporter) -> dict:
    serialized_bundle = importer.helper.send_stix2_bundle.call_args.args[0]
    return json.loads(serialized_bundle)


def _objects_of_type(bundle: dict, object_type: str) -> List[dict]:
    return [o for o in bundle["objects"] if o["type"] == object_type]


@pytest.fixture
def moving_now(monkeypatch):
    """Make the builder clock return a different value on each call."""
    clock = {"now": datetime(2025, 6, 1, tzinfo=timezone.utc)}

    def _datetime_utc_now() -> datetime:
        clock["now"] += timedelta(days=1)
        return clock["now"]

    monkeypatch.setattr(
        "kaspersky.master_yara.builder.datetime_utc_now", _datetime_utc_now
    )


def test_master_yara_report_is_stable_between_runs(moving_now):
    """#8004: a later run adds the new rules to the same Report, not a new one."""
    # The earliest `last_modified` is not on the first rule of the report.
    master_yara = _rule_text("apt_new", _REPORT_NAME, "2024-03-10") + _rule_text(
        "apt_old", _REPORT_NAME, "2024-01-05"
    )

    # Run 1 imports every rule, run 2 only the one added since (the other is
    # already in OpenCTI).
    importer = _make_importer(master_yara)
    importer.run({})
    first_report = _objects_of_type(_sent_bundle(importer), "report")[0]

    importer = _make_importer(master_yara, new_rule_names=["apt_new"])
    importer.run({MasterYaraImporter._LATEST_MASTER_YARA_TIMESTAMP: 1706745600})
    bundle = _sent_bundle(importer)
    second_report = _objects_of_type(bundle, "report")[0]

    assert second_report["id"] == first_report["id"]
    assert second_report["id"] == Report.generate_id(
        _REPORT_NAME, datetime(2024, 1, 5, tzinfo=timezone.utc)
    )
    assert first_report["published"].startswith("2024-01-05T00:00:00")
    assert second_report["published"].startswith("2024-01-05T00:00:00")

    indicators = _objects_of_type(bundle, "indicator")
    assert [i["name"] for i in indicators] == ["apt_new"]
    assert second_report["object_refs"] == [indicators[0]["id"]]


def test_master_yara_group_without_date_has_no_report(moving_now):
    """#8004: no rule date means no stable `published`: no Report, only a warning."""
    master_yara = _rule_text("apt_no_date", _REPORT_NAME, "-")
    importer = _make_importer(master_yara)

    importer.run({})

    bundle = _sent_bundle(importer)
    assert _objects_of_type(bundle, "report") == []
    assert [i["name"] for i in _objects_of_type(bundle, "indicator")] == ["apt_no_date"]

    warning = importer.helper.connector_logger.warning
    warning.assert_called_once()
    message = warning.call_args.args[0]
    assert _REPORT_NAME not in message
    assert _REPORT_NAME in warning.call_args.kwargs["meta"].values()


def test_master_yara_group_with_dated_and_undated_rules_uses_dated_rule(moving_now):
    """#8004: an undated rule after a dated one in a group does not break the date."""
    master_yara = _rule_text("apt_dated", _REPORT_NAME, "2024-03-10") + _rule_text(
        "apt_no_date", _REPORT_NAME, "-"
    )
    importer = _make_importer(master_yara)

    importer.run({})

    bundle = _sent_bundle(importer)
    reports = _objects_of_type(bundle, "report")
    assert len(reports) == 1
    assert reports[0]["published"].startswith("2024-03-10T00:00:00")
    assert len(_objects_of_type(bundle, "indicator")) == 2


def test_master_yara_group_without_report_name_is_not_warned(moving_now):
    """#8004: a rule without a report name never had a Report and logs no warning."""
    importer = _make_importer(_rule_text("apt_no_report", None, "2024-01-05"))

    importer.run({})

    bundle = _sent_bundle(importer)
    assert _objects_of_type(bundle, "report") == []
    assert len(_objects_of_type(bundle, "indicator")) == 1
    importer.helper.connector_logger.warning.assert_not_called()


def test_master_yara_without_include_report_is_unchanged(moving_now):
    """#8004: with `include_report` off there is no Report and no warning."""
    importer = _make_importer(
        _rule_text("apt_no_date", _REPORT_NAME, "-"), include_report=False
    )

    importer.run({})

    bundle = _sent_bundle(importer)
    assert _objects_of_type(bundle, "report") == []
    assert len(_objects_of_type(bundle, "indicator")) == 1
    importer.helper.connector_logger.warning.assert_not_called()


def test_yara_rule_group_bundle_builder_report_id_uses_report_published():
    """#8004: the Report ID is derived from the name and `report_published`."""
    report_published = datetime(2024, 1, 5, tzinfo=timezone.utc)
    rule = YaraRule(
        name="apt_rule",
        description="desc",
        report=_REPORT_NAME,
        last_modified="2024-03-10",
        rule="rule apt_rule { condition: true }",
    )

    bundle = YaraRuleGroupBundleBuilder(
        _REPORT_NAME,
        [rule],
        _make_author(),
        [stix2.TLP_AMBER],
        "Kaspersky",
        50,
        True,
        "threat-report",
        1,
        report_published,
    ).build()

    report = next(o for o in bundle.objects if o["type"] == "report")
    assert report.id == Report.generate_id(_REPORT_NAME, report_published)
    assert report.published == report_published
