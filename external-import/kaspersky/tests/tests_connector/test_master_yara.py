"""Tests for the Kaspersky Master YARA report identity (issue #8004)."""

import json
from datetime import datetime, timedelta, timezone
from typing import List
from unittest.mock import MagicMock

import pytest
import stix2
from kaspersky.master_ioc.importer import MasterIOCImporter
from kaspersky.master_yara.builder import YaraRuleGroupBundleBuilder
from kaspersky.master_yara.importer import MasterYaraImporter
from kaspersky.models import YaraRule
from pycti import Identity, Report
from tests_connector.test_report_identity import make_publication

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
    master_yara: str,
    include_report: bool = True,
    new_rule_names: List[str] = None,
    publications: list = None,
) -> MasterYaraImporter:
    helper = MagicMock()
    helper.connect_confidence_level = 50

    client = MagicMock()
    client.get_master_yara.return_value = master_yara
    client.get_publications.return_value = publications or []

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


@pytest.mark.parametrize("last_modified", ["-", "sometime"])
def test_master_yara_group_without_date_keeps_its_first_report(
    moving_now, monkeypatch, last_modified
):
    """#8004: an undated group gets a Report dated on its first run, then kept."""
    monkeypatch.setattr(
        "kaspersky.report_identity.datetime_utc_now",
        lambda: datetime(2026, 12, 7, tzinfo=timezone.utc),
    )
    master_yara = _rule_text("apt_no_date", _REPORT_NAME, last_modified)
    importer = _make_importer(master_yara)
    state = importer.run({})
    first_report = _objects_of_type(_sent_bundle(importer), "report")[0]

    # A week later, with the state of the first run.
    monkeypatch.setattr(
        "kaspersky.report_identity.datetime_utc_now",
        lambda: datetime(2026, 12, 14, tzinfo=timezone.utc),
    )
    importer = _make_importer(
        master_yara + _rule_text("apt_no_date_2", _REPORT_NAME, last_modified),
        new_rule_names=["apt_no_date_2"],
    )
    importer.run(state)
    second_report = _objects_of_type(_sent_bundle(importer), "report")[0]

    assert second_report["id"] == first_report["id"]
    assert second_report["published"].startswith("2026-12-07T00:00:00")
    importer.helper.connector_logger.warning.assert_not_called()


def test_master_yara_report_is_stable_when_the_oldest_rule_is_updated(moving_now):
    """#8004: Kaspersky bumps `last_modified` of an updated rule: same Report."""
    first_yara = _rule_text("apt_old", _REPORT_NAME, "2026-10-01") + _rule_text(
        "apt_mid", _REPORT_NAME, "2026-11-01"
    )
    importer = _make_importer(first_yara)
    state = importer.run({})
    first_report = _objects_of_type(_sent_bundle(importer), "report")[0]

    # `apt_old` was updated (new `last_modified`) and `apt_new` was added.
    second_yara = (
        _rule_text("apt_old", _REPORT_NAME, "2026-12-05")
        + _rule_text("apt_mid", _REPORT_NAME, "2026-11-01")
        + _rule_text("apt_new", _REPORT_NAME, "2026-12-05")
    )
    importer = _make_importer(second_yara, new_rule_names=["apt_new"])
    importer.run(state)
    second_report = _objects_of_type(_sent_bundle(importer), "report")[0]

    assert second_report["id"] == first_report["id"]
    assert second_report["published"].startswith("2026-10-01T00:00:00")


def test_master_yara_report_is_the_publication_report(moving_now):
    """#8004: the Master YARA Report gets the ID of the `publication` Report."""
    publication = make_publication(
        "APT campaign report", datetime(2024, 1, 2, 9, 30, tzinfo=timezone.utc)
    )
    importer = _make_importer(
        _rule_text("apt_rule", " APT campaign report ", "2024-03-10"),
        publications=[publication],
    )

    importer.run({})

    report = _objects_of_type(_sent_bundle(importer), "report")[0]
    assert report["id"] == Report.generate_id(publication.name, publication.published)
    assert report["published"].startswith("2024-01-02T09:30:00")


def test_master_ioc_and_master_yara_share_the_date_of_an_unmatched_report(
    moving_now,
):
    """#8004: both scopes give the same Report to a name with no publication."""
    ioc_importer = MasterIOCImporter(
        _make_importer("").helper,
        MagicMock(),
        _make_author(),
        stix2.TLP_AMBER,
        create_observables=True,
        create_indicators=True,
        master_ioc_fetch_weekday=None,
        master_ioc_excluded_ioc_indicator_types=set(),
        master_ioc_report_type="threat-report",
        master_ioc_report_status=1,
    )
    ioc_importer.client.get_publications.return_value = []
    ioc_importer.client.get_master_ioc.return_value = "\n".join(
        [
            "uid,publication,indicator,detection_date,indicator_type",
            f"1,{_REPORT_NAME},{'a' * 32},2024-02-01,md5Hash",
        ]
    )
    # The connector passes the state updated by each importer to the next one.
    state = dict(ioc_importer.run({}))
    ioc_report = _objects_of_type(_sent_bundle(ioc_importer), "report")[0]

    yara_importer = _make_importer(_rule_text("apt_rule", _REPORT_NAME, "2024-01-05"))
    state.update(yara_importer.run(state))
    yara_report = _objects_of_type(_sent_bundle(yara_importer), "report")[0]

    assert yara_report["id"] == ioc_report["id"]
    assert yara_report["published"].startswith("2024-02-01T00:00:00")


def test_master_yara_keeps_pinned_dates_recoverable_when_a_send_fails(
    moving_now, monkeypatch
):
    """#8004: the date of a Report already sent survives a later failure."""
    monkeypatch.setattr(
        "kaspersky.report_identity.datetime_utc_now",
        lambda: datetime(2026, 12, 7, tzinfo=timezone.utc),
    )
    importer = _make_importer(
        _rule_text("apt_a", "Report A", "-") + _rule_text("apt_b", "Report B", "-")
    )
    importer.helper.send_stix2_bundle.side_effect = [None, RuntimeError("down")]

    with pytest.raises(RuntimeError):
        importer.start("work-id", {})

    assert importer.recoverable_state == {
        MasterYaraImporter._MASTER_REPORT_PUBLISHED: {
            "Report A": "2026-12-07T00:00:00+00:00",
            "Report B": "2026-12-07T00:00:00+00:00",
        }
    }
    assert MasterYaraImporter._LATEST_MASTER_YARA_TIMESTAMP not in (
        importer.recoverable_state
    )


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
    importer.client.get_publications.assert_called_once()
    assert len(_objects_of_type(bundle, "indicator")) == 2


def test_master_yara_group_without_report_name_is_not_warned(moving_now):
    """#8004: a rule without a report name never had a Report and logs no warning."""
    importer = _make_importer(_rule_text("apt_no_report", None, "2024-01-05"))

    importer.run({})

    bundle = _sent_bundle(importer)
    assert _objects_of_type(bundle, "report") == []
    assert len(_objects_of_type(bundle, "indicator")) == 1
    importer.helper.connector_logger.warning.assert_not_called()
    importer.client.get_publications.assert_not_called()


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
    importer.client.get_publications.assert_not_called()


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


def test_yara_rule_group_bundle_builder_without_report_published_has_no_report():
    """#8004: without a `report_published` date the builder creates no Report."""
    rule = YaraRule(
        name="apt_rule",
        description="desc",
        report=_REPORT_NAME,
        last_modified=None,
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
        None,
    ).build()

    assert [o for o in bundle.objects if o["type"] == "report"] == []
    assert len([o for o in bundle.objects if o["type"] == "indicator"]) == 1
