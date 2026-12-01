"""Tests for the Kaspersky Master IOC report identity (issue #8004)."""

import json
from datetime import datetime
from unittest.mock import MagicMock

import stix2
from kaspersky.master_ioc.builder import IndicatorGroupBundleBuilder
from kaspersky.master_ioc.importer import MasterIOCImporter
from kaspersky.models import OpenIOCCSVIndicator
from pycti import Identity, Report

_PUBLICATION = "APT campaign report"
_HASH_EARLIEST = "a" * 32
_HASH_FIRST_ROW = "b" * 32
_HASH_NEW = "c" * 32

_CSV_HEADER = "uid,publication,indicator,detection_date,indicator_type"


def _make_author() -> stix2.Identity:
    return stix2.Identity(
        id=Identity.generate_id("Kaspersky", "organization"),
        name="Kaspersky",
        identity_class="organization",
    )


def _make_importer(csv_content_by_run: list) -> MasterIOCImporter:
    helper = MagicMock()
    helper.connect_confidence_level = 50

    client = MagicMock()
    client.get_master_ioc.side_effect = csv_content_by_run

    return MasterIOCImporter(
        helper,
        client,
        _make_author(),
        stix2.TLP_AMBER,
        create_observables=True,
        create_indicators=True,
        master_ioc_fetch_weekday=None,
        master_ioc_excluded_ioc_indicator_types=set(),
        master_ioc_report_type="threat-report",
        master_ioc_report_status=1,
    )


def _sent_bundle(importer: MasterIOCImporter) -> dict:
    serialized_bundle = importer.helper.send_stix2_bundle.call_args.args[0]
    return json.loads(serialized_bundle)


def _get_report(bundle: dict) -> dict:
    reports = [o for o in bundle["objects"] if o["type"] == "report"]
    assert len(reports) == 1
    return reports[0]


def test_master_ioc_report_is_stable_between_runs():
    """#8004: a later run adds the new IoCs to the same Report, not a new one."""
    # The earliest detection date of the publication is not on its first row.
    first_run_csv = "\n".join(
        [
            _CSV_HEADER,
            f"1,{_PUBLICATION},{_HASH_FIRST_ROW},2024-01-20,md5Hash",
            f"2,{_PUBLICATION},{_HASH_EARLIEST},2024-01-05,md5Hash",
        ]
    )
    second_run_csv = "\n".join(
        [
            first_run_csv,
            f"3,{_PUBLICATION},{_HASH_NEW},2024-02-02,md5Hash",
        ]
    )
    importer = _make_importer([first_run_csv, second_run_csv])

    state = importer.run({})
    first_report = _get_report(_sent_bundle(importer))

    last_run_timestamp = 1706745600  # 2024-02-01T00:00:00Z
    importer.run({MasterIOCImporter._LATEST_MASTER_IOC_TIMESTAMP: last_run_timestamp})
    bundle = _sent_bundle(importer)
    second_report = _get_report(bundle)

    assert state
    assert importer.helper.send_stix2_bundle.call_count == 2
    assert second_report["id"] == first_report["id"]

    earliest_detection_date = datetime(2024, 1, 5)
    for report in (first_report, second_report):
        assert report["published"].startswith("2024-01-05T00:00:00")
        assert report["created"].startswith("2024-01-05T00:00:00")
        assert report["id"] == Report.generate_id(_PUBLICATION, earliest_detection_date)

    new_indicator_ids = [
        o["id"]
        for o in bundle["objects"]
        if o["type"] == "indicator" and o["name"] == _HASH_NEW
    ]
    assert len(new_indicator_ids) == 1
    assert new_indicator_ids[0] in second_report["object_refs"]


def test_indicator_group_bundle_builder_report_id_uses_report_published():
    """#8004: the Report ID is derived from the name and `report_published`."""
    report_published = datetime(2024, 1, 5)
    group_indicators = [
        OpenIOCCSVIndicator(
            id="1",
            publication=_PUBLICATION,
            indicator=_HASH_FIRST_ROW,
            detection_date=datetime(2024, 1, 20),
            indicator_type="md5Hash",
        ),
    ]

    bundle = IndicatorGroupBundleBuilder(
        _PUBLICATION,
        group_indicators,
        _make_author(),
        "Kaspersky",
        [stix2.TLP_AMBER],
        True,
        True,
        50,
        "threat-report",
        1,
        report_published,
    ).build()

    report = next(o for o in bundle.objects if o["type"] == "report")
    assert report.id == Report.generate_id(_PUBLICATION, report_published)
    assert report.published == report.created == report.modified
