"""Tests for the Kaspersky Master IOC report identity (issue #8004)."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import stix2
from kaspersky.master_ioc.builder import IndicatorGroupBundleBuilder
from kaspersky.master_ioc.importer import MasterIOCImporter
from kaspersky.models import OpenIOCCSVIndicator
from pycti import Identity, Report
from tests_connector.test_report_identity import make_publication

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


def _make_importer(csv_content_by_run: list, publications=None) -> MasterIOCImporter:
    helper = MagicMock()
    helper.connect_confidence_level = 50

    client = MagicMock()
    client.get_master_ioc.side_effect = csv_content_by_run
    client.get_publications.return_value = publications or []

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


def test_master_ioc_report_is_stable_when_the_earliest_row_leaves_the_file():
    """#8004: dropping the oldest row of a publication does not move its Report."""
    first_run_csv = "\n".join(
        [
            _CSV_HEADER,
            f"1,{_PUBLICATION},{_HASH_EARLIEST},2024-01-05,md5Hash",
            f"2,{_PUBLICATION},{_HASH_FIRST_ROW},2024-01-20,md5Hash",
        ]
    )
    # Kaspersky removed the 2024-01-05 row and added a new IoC.
    second_run_csv = "\n".join(
        [
            _CSV_HEADER,
            f"2,{_PUBLICATION},{_HASH_FIRST_ROW},2024-01-20,md5Hash",
            f"3,{_PUBLICATION},{_HASH_NEW},2024-02-02,md5Hash",
        ]
    )
    importer = _make_importer([first_run_csv, second_run_csv])

    state = dict(importer.run({}))
    first_report = _get_report(_sent_bundle(importer))

    state[MasterIOCImporter._LATEST_MASTER_IOC_TIMESTAMP] = 1706745600
    importer.run(state)
    second_report = _get_report(_sent_bundle(importer))

    assert second_report["id"] == first_report["id"]
    assert second_report["published"].startswith("2024-01-05T00:00:00")
    assert state[MasterIOCImporter._MASTER_REPORT_PUBLISHED] == {
        _PUBLICATION: "2024-01-05T00:00:00"
    }


def test_master_ioc_report_is_the_publication_report():
    """#8004: the Master IoC Report gets the ID of the `publication` Report."""
    publication = make_publication(
        "Monthly APT activity report – June 2026",
        datetime(2026, 7, 2, 14, 57, 12, tzinfo=timezone.utc),
    )
    csv = "\n".join(
        [
            _CSV_HEADER,
            f"1,Monthly APT activity report -- June 2026,{_HASH_NEW},2026-07-10,md5Hash",
        ]
    )
    importer = _make_importer([csv], publications=[publication])

    state = importer.run({})

    report = _get_report(_sent_bundle(importer))
    assert report["id"] == Report.generate_id(publication.name, publication.published)
    assert report["name"] == publication.name
    assert report["published"].startswith("2026-07-02T14:57:12")
    # The indicators keep the publication name of the Master IoC file.
    indicator = next(
        o for o in _sent_bundle(importer)["objects"] if o["type"] == "indicator"
    )
    assert indicator["description"] == "Monthly APT activity report -- June 2026"
    assert state[MasterIOCImporter._MASTER_REPORT_PUBLISHED] == {}


def test_master_ioc_without_new_indicators_does_not_list_publications():
    """No group to import: no call to the publication list."""
    csv = "\n".join([_CSV_HEADER, f"1,{_PUBLICATION},{_HASH_NEW},2024-01-05,md5Hash"])
    importer = _make_importer([csv])

    state = importer.run({MasterIOCImporter._LATEST_MASTER_IOC_TIMESTAMP: 1706745600})

    importer.client.get_publications.assert_not_called()
    importer.helper.send_stix2_bundle.assert_not_called()
    assert state[MasterIOCImporter._MASTER_REPORT_PUBLISHED] == {}


def test_master_ioc_keeps_pinned_dates_of_other_reports():
    """Pinned dates of reports absent from this run are kept in the state."""
    csv = "\n".join([_CSV_HEADER, f"1,{_PUBLICATION},{_HASH_NEW},2024-01-05,md5Hash"])
    importer = _make_importer([csv])

    state = importer.run(
        {MasterIOCImporter._MASTER_REPORT_PUBLISHED: {"Other": "2023-01-01T00:00:00"}}
    )

    assert state[MasterIOCImporter._MASTER_REPORT_PUBLISHED] == {
        "Other": "2023-01-01T00:00:00",
        _PUBLICATION: "2024-01-05T00:00:00",
    }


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
