"""Items that cannot be converted are skipped with a warning, the run goes on."""

import logging
from unittest.mock import MagicMock

import pytest
from crowdstrike_feeds_connector.actor.importer import ActorImporter
from crowdstrike_feeds_connector.malware.importer import MalwareImporter
from crowdstrike_feeds_connector.report.builder import ReportBundleBuilder
from crowdstrike_feeds_connector.report.importer import ReportImporter


def _importer(importer_cls):
    importer = importer_cls.__new__(importer_cls)
    importer.helper = MagicMock()
    return importer


def test_actor_without_or_with_invalid_last_modified_date_is_skipped():
    importer = _importer(ActorImporter)
    importer._process_actor = MagicMock()
    actors = [
        {"last_modified_date": None},
        {"last_modified_date": "not-a-timestamp"},
        {"last_modified_date": 1700000000},
    ]

    latest = importer._process_actors(actors)

    assert importer._process_actor.call_count == 3
    assert importer.helper.log_warning.call_count == 2
    importer.helper.log_error.assert_not_called()
    assert latest is not None


def test_actor_malware_conversion_failure_is_a_warning():
    importer = _importer(ActorImporter)
    importer.author = MagicMock()
    importer.tlp_marking = MagicMock()
    # not iterable: the conversion fails with a TypeError
    actor = {"id": "actor-1", "name": "ACTOR", "uses_threats": 5}

    assert importer._get_and_create_malware(actor) == []

    importer.helper.connector_logger.warning.assert_called_once()
    importer.helper.connector_logger.error.assert_not_called()


def test_malware_without_last_updated_is_skipped():
    importer = _importer(MalwareImporter)
    importer._process_single_malware = MagicMock()
    malware_list = [
        {"id": "m-1", "name": "MALWARE", "last_updated": None},
        {"id": "m-2", "name": "OTHER", "last_updated": 1700000000},
    ]

    latest = importer._process_malware(malware_list)

    assert importer._process_single_malware.call_count == 2
    importer.helper.log_warning.assert_called_once()
    importer.helper.log_error.assert_not_called()
    assert latest is not None


def test_malware_ttps_conversion_failure_is_a_warning():
    importer = _importer(MalwareImporter)
    importer.author = MagicMock()
    importer.tlp_marking = MagicMock()
    # a TTP that is not a mapping: the conversion fails with an AttributeError
    malware = {"id": "m-1", "name": "MALWARE", "mitre": [5]}

    assert importer._get_and_create_attack_patterns(malware) == []

    importer.helper.connector_logger.warning.assert_called_once()
    importer.helper.connector_logger.error.assert_not_called()


def test_report_without_last_modified_date_is_skipped():
    importer = _importer(ReportImporter)
    importer._process_report = MagicMock()
    reports = [
        {"id": 1, "name": "no date", "last_modified_date": None},
        {"id": 2, "name": "dated", "last_modified_date": 1700000000},
    ]

    latest = importer._process_reports(reports)

    assert importer._process_report.call_count == 2
    importer.helper.log_warning.assert_called_once()
    importer.helper.log_error.assert_not_called()
    assert latest is not None


def test_report_observable_creation_failure_is_skipped_with_a_warning():
    importer = _importer(ReportImporter)
    importer.report_extract_iocs = ["ipv4"]
    importer.author = MagicMock()
    importer.tlp_marking = MagicMock()
    importer._get_report_text_content = MagicMock(return_value="seen 8.8.8.8 here")
    failing_factory = MagicMock(side_effect=ValueError("invalid value"))
    importer._IOC_OBSERVABLE_FACTORIES = {"ipv4": failing_factory}

    assert importer._extract_iocs_from_report({"name": "report"}) == []

    failing_factory.assert_called_once()
    importer.helper.log_warning.assert_called_once()
    importer.helper.log_error.assert_not_called()


def test_report_observable_unexpected_error_is_raised():
    importer = _importer(ReportImporter)
    importer.report_extract_iocs = ["ipv4"]
    importer.author = MagicMock()
    importer.tlp_marking = MagicMock()
    importer._get_report_text_content = MagicMock(return_value="seen 8.8.8.8 here")
    importer._IOC_OBSERVABLE_FACTORIES = {"ipv4": MagicMock(side_effect=KeyError("x"))}

    with pytest.raises(KeyError):
        importer._extract_iocs_from_report({"name": "report"})


def _report_builder(actor_builder_cls, actors) -> ReportBundleBuilder:
    builder = ReportBundleBuilder.__new__(ReportBundleBuilder)
    builder.report = {"actors": actors}
    builder.related_actor_builder_cls = actor_builder_cls
    builder.author = MagicMock()
    builder.source_name = "CrowdStrike"
    builder.object_markings = []
    builder.confidence_level = 80
    return builder


def test_report_actor_conversion_failure_is_skipped_with_a_warning(caplog):
    intrusion_set = MagicMock()
    actor_builder_cls = MagicMock()
    actor_builder_cls.side_effect = [
        ValueError("missing name"),
        MagicMock(build=MagicMock(return_value=intrusion_set)),
    ]
    builder = _report_builder(actor_builder_cls, [{"id": 1}, {"id": 2}])

    with caplog.at_level(logging.WARNING):
        result = builder._create_intrusion_sets()

    assert result == [intrusion_set]
    assert [r.levelno for r in caplog.records] == [logging.WARNING]


def test_report_actor_unexpected_error_is_raised():
    actor_builder_cls = MagicMock(side_effect=KeyError("name"))
    builder = _report_builder(actor_builder_cls, [{"id": 1}])

    with pytest.raises(KeyError):
        builder._create_intrusion_sets()
