"""Errors of the source are raised to the caller instead of being swallowed."""

from unittest.mock import MagicMock

import pytest
from crowdstrike_feeds_connector.actor.importer import ActorImporter
from crowdstrike_feeds_connector.connector import CrowdStrike
from crowdstrike_feeds_connector.rule.snort_suricata_master_importer import (
    SnortMasterImporter,
)
from crowdstrike_feeds_connector.rule.yara_master_importer import YaraMasterImporter
from crowdstrike_feeds_connector.vulnerability.importer import VulnerabilityImporter
from crowdstrike_feeds_services.utils import CrowdStrikeAPIError
from requests import RequestException


def _connector(*importers: MagicMock) -> CrowdStrike:
    connector = CrowdStrike.__new__(CrowdStrike)
    connector.helper = MagicMock()
    connector.helper.connect_name = "CrowdStrike"
    connector._current_unix_timestamp = MagicMock(return_value=1234567890)
    connector._load_state = MagicMock(return_value={})
    connector.importers = list(importers)
    return connector


def test_process_message_without_scope_raises_value_error():
    connector = _connector()

    with pytest.raises(ValueError, match="Scope"):
        connector.process_message()

    connector.helper.log_error.assert_called_once()


def test_process_message_stores_state_before_raising_failed_importers():
    failing = MagicMock()
    failing.name = "Actor"
    failing.start.side_effect = CrowdStrikeAPIError("Unauthorized", 401)
    working = MagicMock()
    working.name = "Malware"
    working.start.return_value = {"malware_latest": 1}
    connector = _connector(failing, working)
    connector._initiate_work = MagicMock(side_effect=["work-1", "work-2"])

    with pytest.raises(RuntimeError, match=r"Actor: Unauthorized"):
        connector.process_message()

    stored = [c.args[0] for c in connector.helper.set_state.call_args_list]
    assert stored[-1]["malware_latest"] == 1
    assert "last_run" in stored[-1]
    assert not any("actor_latest" in state for state in stored)


def test_unexpected_error_of_process_message_is_raised():
    connector = _connector(MagicMock())
    connector._load_state = MagicMock(side_effect=OSError("state unreadable"))

    with pytest.raises(OSError, match="state unreadable"):
        connector.process_message()

    connector.helper.log_error.assert_called_once()


def test_vulnerability_details_error_is_raised():
    importer = VulnerabilityImporter.__new__(VulnerabilityImporter)
    importer.helper = MagicMock()
    importer.vulnerabilities_api_cs = MagicMock()
    importer.vulnerabilities_api_cs.get_vulnerabilities.side_effect = (
        CrowdStrikeAPIError("Server error", 500)
    )

    with pytest.raises(CrowdStrikeAPIError, match="Server error"):
        importer._get_vulnerability_details(["id-1"])

    importer.helper.log_error.assert_called_once()


def test_actor_attack_patterns_error_is_raised():
    importer = ActorImporter.__new__(ActorImporter)
    importer.helper = MagicMock()
    importer.actors_api_cs = MagicMock()
    importer.actors_api_cs.query_mitre_attacks.side_effect = CrowdStrikeAPIError(
        "Server error", 500
    )

    with pytest.raises(CrowdStrikeAPIError, match="Server error"):
        importer._get_and_create_attack_patterns({"id": "actor-1", "name": "ACTOR"})

    importer.helper.connector_logger.error.assert_called_once()


@pytest.mark.parametrize("importer_cls", [YaraMasterImporter, SnortMasterImporter])
def test_rule_reports_fetch_error_is_raised(importer_cls):
    importer = importer_cls.__new__(importer_cls)
    importer.helper = MagicMock()
    importer.report_fetcher = MagicMock()
    importer.report_fetcher.get_by_codes.side_effect = RequestException("timeout")

    with pytest.raises(RequestException, match="timeout"):
        importer._get_reports_by_code(["report-1"])

    importer.helper.log_error.assert_called_once()
