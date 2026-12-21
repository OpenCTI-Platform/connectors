"""TLP check of the SophosLabs Intelix connector."""

import itertools
from unittest.mock import MagicMock, patch

import pytest
from connectors_sdk.models.enums import TLPLevel
from main import ConnectorStart


def _connector(max_tlp: TLPLevel) -> ConnectorStart:
    settings = MagicMock()
    settings.connector.max_tlp = max_tlp
    settings.intelix.client_secret.get_secret_value.return_value = "secret"
    settings.intelix.region_uri = "https://us.api.labs.sophos.com"
    with patch.object(ConnectorStart, "_get_token", return_value="token"):
        return ConnectorStart(settings=settings, helper=MagicMock())


def _data(*tlps: str) -> dict:
    return {
        "enrichment_entity": {
            "standard_id": "domain-name--1",
            "observable_value": "example.com",
            "entity_type": "Domain-Name",
            "objectMarking": [
                {"definition_type": "TLP", "definition": tlp} for tlp in tlps
            ]
            + [{"definition_type": "PAP", "definition": "PAP:RED"}],
        }
    }


@pytest.mark.parametrize(
    "tlps",
    [(), ("TLP:CLEAR",), ("TLP:AMBER",), ("TLP:GREEN", "TLP:AMBER")],
)
def test_entity_at_or_below_max_tlp_is_enriched(tlps):
    connector = _connector(TLPLevel.AMBER)
    connector._send_knowledge = MagicMock(return_value="ok")
    with patch("main.intelixlookup", return_value={}) as lookup:
        assert connector._process_message(_data(*tlps)) == "ok"
    lookup.assert_called_once()


@pytest.mark.parametrize(
    "tlps",
    list(itertools.permutations(["TLP:GREEN", "TLP:RED"]))
    + [("TLP:AMBER+STRICT",), ("TLP:EX:CHEMICAL",)],
)
def test_entity_above_max_tlp_is_refused(tlps):
    connector = _connector(TLPLevel.AMBER)
    with patch("main.intelixlookup") as lookup:
        with pytest.raises(ValueError, match="greater than MAX TLP"):
            connector._process_message(_data(*tlps))
    lookup.assert_not_called()
