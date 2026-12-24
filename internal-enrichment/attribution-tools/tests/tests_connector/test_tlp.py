from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from connector.connector import AttributionToolsConnector
from connectors_sdk.models.enums import TLPLevel


class _Reached(Exception):
    """Raised by the fake data export: the TLP check let the incident through."""


def _connector(max_tlp: TLPLevel) -> AttributionToolsConnector:
    connector = AttributionToolsConnector.__new__(AttributionToolsConnector)
    connector.config = SimpleNamespace(connector=SimpleNamespace(max_tlp=max_tlp))
    connector.dataexport = MagicMock()
    connector.dataexport.export_entity.side_effect = _Reached
    return connector


def _data(*tlps: str) -> dict:
    markings = [{"definition_type": "TLP", "definition": tlp} for tlp in tlps]
    markings.append({"definition_type": "PAP", "definition": "PAP:RED"})
    return {
        "enrichment_entity": {"standard_id": "incident--1", "objectMarking": markings}
    }


@pytest.mark.parametrize(
    "tlps",
    [
        pytest.param(("TLP:RED", "TLP:GREEN"), id="red_then_green"),
        pytest.param(("TLP:GREEN", "TLP:RED"), id="green_then_red"),
        pytest.param(("TLP:AMBER+STRICT",), id="amber_strict_above_amber"),
    ],
)
def test_process_message_should_reject_when_any_tlp_exceeds_max(tlps):
    connector = _connector(TLPLevel.AMBER)

    with pytest.raises(ValueError, match="greater than MAX TLP"):
        connector._process_message(_data(*tlps))


@pytest.mark.parametrize(
    "tlps",
    [
        pytest.param((), id="no_marking"),
        pytest.param(("TLP:AMBER", "TLP:GREEN"), id="amber_then_green"),
        pytest.param(("TLP:GREEN", "TLP:AMBER"), id="green_then_amber"),
    ],
)
def test_process_message_should_accept_when_all_tlps_within_max(tlps):
    connector = _connector(TLPLevel.AMBER)

    with pytest.raises(_Reached):
        connector._process_message(_data(*tlps))
