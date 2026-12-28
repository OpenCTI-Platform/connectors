"""Connector wiring tests for the UnpacMe enrichment connector."""

from typing import Any
from unittest.mock import MagicMock

import pytest
from connector import ConnectorSettings, UnpacMeConnector


def _settings(unpac_me: dict[str, Any], connector: dict[str, Any] | None = None):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080/", "token": "test-token"},
                    "connector": connector or {},
                    "unpac_me": unpac_me,
                }
            )

    return FakeConnectorSettings()


def _connector(**kwargs) -> UnpacMeConnector:
    helper = MagicMock()
    helper.api.identity.create.return_value = {"standard_id": "identity--x"}
    return UnpacMeConnector(config=_settings(**kwargs), helper=helper)


def test_connector_reads_settings():
    connector = _connector(
        unpac_me={
            "api_key": "key",
            "private": True,
            "less_noise": True,
            "family_color": "#111111",
            "tag_color": "#222222",
        }
    )

    assert connector.octi_api_url == "http://localhost:8080"
    assert connector.private is True
    assert connector.less_noise is True
    assert connector.family_color == "#111111"
    # Previously read from UNPAC_ME_FAMILY_COLOR by mistake.
    assert connector.default_tag_color == "#222222"


def _message(tlp: str | None) -> dict:
    markings = [{"definition_type": "TLP", "definition": tlp}] if tlp else []
    return {
        "enrichment_entity": {
            "entity_type": "Artifact",
            "observable_value": "sample",
            "objectMarking": markings,
        }
    }


@pytest.mark.parametrize("tlp", [None, "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"])
def test_message_within_max_tlp_is_processed(tlp):
    connector = _connector(unpac_me={"api_key": "key"})
    connector._process_observable = MagicMock(return_value="ok")

    assert connector._process_message(_message(tlp)) == "ok"


def test_message_above_max_tlp_is_rejected():
    connector = _connector(unpac_me={"api_key": "key"})
    connector._process_observable = MagicMock()

    with pytest.raises(ValueError, match="MAX TLP"):
        connector._process_message(_message("TLP:RED"))
    connector._process_observable.assert_not_called()


def test_connector_max_tlp_is_honored():
    connector = _connector(unpac_me={"api_key": "key"}, connector={"max_tlp": "red"})
    connector._process_observable = MagicMock(return_value="ok")

    assert connector._process_message(_message("TLP:RED")) == "ok"


@pytest.mark.parametrize(
    "tlps", [["TLP:RED", "TLP:GREEN"], ["TLP:GREEN", "TLP:RED"]], ids=str
)
def test_message_with_any_marking_above_max_tlp_is_rejected(tlps):
    connector = _connector(unpac_me={"api_key": "key"})
    connector._process_observable = MagicMock()
    message = _message(None)
    message["enrichment_entity"]["objectMarking"] = [
        {"definition_type": "TLP", "definition": tlp} for tlp in tlps
    ]

    with pytest.raises(ValueError, match="MAX TLP"):
        connector._process_message(message)
    connector._process_observable.assert_not_called()
