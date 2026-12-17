import os
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture
def make_settings():
    """Return a factory of real `ConnectorSettings`, built from a fake config dict.

    Every call builds a new instance, so a test never shares settings with another one.
    """
    from connector import ConnectorSettings

    def _make_settings(
        connector: dict[str, Any] | None = None,
        alienvault_otx: dict[str, Any] | None = None,
    ) -> ConnectorSettings:
        config = {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "connector": dict(connector or {}),
            "alienvault_otx": {"api_key": "test-api-key", **(alienvault_otx or {})},
        }

        class FakeConnectorSettings(ConnectorSettings):
            @classmethod
            def _load_config_dict(cls, _, handler) -> dict[str, Any]:
                return handler(config)

        return FakeConnectorSettings()

    return _make_settings


@pytest.fixture
def make_helper():
    """Return a factory of mocked `OpenCTIConnectorHelper`, one new mock per call."""
    from pycti import OpenCTIConnectorHelper

    def _make_helper(playbook: bool = False) -> MagicMock:
        helper = MagicMock()
        helper.playbook = {"playbook_id": "playbook--1"} if playbook else None
        helper.stix2_create_bundle.side_effect = (
            OpenCTIConnectorHelper.stix2_create_bundle
        )
        helper.send_stix2_bundle.return_value = ["bundle"]
        return helper

    return _make_helper
