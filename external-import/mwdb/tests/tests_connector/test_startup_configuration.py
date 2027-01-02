import os
from unittest.mock import MagicMock

import mwdb
import pytest


@pytest.fixture
def environment(monkeypatch):
    """Replace the OpenCTI helper and the MWDB client, and clear the MWDB settings."""
    monkeypatch.setattr(mwdb, "OpenCTIConnectorHelper", MagicMock())
    monkeypatch.setattr(mwdb.mwdblib, "MWDB", MagicMock())
    # The settings of a test come from the environment only, also on a machine
    # that has a config.yml next to mwdb.py.
    is_file = os.path.isfile
    monkeypatch.setattr(
        mwdb.os.path,
        "isfile",
        lambda path: not str(path).endswith("config.yml") and is_file(path),
    )
    for name in list(os.environ):
        if name.startswith("MWDB_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("MWDB_URL", "https://mwdb.example/api/")
    monkeypatch.setenv("MWDB_TOKEN", "ChangeMe")
    monkeypatch.setenv("MWDB_INTERVAL", "3")
    return monkeypatch


def test_connector_starts_with_the_string_settings(environment):
    environment.setenv("MWDB_ORG_NAME", "CERT.PL")
    environment.setenv("MWDB_ORG_DESCRIPTION", "CERT Polska")
    environment.setenv("MWDB_TAG_FILTER", r"virusshare.*|bazaar-.*|apt20\d{2}")

    connector = mwdb.MWDB()

    assert connector.org_name == "CERT.PL"
    assert connector.org_description == "CERT Polska"
    assert connector.tag_filter == r"virusshare.*|bazaar-.*|apt20\d{2}"
    connector.helper.api.identity.create.assert_called_once_with(
        type="Organization", name="CERT.PL", description="CERT Polska"
    )


@pytest.mark.parametrize(
    ("name", "attribute", "value"),
    [
        ("MWDB_ORG_NAME", "org_name", "CERT.PL"),
        ("MWDB_ORG_DESCRIPTION", "org_description", "CERT Polska"),
        ("MWDB_TAG_FILTER", "tag_filter", "virusshare.*"),
    ],
)
def test_each_string_setting_is_read_as_a_string(environment, name, attribute, value):
    environment.setenv(name, value)

    connector = mwdb.MWDB()

    assert getattr(connector, attribute) == value


def test_tag_filter_is_optional(environment):
    environment.setenv("MWDB_ORG_NAME", "CERT.PL")
    environment.setenv("MWDB_ORG_DESCRIPTION", "CERT Polska")

    connector = mwdb.MWDB()

    # process_extratag() only applies the filter when it is set.
    assert not connector.tag_filter


# pycti only reads these spellings as booleans for a setting with a bool default.
@pytest.mark.parametrize(("value", "expected"), [("on", True), ("0", False)])
def test_import_config_is_still_a_boolean(environment, value, expected):
    environment.setenv("MWDB_ORG_NAME", "CERT.PL")
    environment.setenv("MWDB_IMPORT_CONFIG", value)

    connector = mwdb.MWDB()

    assert connector.import_config is expected
