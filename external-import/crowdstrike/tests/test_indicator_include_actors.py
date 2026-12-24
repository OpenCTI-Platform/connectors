"""Tests for ``CROWDSTRIKE_INDICATOR_INCLUDE_ACTORS``, from the environment
variable down to the FQL filter sent to the CrowdStrike indicator API."""

from os import environ as os_environ
from unittest.mock import MagicMock, patch

import pytest
from conftest import mock_env_vars
from crowdstrike_feeds_connector.connector import CrowdStrike
from crowdstrike_feeds_connector.settings import ConnectorSettings

_ENV_VAR = "CROWDSTRIKE_INDICATOR_INCLUDE_ACTORS"

_BASE_ENV: dict[str, str] = {
    "OPENCTI_URL": "http://localhost:8080",
    "OPENCTI_TOKEN": "token",
    "CONNECTOR_ID": "ChangeMe",
    "CROWDSTRIKE_CLIENT_ID": "ChangeMe",
    "CROWDSTRIKE_CLIENT_SECRET": "ChangeMe",
    "CROWDSTRIKE_SCOPES": "indicator",
    "CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES": "hash_md5,hash_sha1",
}


def _load_settings(monkeypatch: pytest.MonkeyPatch, value: str | None):
    """Load ``ConnectorSettings`` from env vars only, ``None`` meaning unset."""
    monkeypatch.delenv(_ENV_VAR, raising=False)
    env = dict(_BASE_ENV)
    if value is not None:
        env[_ENV_VAR] = value
    mock_env = mock_env_vars(os_environ, env)
    try:
        return ConnectorSettings()
    finally:
        mock_env.stop()


def _first_filter_sent_by_connector(settings: ConnectorSettings) -> str:
    """Build the connector and return the FQL filter of its first indicator query."""
    with patch(
        "crowdstrike_feeds_connector.connector.GithubAttackTechniqueLookup"
    ), patch("crowdstrike_feeds_connector.connector.BaseCrowdstrikeClient"), patch(
        "crowdstrike_feeds_connector.indicator.importer.IndicatorsAPI"
    ), patch(
        "crowdstrike_feeds_connector.indicator.importer.RelatedActorImporter"
    ), patch(
        "crowdstrike_feeds_connector.indicator.importer.ReportFetcher"
    ):
        connector = CrowdStrike(config=settings, helper=MagicMock())

    (importer,) = connector.importers
    query = importer.indicators_api_cs.get_combined_indicator_entities
    query.return_value = {"resources": [], "meta": {"pagination": {"total": 0}}}

    importer._paginated_query_indicators(limit=1000, fetch_timestamp=1_700_000_000)

    return query.call_args.kwargs["fql_filter"]


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param(None, [], id="unset"),
        pytest.param("", [], id="empty_string"),
        pytest.param("FANCY BEAR", ["FANCY BEAR"], id="single_actor"),
        pytest.param(
            " FANCY BEAR , , COZY BEAR ",
            ["FANCY BEAR", "COZY BEAR"],
            id="comma_separated_with_whitespace",
        ),
    ],
)
def test_env_var_is_parsed_into_actor_list(monkeypatch, value, expected):
    settings = _load_settings(monkeypatch, value)

    assert settings.crowdstrike.indicator_include_actors == expected


@pytest.mark.parametrize(
    "value, expected_filter",
    [
        pytest.param(
            None,
            "_marker:>='1700000000'+type:!['hash_md5', 'hash_sha1']",
            id="unset_keeps_filter_unchanged",
        ),
        pytest.param(
            "",
            "_marker:>='1700000000'+type:!['hash_md5', 'hash_sha1']",
            id="empty_keeps_filter_unchanged",
        ),
        pytest.param(
            "FANCY BEAR, COZY BEAR",
            "_marker:>='1700000000'+type:!['hash_md5', 'hash_sha1']"
            "+actors:['FANCY BEAR','COZY BEAR']",
            id="actors_added_to_filter",
        ),
    ],
)
def test_env_var_reaches_the_indicator_query_filter(
    monkeypatch, value, expected_filter
):
    settings = _load_settings(monkeypatch, value)

    assert _first_filter_sent_by_connector(settings) == expected_filter
