"""Tests of `OffensiveAgencyClient`, with the HTTP layer (`_get`) mocked."""

from datetime import date
from unittest.mock import patch

import pytest
from connectors_sdk import ApiClientError
from connectors_sdk.exceptions.error import DataRetrievalError
from offensive_agency_client import OffensiveAgencyClient
from tests_connector.fixtures import (
    AGENTS_ANSWER,
    DOMAIN_DIRECT,
    HOST_IPV6,
    HOST_WITH_C2,
    page,
)


@pytest.fixture
def client() -> OffensiveAgencyClient:
    return OffensiveAgencyClient(page_size=1)


def test_get_agents_should_return_the_catalog(client):
    with patch.object(client, "_get", return_value=AGENTS_ANSWER) as get:
        agents = client.get_agents()

    get.assert_called_once_with("/agents", params=None)
    assert [agent.slug for agent in agents] == ["artex", "cyberstrikeai", "hexstrike"]
    assert agents[0].repository == "https://github.com/BaaRai/ARTEX"


def test_get_agents_should_raise_on_malformed_answer(client):
    with patch.object(client, "_get", return_value={"unexpected": []}):
        with pytest.raises(DataRetrievalError):
            client.get_agents()


def test_iter_hosts_should_follow_pages_with_the_filters(client):
    answers = [
        page([HOST_WITH_C2], next_url="/api/v1/hosts?limit=1&offset=1"),
        page([HOST_IPV6], next_url=None),
    ]
    with patch.object(client, "_get", side_effect=answers) as get:
        pages = list(client.iter_hosts(date(2026, 12, 5), "confirmed"))

    assert [host.ip for p in pages for host in p.data] == [
        "204.194.50.61",
        "240e:95d:3020:4::b7",
    ]
    assert pages[0].meta.ref_day == date(2026, 12, 6)
    first_params = get.call_args_list[0].kwargs["params"]
    second_params = get.call_args_list[1].kwargs["params"]
    assert first_params == {
        "scope": "all",
        "last_seen_from": "2026-12-05",
        "level": "confirmed",
        "limit": 1,
        "offset": 0,
    }
    assert second_params["offset"] == 1


def test_iter_domains_should_omit_the_level_filter_when_none(client):
    with patch.object(client, "_get", return_value=page([DOMAIN_DIRECT])) as get:
        pages = list(client.iter_domains(date(2026, 12, 5), None))

    assert pages[0].data[0].name == "y42.teamwhitehat.com"
    assert "level" not in get.call_args.kwargs["params"]
    assert get.call_args.args[0] == "/domains"


def test_iter_hosts_should_raise_data_retrieval_error_on_api_error(client):
    error = ApiClientError("Bad request", status_code=400)
    with patch.object(client, "_get", side_effect=error):
        with pytest.raises(DataRetrievalError) as err:
            list(client.iter_hosts(date(2026, 12, 5), None))

    assert err.value.__cause__ is error


def test_iter_hosts_should_raise_on_malformed_page(client):
    with patch.object(client, "_get", return_value={"data": [{"ip": "x"}]}):
        with pytest.raises(DataRetrievalError):
            list(client.iter_hosts(date(2026, 12, 5), None))
