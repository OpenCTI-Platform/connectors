from unittest.mock import AsyncMock, MagicMock

from src.services.client.cpe_match import CPEMatchClient


def test_extract_cpe_names_ignores_criteria_patterns():
    data = {
        "matchStrings": [
            {
                "matchString": {
                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                    "matches": [],
                }
            }
        ]
    }
    cpe_names: set[str] = set()

    CPEMatchClient._extract_cpe_names(data, cpe_names)

    assert cpe_names == set()


def test_extract_cpe_names_filters_invalid_values():
    valid_cpe = "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
    data = {
        "matchStrings": [
            {
                "matchString": {
                    "matches": [
                        {"cpeName": None},
                        {"cpeName": ""},
                        {"cpeName": "   "},
                        {"cpeName": 123},
                        {},
                        {"cpeName": valid_cpe},
                    ]
                }
            }
        ]
    }
    cpe_names: set[str] = set()

    CPEMatchClient._extract_cpe_names(data, cpe_names)

    assert cpe_names == {valid_cpe}


async def test_get_cpes_for_cve_stops_when_initial_results_per_page_is_zero():
    valid_cpe = "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
    first_page = {
        "totalResults": 10,
        "resultsPerPage": 0,
        "matchStrings": [{"matchString": {"matches": [{"cpeName": valid_cpe}]}}],
    }

    client = CPEMatchClient.__new__(CPEMatchClient)
    client.helper = MagicMock()
    client.helper.connector_logger = MagicMock()
    client.get_complete_collection = AsyncMock(return_value=first_page)

    result = await client.get_cpes_for_cve("CVE-2024-0001")

    assert result == [valid_cpe]
    assert client.get_complete_collection.await_count == 1


async def test_get_cpes_for_cve_stops_when_paginated_results_per_page_is_zero():
    cpe1 = "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
    cpe2 = "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"
    first_page = {
        "totalResults": 4,
        "resultsPerPage": 2,
        "matchStrings": [{"matchString": {"matches": [{"cpeName": cpe1}]}}],
    }
    second_page = {
        "totalResults": 4,
        "resultsPerPage": 0,
        "matchStrings": [{"matchString": {"matches": [{"cpeName": cpe2}]}}],
    }

    client = CPEMatchClient.__new__(CPEMatchClient)
    client.helper = MagicMock()
    client.helper.connector_logger = MagicMock()
    client.get_complete_collection = AsyncMock(side_effect=[first_page, second_page])

    result = await client.get_cpes_for_cve("CVE-2024-0002")

    assert set(result) == {cpe1, cpe2}
    assert client.get_complete_collection.await_count == 2


DATE_KEYS = {"lastModStartDate", "lastModEndDate"}


def _match_string(cpe_name: str, last_modified: str | None = None) -> dict:
    match_string: dict = {"matches": [{"cpeName": cpe_name}]}
    if last_modified is not None:
        match_string["lastModified"] = last_modified
    return {"matchString": match_string}


async def test_converter_never_sends_last_mod_dates_with_cve_id():
    """NVD answers HTTP 500 on cveId + lastMod dates: filter client-side."""
    from datetime import datetime, timedelta, timezone

    from src.services.converter.vulnerability_to_stix2 import CVEConverter

    from tests.conftest import make_cpe_name, make_vulnerability

    recent = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    first_page = {
        "totalResults": 3,
        "resultsPerPage": 2,
        "matchStrings": [
            _match_string(make_cpe_name(product="one"), recent),
            _match_string(make_cpe_name(product="old"), "2001-01-01T00:00:00.000"),
        ],
    }
    second_page = {
        "totalResults": 3,
        "resultsPerPage": 2,
        "matchStrings": [_match_string(make_cpe_name(product="two"), recent)],
    }
    client = CPEMatchClient.__new__(CPEMatchClient)
    client.helper = MagicMock()
    client.get_complete_collection = AsyncMock(side_effect=[first_page, second_page])

    converter = CVEConverter.__new__(CVEConverter)
    converter.helper = MagicMock()
    converter.cpe_history_interval = timedelta(days=120)
    converter.author = CVEConverter._create_author()
    converter.cpe_match_client = client

    vuln_stix = MagicMock()
    vuln_stix.id = "vulnerability--00000000-0000-4000-8000-000000000000"
    objects = await converter._resolve_cpes_for_vulnerability(
        make_vulnerability("CVE-2024-0003"), vuln_stix
    )

    assert client.get_complete_collection.await_count == 2
    for call in client.get_complete_collection.await_args_list:
        params = call.args[1]
        assert params["cveId"] == "CVE-2024-0003"
        assert DATE_KEYS.isdisjoint(params)
    software = [o for o in objects if o.type == "software"]
    assert {s.cpe for s in software} == {
        make_cpe_name(product="one"),
        make_cpe_name(product="two"),
    }


def test_extract_cpe_names_window_uses_most_recent_date():
    from datetime import datetime, timezone

    inside = "cpe:2.3:a:v:inside:1:*:*:*:*:*:*:*"
    outside = "cpe:2.3:a:v:outside:1:*:*:*:*:*:*:*"
    cpe_updated = "cpe:2.3:a:v:cpe-updated:1:*:*:*:*:*:*:*"
    undated = "cpe:2.3:a:v:undated:1:*:*:*:*:*:*:*"
    stale = _match_string(cpe_updated, "2020-01-01T00:00:00.000")
    stale["matchString"]["cpeLastModified"] = "2024-07-01T00:00:00.000"
    data = {
        "matchStrings": [
            _match_string(inside, "2024-06-15T00:00:00.000"),
            _match_string(outside, "2024-01-01T00:00:00.000"),
            stale,
            _match_string(undated),
        ]
    }
    cpe_names: set[str] = set()
    CPEMatchClient._extract_cpe_names(
        data, cpe_names, datetime(2024, 6, 1, tzinfo=timezone.utc)
    )
    assert cpe_names == {inside, cpe_updated, undated}
