"""Tests of `ConverterToStix`."""

from datetime import timedelta

import pytest
from connector.converter_to_stix import ConverterToStix, build_author, build_marking
from connectors_sdk.exceptions.error import UseCaseError
from offensive_agency_client.models import Agent, Domain, Host
from tests_connector.fixtures import (
    AGENTS_ANSWER,
    DOMAIN_BEHIND_CDN,
    DOMAIN_DIRECT,
    HOST_IPV6,
    HOST_PROBABLE_ONLY,
    HOST_WITH_C2,
)


def make_converter(min_level: str = "confirmed") -> ConverterToStix:
    agents = [Agent.model_validate(agent) for agent in AGENTS_ANSWER["data"]]
    return ConverterToStix(
        build_author(), build_marking(), agents, min_level, timedelta(days=30)
    )


def to_stix(objects) -> list[dict]:
    return [obj.to_stix2_object() for obj in objects]


def by_type(stix_objects: list[dict], stix_type: str) -> list[dict]:
    return [obj for obj in stix_objects if obj["type"] == stix_type]


def relationship_types(stix_objects: list[dict]) -> list[str]:
    return sorted(
        str(obj["relationship_type"]) for obj in by_type(stix_objects, "relationship")
    )


def test_convert_host_should_build_observable_indicator_and_relationships():
    converter = make_converter()

    stix_objects = to_stix(converter.convert_host(Host.model_validate(HOST_WITH_C2)))

    [observable] = by_type(stix_objects, "ipv4-addr")
    [indicator] = by_type(stix_objects, "indicator")
    [tool] = by_type(stix_objects, "tool")
    [autonomous_system] = by_type(stix_objects, "autonomous-system")
    [country] = by_type(stix_objects, "location")

    assert observable["value"] == "204.194.50.61"
    assert observable["x_opencti_score"] == 100
    assert observable["x_opencti_labels"] == ["c2:sliver", "cluster:antifox"]
    assert indicator["pattern"] == "[ipv4-addr:value = '204.194.50.61']"
    assert indicator["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert indicator["x_opencti_score"] == 100
    # Valid from the last observation (2026-12-05), not the first one
    # (2026-11-07): OpenCTI decay computes the validity from valid_from.
    assert indicator["valid_from"].isoformat() == "2026-12-05T00:00:00+00:00"
    assert indicator["created"].isoformat() == "2026-11-07T00:00:00+00:00"
    assert indicator["valid_until"].isoformat() == "2027-01-04T00:00:00+00:00"
    assert indicator["external_references"][0]["url"] == (
        "https://www.offensive.agency/host/204.194.50.61"
    )
    # Only the confirmed agent is kept with the default minimum level.
    assert tool["name"] == "CyberStrikeAI"
    assert tool["tool_types"] == ["ai-offensive-tool"]
    assert autonomous_system["number"] == 140869
    assert country["name"] == "United States"
    assert relationship_types(stix_objects) == [
        "based-on",
        "indicates",
        "located-at",
        "related-to",
    ]


def test_convert_host_should_keep_probable_agents_when_asked():
    converter = make_converter(min_level="probable")

    stix_objects = to_stix(converter.convert_host(Host.model_validate(HOST_WITH_C2)))

    assert sorted(tool["name"] for tool in by_type(stix_objects, "tool")) == [
        "CyberStrikeAI",
        "HexStrike AI",
    ]
    # The score follows the highest level among the agents.
    assert by_type(stix_objects, "indicator")[0]["x_opencti_score"] == 100


def test_convert_host_should_score_a_probable_host_50():
    converter = make_converter(min_level="probable")

    stix_objects = to_stix(
        converter.convert_host(Host.model_validate(HOST_PROBABLE_ONLY))
    )

    assert by_type(stix_objects, "indicator")[0]["x_opencti_score"] == 50


def test_convert_host_should_skip_a_host_below_the_minimum_level():
    converter = make_converter()

    assert converter.convert_host(Host.model_validate(HOST_PROBABLE_ONLY)) == []


def test_convert_host_should_handle_ipv6_without_network():
    converter = make_converter()

    stix_objects = to_stix(converter.convert_host(Host.model_validate(HOST_IPV6)))

    [indicator] = by_type(stix_objects, "indicator")
    assert indicator["pattern"] == "[ipv6-addr:value = '240e:95d:3020:4::b7']"
    assert indicator["x_opencti_main_observable_type"] == "IPv6-Addr"
    assert by_type(stix_objects, "ipv6-addr")
    assert not by_type(stix_objects, "autonomous-system")
    assert not by_type(stix_objects, "location")


def test_convert_host_should_raise_use_case_error_on_invalid_ip():
    converter = make_converter()
    host = Host.model_validate({**HOST_WITH_C2, "ip": "not-an-ip"})

    with pytest.raises(UseCaseError):
        converter.convert_host(host)


def test_convert_domain_should_resolve_to_its_ips():
    converter = make_converter()

    stix_objects = to_stix(
        converter.convert_domain(Domain.model_validate(DOMAIN_DIRECT))
    )

    [domain] = by_type(stix_objects, "domain-name")
    [ip] = by_type(stix_objects, "ipv4-addr")
    [indicator] = by_type(stix_objects, "indicator")
    assert domain["value"] == "y42.teamwhitehat.com"
    assert domain["resolves_to_refs"] == [ip["id"]]
    assert indicator["pattern"] == "[domain-name:value = 'y42.teamwhitehat.com']"
    assert indicator["x_opencti_score"] == 100
    assert indicator["valid_from"].isoformat() == "2026-12-06T00:00:00+00:00"
    assert indicator["created"].isoformat() == "2026-12-06T00:00:00+00:00"
    assert by_type(stix_objects, "tool")[0]["name"] == "ARTEX"
    assert relationship_types(stix_objects) == ["based-on", "indicates", "related-to"]


@pytest.mark.parametrize(
    "name, expected_value",
    [
        ("a'b.example", "a\\'b.example"),
        ("a\\b.example", "a\\\\b.example"),
    ],
)
def test_convert_domain_should_escape_the_name_in_the_pattern(name, expected_value):
    converter = make_converter()

    stix_objects = to_stix(
        converter.convert_domain(Domain.model_validate({**DOMAIN_DIRECT, "name": name}))
    )

    [indicator] = by_type(stix_objects, "indicator")
    assert indicator["pattern"] == f"[domain-name:value = '{expected_value}']"


def test_convert_domain_should_not_resolve_to_cdn_ips():
    converter = make_converter()

    stix_objects = to_stix(
        converter.convert_domain(Domain.model_validate(DOMAIN_BEHIND_CDN))
    )

    [domain] = by_type(stix_objects, "domain-name")
    assert "resolves_to_refs" not in domain
    assert not by_type(stix_objects, "ipv4-addr")


def test_tool_should_fall_back_on_the_slug_for_an_unknown_agent():
    converter = make_converter()
    domain = Domain.model_validate(
        {**DOMAIN_DIRECT, "agents": {"newagent": "confirmed"}}
    )

    stix_objects = to_stix(converter.convert_domain(domain))

    assert by_type(stix_objects, "tool")[0]["name"] == "newagent"


def test_ids_should_be_deterministic():
    host = Host.model_validate(HOST_WITH_C2)

    first = sorted(obj["id"] for obj in to_stix(make_converter().convert_host(host)))
    second = sorted(obj["id"] for obj in to_stix(make_converter().convert_host(host)))

    assert first == second
