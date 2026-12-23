from copy import deepcopy
from unittest.mock import patch

import pytest
from conftest import build_message
from connector.enrichment_processors import DomainProcessor
from connectors_sdk import ApiClientError
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    DomainName,
    Hostname,
    IPV4Address,
    IPV6Address,
    Note,
    Relationship,
    TLPMarking,
)
from fixtures import DOMAIN, HOSTNAME, UNREGISTERED
from otilabs_client import DomainAnswer


@pytest.fixture
def processor(connector_settings) -> DomainProcessor:
    processor = DomainProcessor()
    processor.settings = connector_settings
    processor.post_init()
    return processor


def of_type(objects, cls):
    return [o for o in objects if type(o) is cls]


def test_collect_looks_the_normalized_name_up(processor):
    answer = DomainAnswer(**DOMAIN)
    with patch.object(processor.client, "lookup", return_value=answer) as lookup:
        assert processor.collect(build_message("Microsoft.com.")) is answer
    lookup.assert_called_once_with("microsoft.com")


def test_collect_skips_a_refused_name(processor):
    with patch.object(processor.client, "lookup", return_value=None):
        assert processor.collect(build_message("not_a_domain")) is None


def test_collect_fails_when_the_lookup_fails(processor):
    error = ApiClientError("Payment required", status_code=402)
    with patch.object(processor.client, "lookup", side_effect=error):
        with pytest.raises(DataRetrievalError, match="microsoft.com"):
            processor.collect(build_message("microsoft.com"))


def test_transform_a_domain(processor):
    message = build_message("microsoft.com")
    objects = processor.transform(DomainAnswer(**DOMAIN), message)

    [domain] = of_type(objects, DomainName)
    assert domain.id == message.stix_entity.id
    assert domain.author is None and domain.markings is None
    [reference] = domain.external_references
    assert reference.url == "https://oti-labs.com/report/microsoft.com"
    [ipv4] = of_type(objects, IPV4Address)
    [ipv6] = of_type(objects, IPV6Address)
    [system] = of_type(objects, AutonomousSystem)
    assert (ipv4.value, ipv6.value) == ("150.171.109.74", "2603:1061:14:75::1")
    assert (system.number, system.name) == (8075, "MICROSOFT-CORP-MSN-AS-BLOCK")
    # What other sources share carries no marking; what is specific to this lookup does.
    assert ipv4.markings is None and system.markings is None
    [marking] = of_type(objects, TLPMarking)
    relationships = of_type(objects, Relationship)
    assert all(r.markings == [marking] for r in relationships)
    assert sorted((r.type, r.source.id, r.target.id) for r in relationships) == sorted(
        [
            ("resolves-to", domain.id, ipv4.id),
            ("resolves-to", domain.id, ipv6.id),
            ("belongs-to", ipv4.id, system.id),
            ("belongs-to", ipv6.id, system.id),
        ]
    )
    [note] = of_type(objects, Note)
    assert note.markings == [marking]
    for line in (
        "- **Registrar**: MarkMonitor Inc.",
        "- **Created**: 1991-05-02T04:00:00Z",
        "- **MX**: 10 microsoft-com.mail.protection.outlook.com.",
        "- **Certificate valid to**: 2027-03-17T09:37:14+00:00",
        "- **Subdomains found**: 1459",
        "- **SPF record**: Yes",
        "- **DMARC policy**: reject",
    ):
        assert line in note.content.splitlines()
    assert "No data for" not in note.content


def test_transform_a_hostname(processor):
    message = build_message("docs.github.com", "Hostname")
    objects = processor.transform(DomainAnswer(**HOSTNAME), message)

    [hostname] = of_type(objects, Hostname)
    assert hostname.id == message.stix_entity.id
    assert len(of_type(objects, IPV4Address)) == 4
    assert len(of_type(objects, AutonomousSystem)) == 1
    [note] = of_type(objects, Note)
    assert "- **Registered domain**: github.com" in note.content
    assert "- **DMARC policy**: reject (from github.com)" in note.content


def test_transform_an_unregistered_domain(processor):
    objects = processor.transform(
        DomainAnswer(**UNREGISTERED), build_message("nxdomain-zz-9931.com")
    )
    [note] = of_type(objects, Note)
    assert note.content == "- **Registered**: No"
    assert of_type(objects, Relationship) == []


def test_transform_names_the_parts_that_failed(processor):
    answer = deepcopy(DOMAIN)
    answer["whois"] = {"error": "timeout"}
    objects = processor.transform(
        DomainAnswer(**answer), build_message("microsoft.com")
    )
    [note] = of_type(objects, Note)
    assert "No data for: registration." in note.content
    assert "**Registrar**" not in note.content
    assert "**DMARC policy**: reject" in note.content


def test_transform_keeps_a_zero_subdomain_count(processor):
    answer = deepcopy(DOMAIN)
    answer["subdomains"] = {"count": 0, "subdomains": []}
    objects = processor.transform(
        DomainAnswer(**answer), build_message("microsoft.com")
    )
    [note] = of_type(objects, Note)
    assert "- **Subdomains found**: 0" in note.content.splitlines()


def test_transform_nothing(processor):
    assert processor.transform(None, build_message("microsoft.com")) == []


def test_note_id_does_not_depend_on_the_order_of_records(processor):
    message = build_message("microsoft.com")
    shuffled = deepcopy(DOMAIN)
    shuffled["whois"]["nameservers"].reverse()
    shuffled["whois"]["status"].reverse()
    shuffled["ssl"]["days_until_expiry"] = 1
    [first] = of_type(processor.transform(DomainAnswer(**DOMAIN), message), Note)
    [second] = of_type(processor.transform(DomainAnswer(**shuffled), message), Note)
    assert first.id == second.id
