"""Tests of `DomainProcessor`."""

from urllib.error import HTTPError

import pytest
from conftest import FakeServer, make_message, make_table
from connector.enrichment_processors import DomainProcessor
from connectors_sdk import (
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiUnknownError,
)
from connectors_sdk.models import DomainName, Hostname
from nrd_table import NrdTables


def make_processor(settings, listed: str) -> DomainProcessor:
    processor = DomainProcessor()
    processor.inject_dependencies(settings=settings)
    processor.post_init()
    server = FakeServer({days: make_table(listed) for days in (7, 30, 60)})
    processor.tables = NrdTables(fetch=server)
    return processor


def enrich(processor, message):
    return processor.transform(processor.collect(message), message)


def test_new_domain_gets_the_label_only(connector_settings, domain_message):
    processor = make_processor(connector_settings, "fresh-shop.com")

    [domain] = enrich(processor, domain_message)

    assert isinstance(domain, DomainName)
    assert domain.labels == ["newly-registered-7d"]
    assert domain.to_stix2_object().id == domain_message.stix_entity.id


def test_hostname_is_checked_through_its_registered_domain(
    connector_settings, hostname_message
):
    processor = make_processor(connector_settings, "fresh-shop.com")

    [hostname] = enrich(processor, hostname_message)

    assert isinstance(hostname, Hostname)
    assert hostname.value == "login.fresh-shop.com"


def test_older_domain_adds_nothing(connector_settings, domain_message):
    processor = make_processor(connector_settings, "other.com")

    assert enrich(processor, domain_message) == []


def test_local_name_downloads_nothing(connector_settings):
    processor = make_processor(connector_settings, "other.com")
    message = make_message(DomainName(value="printer.local"), "Domain-Name")

    assert enrich(processor, message) == []
    assert processor.tables._fetch.requests == []


def test_unavailable_table_is_an_error(connector_settings, domain_message):
    processor = make_processor(connector_settings, "fresh-shop.com")
    processor.tables._fetch.fail = True

    with pytest.raises(ProviderApiConnectionError):
        processor.collect(domain_message)


@pytest.mark.parametrize(
    "status, expected",
    [
        (429, ProviderApiRateLimitError),
        (503, ProviderApiServerError),
        (403, ProviderApiUnknownError),
    ],
)
def test_refused_download_is_reported_by_its_status(
    connector_settings, domain_message, status, expected
):
    processor = make_processor(connector_settings, "fresh-shop.com")

    def refuse(url: str) -> bytes:
        raise HTTPError(url, status, "refused", None, None)

    processor.tables._fetch = refuse

    with pytest.raises(expected):
        processor.collect(domain_message)


@pytest.mark.parametrize("manifest", [b"<html>", b"{}", b"[]", b'{"sha256": "0"}'])
def test_invalid_files_are_reported_as_an_invalid_response(
    connector_settings, domain_message, manifest
):
    processor = make_processor(connector_settings, "fresh-shop.com")
    server = processor.tables._fetch
    processor.tables._fetch = lambda url: (
        manifest if url.endswith(".json") else server(url)
    )

    for _ in range(2):  # the second call does not download again
        with pytest.raises(ProviderApiInvalidResponseError):
            processor.collect(domain_message)
