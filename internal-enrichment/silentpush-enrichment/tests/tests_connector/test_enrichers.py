from datetime import datetime, timezone

import pytest
from connector.use_cases import (
    DomainEnricher,
    IndicatorEnricher,
    IPv4Enricher,
    IPv6Enricher,
    URLEnricher,
)
from connector.use_cases.enricher import Enricher
from connectors_sdk.models import (
    URL,
    AutonomousSystem,
    Country,
    DomainName,
    File,
    Hostname,
    Indicator,
    IPV4Address,
    ObservedData,
    Organization,
    OrganizationAuthor,
    Relationship,
    X509Certificate,
)
from connectors_sdk.models.ipv6_address import IPV6Address


def of_type(objects: list, cls: type) -> list:
    return [obj for obj in objects if isinstance(obj, cls)]


def relationships(objects: list, description: str) -> list:
    return [
        obj for obj in of_type(objects, Relationship) if obj.description == description
    ]


# --- Base Enricher ---------------------------------------------------------


def test_base_enricher_abstract_methods_raise(helper, client):
    enricher = Enricher(helper, client, {"value": "x"})

    with pytest.raises(NotImplementedError):
        enricher.enrich()
    with pytest.raises(NotImplementedError):
        enricher.extract_labels()


def test_author_is_silent_push(helper, client):
    author = Enricher(helper, client, {}).build_author()

    assert isinstance(author, OrganizationAuthor)
    assert author.name == "Silent Push"
    assert len(author.external_references) == 3


def test_build_certificates_and_favicon_skip_when_no_webscan(helper, client):
    enricher = Enricher(helper, client, {})
    enricher.webscan_data = []

    enricher.build_certificates()
    enricher.build_favicon()

    assert enricher.octi_observables == []


# --- Domain ----------------------------------------------------------------


def test_domain_enricher_builds_full_bundle(helper, client):
    objects = DomainEnricher(
        helper, client, {"type": "domain-name", "value": "example.com"}
    ).process()

    domain = of_type(objects, DomainName)[0]
    assert domain.value == "example.com"
    assert domain.score == 36
    # Labels: top-level flags and the nested `nschanges.results_summary` flags
    assert set(domain.labels) == {
        "alexa_top10k",
        "tranco_top10k",
        "has_change_parked_to",
    }

    assert of_type(objects, Organization)[0].name == "Example Registrar Inc."
    # Name servers of the domain itself are skipped, other apex domains are kept
    apex = [d.value for d in of_type(objects, DomainName)[1:]]
    assert apex == ["example-dns.net", "example-dns.org"]
    assert len(relationships(objects, "Nameserver")) == 1

    # ip-diversity: hostname, A records and ASN
    assert "www.example.com" in [h.value for h in of_type(objects, Hostname)]
    assert [ip.value for ip in of_type(objects, IPV4Address)] == [
        "192.0.2.20",
        "192.0.2.21",
    ]
    asn = of_type(objects, AutonomousSystem)[0]
    assert (asn.number, asn.name) == (64500, "EXAMPLE-AS")
    assert len(relationships(objects, "Domain infrastructure variance")) == 2
    seen_first = datetime(2026, 4, 10, 8, 10, 54, tzinfo=timezone.utc)
    seen_last = datetime(2026, 10, 28, 16, 1, 28, tzinfo=timezone.utc)
    # The second IP was seen only once: stop_time is dropped, start_time is kept
    assert [
        (rel.start_time, rel.stop_time)
        for rel in relationships(objects, "Domain infrastructure variance")
    ] == [(seen_first, seen_last), (seen_first, None)]

    # webscan: valid certificate kept, invalid one skipped with a warning
    certificate = of_type(objects, X509Certificate)[0]
    assert certificate.serial_number == "0a1b2c3d"
    assert len(of_type(objects, X509Certificate)) == 1
    helper.connector_logger.warning.assert_called_once()
    assert of_type(objects, File)[0].name == "favicon"
    assert [u.value for u in of_type(objects, URL)] == [
        "https://example.com/favicon.ico"
    ]

    # Every object gets Silent Push as author, author added last
    assert isinstance(objects[-1], OrganizationAuthor)
    assert all(obj.author == objects[-1] for obj in objects[:-1])


@pytest.mark.parametrize(
    "response",
    [
        None,  # request failed
        {},  # empty answer
        {
            "domaininfo": None,
            "ns_reputation": None,
            "nschanges": None,
            "domain_urls": None,
            "host_flags": None,
        },
        {"nschanges": {}, "domain_urls": {}, "host_flags": []},
    ],
)
def test_domain_enricher_handles_missing_data(helper, client, response):
    client.get_enrichment_data.side_effect = None
    client.get_enrichment_data.return_value = response
    client.get_diversity_data.return_value = None
    client.get_webscan.return_value = []

    objects = DomainEnricher(
        helper, client, {"type": "domain-name", "value": "example.com"}
    ).process()

    domain = of_type(objects, DomainName)[0]
    assert domain.labels == []
    assert len(objects) == 2  # the domain and the author


def test_domain_enricher_ignores_diversity_without_records(helper, client):
    client.get_diversity_data.return_value = {"records": []}
    client.get_webscan.return_value = []

    objects = DomainEnricher(helper, client, {"value": "example.com"}).process()

    assert of_type(objects, AutonomousSystem) == []


# --- IP --------------------------------------------------------------------


def test_ipv4_enricher_builds_full_bundle(helper, client):
    objects = IPv4Enricher(
        helper, client, {"type": "ipv4-addr", "value": "192.0.2.10/32"}
    ).process()

    client.get_enrichment_data.assert_called_once_with("ipv4", "192.0.2.10")
    client.get_webscan.assert_called_once_with("192.0.2.10", _type="ip")

    ip = of_type(objects, IPV4Address)[0]
    assert ip.value == "192.0.2.10"
    assert ip.score == 12
    assert set(ip.labels) == {"known_benign", "is_vpn"}

    assert of_type(objects, IPV4Address)[1].value == "192.0.2.0/24"  # subnet
    asn = of_type(objects, AutonomousSystem)[0]
    assert (asn.number, asn.name, asn.score) == (64500, "EXAMPLE-AS", 10)
    assert of_type(objects, Hostname)[0].value == "host.example.com"  # PTR
    assert of_type(objects, Country)[0].name == "France"
    assert of_type(objects, X509Certificate)[0].serial_number == "0a1b2c3d"
    assert of_type(objects, File)[0].name == "favicon"


def test_ip_enricher_reads_wrapped_response(helper, client):
    data = client.get_enrichment_data("ipv4", "x")
    client.get_enrichment_data.side_effect = None
    client.get_enrichment_data.return_value = {"response": data}
    client.get_webscan.return_value = []

    objects = IPv4Enricher(helper, client, {"value": "192.0.2.10"}).process()

    assert of_type(objects, IPV4Address)[0].score == 12


@pytest.mark.parametrize("response", [None, {}, {"ip2asn": []}])
def test_ip_enricher_handles_missing_data(helper, client, response):
    client.get_enrichment_data.side_effect = None
    client.get_enrichment_data.return_value = response
    client.get_webscan.return_value = []

    objects = IPv4Enricher(helper, client, {"value": "192.0.2.10"}).process()

    assert [type(obj) for obj in objects] == [IPV4Address, OrganizationAuthor]


def test_ip_enricher_skips_subnet_equal_to_ip(helper, client):
    data = client.get_enrichment_data("ipv4", "x")
    data["ip2asn"][0]["subnet"] = "192.0.2.10"
    client.get_enrichment_data.side_effect = None
    client.get_enrichment_data.return_value = data
    client.get_webscan.return_value = []

    objects = IPv4Enricher(helper, client, {"value": "192.0.2.10"}).process()

    assert len(of_type(objects, IPV4Address)) == 1


def test_ipv6_enricher_uses_ipv6_api(helper, client):
    client.get_enrichment_data.side_effect = None
    client.get_enrichment_data.return_value = {
        "ip2asn": [{"sp_risk_score": 5, "subnet": "2001:db8::/32"}]
    }
    client.get_webscan.return_value = []

    objects = IPv6Enricher(helper, client, {"value": "2001:db8::1"}).process()

    client.get_enrichment_data.assert_called_once_with("ipv6", "2001:db8::1")
    assert [ip.value for ip in of_type(objects, IPV6Address)] == [
        "2001:db8::1",
        "2001:db8::/32",
    ]


# --- URL -------------------------------------------------------------------


@pytest.mark.parametrize(
    "url, api_type, enriched_value",
    [
        ("https://example.com/path?q=1", "domain", "example.com"),
        ("http://192.0.2.10:8080/x", "ipv4", "192.0.2.10"),
        ("http://[2001:db8::1]/x", "ipv6", "2001:db8::1"),
    ],
)
def test_url_enricher_delegates_to_host_enricher(
    helper, client, url, api_type, enriched_value
):
    client.get_webscan.return_value = []

    objects = URLEnricher(helper, client, {"type": "url", "value": url}).process()

    client.get_enrichment_data.assert_called_once_with(api_type, enriched_value)
    assert of_type(objects, URL)[0].value == url
    assert len(relationships(objects, f"URL {api_type}")) == 1


def test_url_enricher_refuses_unknown_host(helper, client):
    with pytest.raises(ValueError, match="not a supported entity type"):
        URLEnricher(helper, client, {"value": "not a url"}).process()


# --- Indicator -------------------------------------------------------------


def test_indicator_enricher_enriches_each_supported_observable(helper, client):
    client.get_webscan.return_value = []
    stix_entity = {
        "name": "example indicator",
        "pattern": "[domain-name:value = 'example.com']",
        "pattern_type": "stix",
        "x_opencti_observable_values": [
            {"type": "Domain-Name", "value": "example.com"},
            {"type": "IPv4-Addr", "value": "192.0.2.10"},
            {"type": "Email-Addr", "value": "skipped@example.com"},
        ],
    }

    objects = IndicatorEnricher(helper, client, stix_entity).process()

    assert client.get_enrichment_data.call_count == 2
    indicator = of_type(objects, Indicator)[0]
    assert indicator.name == "example indicator"
    observed_data = of_type(objects, ObservedData)[0]
    assert observed_data.entities
    assert all(
        entity.id.split("--")[0]
        in {"ipv4-addr", "domain-name", "hostname", "autonomous-system", "url"}
        for entity in observed_data.entities
    )
    link = relationships(objects, "Indicator observables")[0]
    assert (link.source, link.target) == (observed_data, indicator)
