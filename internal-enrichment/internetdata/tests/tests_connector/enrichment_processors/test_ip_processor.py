from unittest.mock import patch

import pytest
from conftest import build_message
from connector.enrichment_processors import IPProcessor
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    Country,
    Infrastructure,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from fixtures import (
    CAPPED,
    KEYLESS_BASICS,
    KEYLESS_TOR,
    PAID_PLACE,
    PAID_TOR,
    PAID_VPN,
)
from internetdata_client import IPAnswer


@pytest.fixture
def processor(connector_settings) -> IPProcessor:
    processor = IPProcessor()
    processor.settings = connector_settings
    processor.post_init()
    return processor


def of_type(objects, cls):
    return [o for o in objects if type(o) is cls]


def test_collect_returns_the_answer(processor):
    with patch.object(
        processor.client, "lookup", return_value=IPAnswer(**KEYLESS_TOR)
    ) as lookup:
        answer = processor.collect(build_message("185.220.101.1"))
    lookup.assert_called_once_with("185.220.101.1")
    assert answer.is_tor is True


@pytest.mark.parametrize("value", ["10.0.0.1", "192.168.1.0/24", "8.8.8.0/24"])
def test_collect_skips_what_cannot_be_looked_up(processor, value):
    with patch.object(processor.client, "lookup") as lookup:
        assert processor.collect(build_message(value)) is None
    lookup.assert_not_called()


def test_collect_skips_a_bogon(processor):
    answer = IPAnswer(ip="100.64.0.1", is_bogon=True)
    with patch.object(processor.client, "lookup", return_value=answer):
        assert processor.collect(build_message("100.64.0.1")) is None


def test_collect_fails_on_a_capped_answer(processor):
    # The basics leave out the paid flags, which must not read as a clean address.
    with patch.object(processor.client, "lookup", return_value=IPAnswer(**CAPPED)):
        with pytest.raises(DataRetrievalError, match="quota is used"):
            processor.collect(build_message("45.83.91.1"))


def test_transform_keyless_tor(processor):
    message = build_message("185.220.101.1")
    objects = processor.transform(IPAnswer(**KEYLESS_TOR), message)

    assert of_type(objects, OrganizationAuthor)
    assert of_type(objects, TLPMarking)
    [ip] = of_type(objects, IPV4Address)
    assert ip.id == message.stix_entity.id
    assert ip.labels == ["tor"]
    assert ip.author is None and ip.markings is None
    # Tor names no provider, so no infrastructure.
    assert of_type(objects, Infrastructure) == []
    [asn] = of_type(objects, AutonomousSystem)
    assert (asn.number, asn.name) == (60729, "Stiftung Erneuerbare Freiheit")
    [country] = of_type(objects, Country)
    assert country.name == "Germany"
    assert country.aliases == ["DE"]
    # Shared entities carry no marking; what is specific to this lookup does.
    assert asn.markings is None and country.markings is None
    [marking] = of_type(objects, TLPMarking)
    relationships = of_type(objects, Relationship)
    assert all(r.markings == [marking] for r in relationships)
    types = sorted(r.type for r in relationships)
    assert types == ["belongs-to", "located-at"]
    [note] = of_type(objects, Note)
    assert note.markings == [marking]
    assert "| Tor | Yes |  | high | 2026-12-16 |" in note.content
    assert "| VPN | Not checked |" in note.content
    assert "| ISP proxy | Not checked |" in note.content
    assert "does not mean the address is clean" in note.content
    assert "A paid InternetData API key adds them." in note.content
    assert "Abuse contact" not in note.content


def test_transform_keyless_basics(processor):
    # A missing VPN flag reads as unknown, never as a clean address.
    objects = processor.transform(
        IPAnswer(**KEYLESS_BASICS), build_message("45.83.91.1")
    )

    [ip] = of_type(objects, IPV4Address)
    assert ip.labels is None
    [note] = of_type(objects, Note)
    assert "| VPN | Not checked |" in note.content
    assert "| Tor | No |" in note.content


def test_transform_paid_vpn(processor):
    objects = processor.transform(IPAnswer(**PAID_VPN), build_message("45.83.91.1"))

    [ip] = of_type(objects, IPV4Address)
    assert ip.labels == ["vpn", "hosting"]
    # Hosting is no anonymization service, so only the VPN is an infrastructure.
    [infrastructure] = of_type(objects, Infrastructure)
    assert infrastructure.name == "NordVPN"
    [note] = of_type(objects, Note)
    assert "Not checked" not in note.content
    assert "| VPN | Yes | NordVPN | low | 2026-12-15 |" in note.content
    assert "| ISP proxy | No |" in note.content
    assert "**Organization**: M247 Europe SRL" in note.content
    assert "**Abuse contact**: abuse@m247.ro (GLOBALAXS NOC)" in note.content
    assert "**Location**: Stockholm, Stockholm, Sweden" in note.content


def test_transform_paid_tor(processor):
    message = build_message("185.220.101.1")
    objects = processor.transform(IPAnswer(**PAID_TOR), message)

    [ip] = of_type(objects, IPV4Address)
    assert ip.labels == ["tor", "residential-proxy", "public-proxy", "hosting"]
    [infrastructure] = of_type(objects, Infrastructure)
    assert infrastructure.name == "OnesProxy"
    assert infrastructure.markings is None
    consists_of = [r for r in of_type(objects, Relationship) if r.type == "consists-of"]
    assert len(consists_of) == 1
    [note] = of_type(objects, Note)
    assert "Not checked" not in note.content
    assert "| Residential proxy | Yes | OnesProxy |  | 2026-12-06 |" in note.content
    assert "| VPN | No |" in note.content
    assert "**Organization**: Artikel10 e.V." in note.content
    assert "**Location**: Berlin, State of Berlin, Germany" in note.content


def test_transform_paid_place(processor):
    objects = processor.transform(IPAnswer(**PAID_PLACE), build_message("128.112.0.1"))

    [note] = of_type(objects, Note)
    assert "**Location**: Princeton, New Jersey, United States" in note.content
    assert "**Place**: Princeton University (university)" in note.content


def test_transform_without_a_place(processor):
    answer = IPAnswer(**{**PAID_PLACE, "is_place": False, "place": {}})
    objects = processor.transform(answer, build_message("128.112.0.1"))

    [note] = of_type(objects, Note)
    assert "**Place**" not in note.content


def test_transform_ipv6(processor):
    message = build_message("2a0b:f4c2::1", "IPv6-Addr")
    answer = IPAnswer(ip="2a0b:f4c2::1", is_vpn=False, is_relay=False, is_tor=True)
    objects = processor.transform(answer, message)
    [ip] = of_type(objects, IPV6Address)
    assert ip.id == message.stix_entity.id
    assert ip.labels == ["tor"]


def test_transform_nothing(processor):
    assert processor.transform(None, build_message("45.83.91.1")) == []


def test_note_id_is_stable(processor):
    message = build_message("185.220.101.1")
    first = of_type(processor.transform(IPAnswer(**KEYLESS_TOR), message), Note)
    second = of_type(processor.transform(IPAnswer(**KEYLESS_TOR), message), Note)
    assert first[0].id == second[0].id
