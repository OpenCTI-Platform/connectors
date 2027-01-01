from datetime import datetime, timezone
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
from fixtures import CAPPED, KEYLESS_BASICS, KEYLESS_VPN, PAID_TOR
from vpndetection_client import IPAnswer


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
        processor.client, "lookup", return_value=IPAnswer(**KEYLESS_VPN)
    ) as lookup:
        answer = processor.collect(build_message("45.83.91.1"))
    lookup.assert_called_once_with("45.83.91.1")
    assert answer.is_vpn is True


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
    # The basics leave out the VPN flag, which must not read as a clean address.
    with patch.object(processor.client, "lookup", return_value=IPAnswer(**CAPPED)):
        with pytest.raises(DataRetrievalError, match="quota is used"):
            processor.collect(build_message("45.83.91.1"))


def test_transform_keyless_vpn(processor):
    message = build_message("45.83.91.1")
    objects = processor.transform(IPAnswer(**KEYLESS_VPN), message)

    assert of_type(objects, OrganizationAuthor)
    assert of_type(objects, TLPMarking)
    [ip] = of_type(objects, IPV4Address)
    assert ip.id == message.stix_entity.id
    assert ip.labels == ["vpn"]
    assert ip.author is None and ip.markings is None
    # No provider without a paid key, so no infrastructure.
    assert of_type(objects, Infrastructure) == []
    [asn] = of_type(objects, AutonomousSystem)
    assert (asn.number, asn.name) == (9009, "M247 Europe SRL")
    [country] = of_type(objects, Country)
    assert country.name == "Sweden"
    assert country.aliases == ["SE"]
    # Shared entities carry no marking; what is specific to this lookup does.
    assert asn.markings is None and country.markings is None
    [marking] = of_type(objects, TLPMarking)
    relationships = of_type(objects, Relationship)
    assert all(r.markings == [marking] for r in relationships)
    types = sorted(r.type for r in relationships)
    assert types == ["belongs-to", "located-at"]
    [note] = of_type(objects, Note)
    assert note.markings == [marking]
    assert "| VPN | Yes |" in note.content
    assert "| Hosting | Not checked |" in note.content
    assert "| Residential proxy | Not checked |" in note.content
    assert "| ISP proxy | Not checked |" in note.content
    assert "does not mean the address is clean" in note.content


def test_transform_keyless_basics(processor):
    # A missing VPN flag reads as unknown, never as a clean address.
    objects = processor.transform(
        IPAnswer(**KEYLESS_BASICS), build_message("45.83.91.1")
    )

    [ip] = of_type(objects, IPV4Address)
    assert ip.labels is None
    [note] = of_type(objects, Note)
    assert "| VPN | Not checked |" in note.content
    assert "A free VPNDetection API key keeps the VPN flag" in note.content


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
    assert "| Tor | Yes |  | high | 2026-12-03 |" in note.content
    assert "| Residential proxy | Yes | OnesProxy |  | 2026-11-21 |" in note.content
    assert "| VPN | No |" in note.content
    assert "**Organization**: Artikel10 e.V." in note.content
    assert "**Location**: Berlin, Berlin, Germany" in note.content


def test_transform_paid_isp_proxy(processor):
    answer = {
        **PAID_TOR,
        **{f"is_{flag}": False for flag in ("tor", "resproxy", "pubproxy", "hosting")},
        "is_ispproxy": True,
        "ispproxy": {
            "provider": "acme",
            "provider_name": "Acme Proxies",
            "first_seen": "2026-12-04",
            "last_seen": "2026-12-17",
            "confidence": "high",
        },
    }
    objects = processor.transform(IPAnswer(**answer), build_message("185.220.101.1"))

    [ip] = of_type(objects, IPV4Address)
    assert ip.labels == ["isp-proxy"]
    [infrastructure] = of_type(objects, Infrastructure)
    assert infrastructure.name == "Acme Proxies"
    [note] = of_type(objects, Note)
    assert "| ISP proxy | Yes | Acme Proxies | high | 2026-12-17 |" in note.content
    assert "| Datacenter proxy | No |" in note.content


def test_transform_ipv6(processor):
    message = build_message("2a0b:f4c2::1", "IPv6-Addr")
    answer = IPAnswer(ip="2a0b:f4c2::1", is_vpn=False, is_relay=False, is_tor=True)
    objects = processor.transform(answer, message)
    [ip] = of_type(objects, IPV6Address)
    assert ip.id == message.stix_entity.id
    assert ip.labels == ["tor"]


def test_transform_nothing(processor):
    assert processor.transform(None, build_message("45.83.91.1")) == []


def test_a_note_per_answer_and_day(processor):
    # OpenCTI keeps one note per id, the first one sent: an answer that comes back
    # on a later day must not fall onto the note of the day it was first given.
    message = build_message("45.83.91.1")
    notes = {}

    def look_up(day, hour, is_tor):
        answer = IPAnswer(ip="45.83.91.1", is_tor=is_tor)
        now = datetime(2026, 12, day, hour, tzinfo=timezone.utc)
        with patch(
            "connector.enrichment_processors.ip_processor.datetime", create=True
        ) as clock:
            clock.now.return_value = now
            [note] = of_type(processor.transform(answer, message), Note)
        notes.setdefault(note.to_stix2_object().id, note)

    look_up(29, 12, True)
    look_up(30, 12, False)
    look_up(31, 1, True)
    assert len(notes) == 3
    newest = list(notes.values())[-1]
    assert "| Tor | Yes |" in newest.content
    assert "- **Looked up**: 2026-12-31" in newest.content
    # The same answer later that day is the same note.
    look_up(31, 23, True)
    assert len(notes) == 3
