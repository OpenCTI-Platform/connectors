from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from connector.connector import SilentpushConnector
from connector.use_cases import (
    DomainEnricher,
    IndicatorEnricher,
    IPv4Enricher,
    IPv6Enricher,
    URLEnricher,
)
from pydantic import SecretStr


@pytest.fixture
def connector(helper) -> SilentpushConnector:
    helper.connect_scope = "IPv4-Addr, Domain-Name"
    helper.send_stix2_bundle.return_value = ["bundle"]
    config = SimpleNamespace(
        connector=SimpleNamespace(max_tlp="amber"),
        silentpush=SimpleNamespace(
            api_base_url="https://api.example.com/api/v1/",
            api_key=SecretStr("test-api-key"),
            verify_cert=True,
        ),
    )
    return SilentpushConnector(config=config, helper=helper)


def make_data(entity_id="ipv4-addr--1", stix_type="ipv4-addr", markings=None, **kw):
    return {
        "entity_id": entity_id,
        "enrichment_entity": {
            "entity_type": stix_type,
            "objectMarking": markings or [],
        },
        "stix_entity": {"type": stix_type, "value": "192.0.2.10"},
        "stix_objects": [{"id": "original"}],
        **kw,
    }


def test_init_builds_client_from_config(connector):
    assert connector.client.base_url == "https://api.example.com/api/v1/"
    assert connector.client.session.headers["x-api-key"] == "test-api-key"
    assert connector.client.verify is True


def test_entity_in_scope(connector):
    assert connector.entity_in_scope({"entity_id": "ipv4-addr--1"})
    assert connector.entity_in_scope({"entity_id": "Domain-Name--1"})
    assert not connector.entity_in_scope({"entity_id": "url--1"})


@pytest.mark.parametrize(
    "stix_type, enricher_class",
    [
        ("ipv4-addr", IPv4Enricher),
        ("ipv6-addr", IPv6Enricher),
        ("domain-name", DomainEnricher),
        ("hostname", DomainEnricher),
        ("url", URLEnricher),
        ("indicator", IndicatorEnricher),
    ],
)
def test_collect_intelligence_picks_enricher(
    connector, monkeypatch, stix_type, enricher_class
):
    process = MagicMock(return_value=["obj"])
    monkeypatch.setattr(enricher_class, "process", process)

    assert connector._collect_intelligence({"type": stix_type}) == ["obj"]
    process.assert_called_once()


def test_collect_intelligence_refuses_unsupported_type(connector):
    with pytest.raises(ValueError, match="Unsupported observable type"):
        connector._collect_intelligence({"type": "file"})


def test_process_message_sends_enriched_bundle(connector, monkeypatch):
    octi_object = MagicMock()
    octi_object.to_stix2_object.return_value = {"id": "enriched"}
    monkeypatch.setattr(
        connector, "_collect_intelligence", MagicMock(return_value=[octi_object])
    )

    result = connector.process_message(make_data())

    assert result == "Sending 1 stix bundle(s) for worker import"
    connector.helper.stix2_create_bundle.assert_called_once_with([{"id": "enriched"}])
    connector.helper.send_stix2_bundle.assert_called_once()


def test_process_message_without_results(connector, monkeypatch):
    monkeypatch.setattr(connector, "_collect_intelligence", MagicMock(return_value=[]))

    assert (
        connector.process_message(make_data()) == "[[SilentPush]] No information found"
    )
    connector.helper.send_stix2_bundle.assert_not_called()


def test_process_message_out_of_scope_playbook_returns_original_bundle(connector):
    connector.process_message(make_data(entity_id="url--1", stix_type="url"))

    connector.helper.stix2_create_bundle.assert_called_once_with([{"id": "original"}])


def test_process_message_out_of_scope_event_logs_error(connector):
    connector.process_message(
        make_data(entity_id="url--1", stix_type="url", event_type="update")
    )

    connector.helper.connector_logger.error.assert_called_once()
    assert "not a supported entity type" in str(
        connector.helper.connector_logger.error.call_args
    )
    connector.helper.send_stix2_bundle.assert_not_called()


def test_process_message_refuses_entity_above_max_tlp(connector, monkeypatch):
    collect = MagicMock()
    monkeypatch.setattr(connector, "_collect_intelligence", collect)

    connector.process_message(
        make_data(markings=[{"definition_type": "TLP", "definition": "TLP:RED"}])
    )

    collect.assert_not_called()
    assert "greater than MAX TLP" in str(
        connector.helper.connector_logger.error.call_args
    )


def test_run_listens_with_process_message(connector):
    connector.run()

    connector.helper.listen.assert_called_once_with(
        message_callback=connector.process_message
    )
