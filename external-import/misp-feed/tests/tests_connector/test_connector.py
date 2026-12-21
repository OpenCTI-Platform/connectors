from typing import Any
from unittest.mock import MagicMock

import pycti
import pytest
import stix2
from connector import ConnectorSettings, MispFeed


def _build_settings(http_authorization_header: str | None) -> ConnectorSettings:
    """Build a `ConnectorSettings` whose `misp_feed.http_authorization_header` is
    set to ``http_authorization_header``.

    The Pydantic models are frozen, so the value has to be injected through the
    standard `_load_config_dict` extension point rather than mutated afterwards.
    """

    class _StubSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            misp_feed: dict[str, Any] = {
                "source_type": "url",
                "url": "http://test.com",
                "ssl_verify": True,
            }
            if http_authorization_header is not None:
                misp_feed["http_authorization_header"] = http_authorization_header
            return handler(
                {
                    "opencti": {
                        "url": "http://localhost:8080",
                        "token": "test-token",
                    },
                    "connector": {
                        "id": "connector-id",
                        "name": "Test Connector",
                        "scope": "test, connector",
                        "log_level": "error",
                        "duration_period": "PT5M",
                    },
                    "misp_feed": misp_feed,
                }
            )

    return _StubSettings()


@pytest.fixture
def fake_requests_get(monkeypatch):
    fake_response = MagicMock()
    fake_response.text = "payload"
    fake_get = MagicMock(return_value=fake_response)
    monkeypatch.setattr("connector.connector.requests.get", fake_get)
    return fake_get


def test_retrieve_data_without_authorization_header_omits_headers(fake_requests_get):
    """When `http_authorization_header` is not set, no `Authorization` header is sent."""
    connector = MispFeed(config=_build_settings(None), helper=MagicMock())

    result = connector._retrieve_data("http://test.com/feed")

    assert result == "payload"
    fake_requests_get.assert_called_once()
    kwargs = fake_requests_get.call_args.kwargs
    assert kwargs.get("verify") is True
    assert kwargs.get("headers") is None


def test_retrieve_data_with_authorization_header_sets_it(fake_requests_get):
    """When `http_authorization_header` is set, it is forwarded to `requests.get`."""
    connector = MispFeed(config=_build_settings("Bearer secret"), helper=MagicMock())

    result = connector._retrieve_data("http://test.com/feed")

    assert result == "payload"
    fake_requests_get.assert_called_once()
    kwargs = fake_requests_get.call_args.kwargs
    assert kwargs.get("headers") == {"Authorization": "Bearer secret"}


@pytest.mark.parametrize(
    "attribute_type,value",
    [
        ("ip-dst", "1.2.3.4"),
        ("yara", "rule r { condition: true }"),
        ("sigma", "title: r"),
    ],
)
def test_process_attribute_without_comment(attribute_type, value):
    """The MISP "comment" field is optional: an attribute without it must still
    produce its indicator instead of failing on the missing key."""
    attribute = {
        "uuid": "5e3c0a1e-1111-4222-8333-944455556666",
        "type": attribute_type,
        "category": "Network activity",
        "value": value,
        "to_ids": True,
        "timestamp": "1700000000",
    }
    author = stix2.Identity(
        id=pycti.Identity.generate_id(name="author", identity_class="organization"),
        name="author",
        identity_class="organization",
    )

    # Settings are frozen and both outputs are disabled by default
    config = MagicMock()
    config.misp_feed.create_indicators = True
    config.misp_feed.create_observables = True
    config.misp_feed.import_to_ids_no_score = None
    connector = MispFeed(config=config, helper=MagicMock())

    result = connector._process_attribute(
        author, [], [], [], None, [], attribute, "2", False
    )

    assert result["indicator"]["pattern"]


@pytest.mark.parametrize(
    "tag_name",
    [
        "tlp:clear",
        "tlp:white",
        "tlp:green",
        "tlp:amber",
        "tlp:amber+strict",
        "tlp:red",
        "TLP:CLEAR",
        "TLP:Amber",
    ],
)
def test_resolve_tags_skips_tlp_tags(tag_name):
    """TLP tags become markings, so they must not also be added as labels."""
    config = MagicMock()
    config.misp_feed.create_tags_as_labels = True
    connector = MispFeed(config=config, helper=MagicMock())

    labels = connector._resolve_tags([{"name": tag_name}, {"name": "my-label"}])

    assert labels == ["my-label"]
