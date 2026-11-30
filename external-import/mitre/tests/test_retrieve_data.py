import io
import json
import urllib.error
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from src.__main__ import Mitre
from src.models.configs.mitre_configs import _ConfigLoaderMitre

URL = "https://example.test/enterprise.json"


@pytest.fixture
def helper():
    return MagicMock()


@pytest.fixture
def connector(helper):
    config = SimpleNamespace(
        mitre=_ConfigLoaderMitre(), model_dump_pycti=lambda: {}  # helper is mocked
    )
    with patch("src.__main__.ConfigLoader", return_value=config), patch(
        "src.__main__.OpenCTIConnectorHelper", return_value=helper
    ):
        return Mitre()


def test_retrieve_data_returns_the_bundle(connector):
    bundle = {"objects": [{"type": "malware", "id": "malware--1"}]}
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    assert [obj["id"] for obj in data["objects"]] == ["malware--1"]


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(urllib.error.URLError("unreachable"), id="url_error"),
        pytest.param(
            urllib.error.HTTPError(URL, 503, "unavailable", {}, None), id="http_error"
        ),
        pytest.param(
            urllib.error.ContentTooShortError("too short", b""), id="content_too_short"
        ),
    ],
)
def test_retrieve_data_re_raises_a_download_error(connector, helper, error):
    with patch("src.__main__.urllib.request.urlopen", side_effect=error):
        with pytest.raises(type(error)) as raised:
            connector.retrieve_data(URL)

    assert raised.value is error
    helper.log_error.assert_called_once()
    helper.metric.inc.assert_called_once_with("client_error_count")


def test_run_re_raises_the_error_of_a_run(connector, helper):
    error = RuntimeError("boom")
    helper.get_run_and_terminate.return_value = False
    connector.process_data = MagicMock(side_effect=error)

    with patch("src.__main__.time.sleep"):
        with pytest.raises(RuntimeError) as raised:
            connector.run()

    assert raised.value is error
    helper.log_error.assert_called_once_with("boom")
