import runpy
from pathlib import Path
from unittest.mock import MagicMock

import pytest

MAIN_PATH = Path(__file__).parent.parent / "src" / "main.py"


@pytest.fixture
def mocks(monkeypatch) -> dict:
    """Replace settings, helper and connector so `main.py` runs offline."""
    mocks = {
        "settings": MagicMock(),
        "helper": MagicMock(),
        "connector": MagicMock(),
    }
    monkeypatch.setattr("connector.ConnectorSettings", mocks["settings"])
    monkeypatch.setattr("pycti.OpenCTIConnectorHelper", mocks["helper"])
    monkeypatch.setattr("connector.SilentpushConnector", mocks["connector"])
    return mocks


def run_main():
    runpy.run_path(str(MAIN_PATH), run_name="__main__")


def test_main_runs_connector_when_ping_succeeds(mocks):
    mocks["connector"].return_value.client.ping.return_value = True

    run_main()

    mocks["connector"].return_value.run.assert_called_once()


def test_main_exits_when_ping_fails(mocks):
    mocks["connector"].return_value.client.ping.return_value = False

    with pytest.raises(SystemExit) as exit_info:
        run_main()

    assert exit_info.value.code == 1
    mocks["connector"].return_value.run.assert_not_called()
    mocks["helper"].return_value.connector_logger.error.assert_called_once()


def test_main_exits_on_startup_error(mocks):
    mocks["settings"].side_effect = ValueError("bad config")

    with pytest.raises(SystemExit) as exit_info:
        run_main()

    assert exit_info.value.code == 1
