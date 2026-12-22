import importlib.util
import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from settings import ConnectorSettings  # noqa: E402

# The connector's entrypoint module uses a hyphenated filename
# ("import-external-reference.py") which is not a valid Python identifier,
# so it cannot be imported with a regular `import` statement. We load it
# explicitly by file path instead.
_MAIN_PATH = os.path.join(
    os.path.dirname(__file__), "..", "src", "import-external-reference.py"
)
_spec = importlib.util.spec_from_file_location(
    "import_external_reference_main", _MAIN_PATH
)
main_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(main_module)

ImportExternalReferenceConnector = main_module.ImportExternalReferenceConnector


class StubConnectorSettings(ConnectorSettings):
    """
    Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
    It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
    """

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "ImportExternalReference",
                    "scope": "External-Reference",
                    "log_level": "error",
                    "auto": False,
                },
                "import_external_reference": {
                    "import_as_pdf": True,
                    "import_as_md": True,
                    "import_pdf_as_md": True,
                    "timestamp_files": False,
                    "cache_size": 32,
                    "cache_ttl": 3600,
                    "browser_worker_count": 4,
                    "max_download_size": 52428800,
                },
            }
        )


@pytest.fixture
def connector(mock_opencti_connector_helper, monkeypatch):
    """Build a connector instance on the stubbed settings, with the OpenCTI API mocked."""
    monkeypatch.setattr(main_module, "ConnectorSettings", StubConnectorSettings)
    return ImportExternalReferenceConnector()
