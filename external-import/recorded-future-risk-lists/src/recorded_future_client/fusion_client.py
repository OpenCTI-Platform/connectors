"""Client of the Recorded Future Fusion v3 files API.

See https://docs.recordedfuture.com/reference/fusion-files-get
"""

import csv
import io
import tempfile
from collections.abc import Generator
from urllib.parse import quote

from connectors_sdk import BaseClientApi

FUSION_V3_URL = "https://api.recordedfuture.com/fusion/v3"
VULNERABILITY_RISKLIST_URL = "https://api.recordedfuture.com/v2/vulnerability/risklist"
_DOWNLOAD_CHUNK_SIZE = 1024 * 1024
_MAX_FIELD_SIZE = 2**31 - 1  # sys.maxsize overflows the C long on Windows


class FusionClient(BaseClientApi):
    """Reads Fusion files: `HEAD` for the ETag, `GET` streamed to disk."""

    def __init__(self, token: str, user_agent: str) -> None:
        """Build the client.

        Args:
            token: Recorded Future API token.
            user_agent: Value of the `User-Agent` header.
        """
        # Risk list files weigh hundreds of MB: allow a long download
        super().__init__(FUSION_V3_URL, timeout=600)
        self._token = token
        self._user_agent = user_agent

    @property
    def session_headers(self) -> dict[str, str]:
        """Authentication headers."""
        return {"X-RFToken": self._token, "User-Agent": self._user_agent}

    @staticmethod
    def _file_path(path: str) -> str:
        return "files/" + quote(path, safe="")

    def get_etag(self, path: str) -> str | None:
        """Return the ETag of a Fusion file, without downloading it."""
        response = self._raw_request("HEAD", self._file_path(path))
        if not response.ok:
            self._raise_for_status(response, "HEAD", path)
        return response.headers.get("ETag")

    def has_vulnerability_module(self) -> bool:
        """Tell whether the subscription includes the Vulnerability module.

        Same check as the legacy connector: the Fusion file alone may be
        readable without the module.
        """
        response = self._raw_request("HEAD", VULNERABILITY_RISKLIST_URL)
        if response.status_code in (401, 403):
            return False
        if not response.ok:
            self._raise_for_status(response, "HEAD", VULNERABILITY_RISKLIST_URL)
        return True

    def iter_csv_rows(self, path: str) -> Generator[dict[str, str], None, None]:
        """Download a CSV Fusion file and yield its rows.

        The file goes to a temporary file first, so memory use does not grow
        with the size of the risk list.
        """
        with tempfile.TemporaryFile() as file:
            with self._raw_request(
                "GET",
                self._file_path(path),
                stream=True,
                headers={"Accept": "*/*"},
            ) as response:
                if not response.ok:
                    self._raise_for_status(response, "GET", path)
                for chunk in response.iter_content(_DOWNLOAD_CHUNK_SIZE):
                    file.write(chunk)
            file.seek(0)
            # `Links` and `EvidenceDetails` hold JSON that can exceed the
            # default 128 KB limit of a csv field
            csv.field_size_limit(_MAX_FIELD_SIZE)
            yield from csv.DictReader(
                io.TextIOWrapper(file, encoding="utf-8", newline="")
            )
