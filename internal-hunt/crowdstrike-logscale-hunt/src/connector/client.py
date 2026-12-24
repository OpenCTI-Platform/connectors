"""Client of the LogScale query jobs API.

Falcon Next-Gen SIEM serves the API under `/humio`, with OAuth2 client
credentials. A LogScale cluster serves it at its root, with an API token. A
query runs as a job: it is created, polled until it is done, then deleted.
"""

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote

import requests
from connector.settings import CrowdstrikeLogscaleHuntConfig
from connectors_sdk.connectors.internal_hunt.api_client import HuntApiClient
from connectors_sdk.connectors.internal_hunt.deadline import HuntDeadline
from connectors_sdk.connectors.internal_hunt.exceptions import HuntError

TOKEN_PATH = "/oauth2/token"
TOKEN_MARGIN_SECONDS = 120
POLL_SECONDS = 1.0
ACCESS_HINTS = {
    "falcon": "check the client ID and secret, and that the API client has the NGSIEM Read and Write scopes.",
    "logscale": "check the API token, and that it may search this repository.",
}


@dataclass
class QueryResult:
    """What a query returned.

    Attributes:
        rows: Events, or the rows of an aggregate such as `count()` or `groupBy()`.
        is_aggregate: Whether the query ends with an aggregate.
        has_more: Whether more events match than the rows returned.
        warnings: What LogScale says it could not search.
    """

    rows: list[dict[str, Any]]
    is_aggregate: bool
    has_more: bool
    warnings: list[str]


class LogScaleClient(HuntApiClient):
    """Runs queries on one repository."""

    def __init__(self, config: CrowdstrikeLogscaleHuntConfig):
        super().__init__(
            str(config.base_url),
            access_hint=ACCESS_HINTS[config.deployment],
            ssl_verify=config.verify_ssl,
        )
        self._config = config
        self._falcon = config.deployment == "falcon"
        prefix = "/humio" if self._falcon else ""
        self._jobs = f"{prefix}/api/v1/repositories/{quote(config.repository, safe='')}/queryjobs"
        self._token = config.api_token.get_secret_value() if config.api_token else ""
        self._token_expires_at = 0.0 if self._falcon else float("inf")

    def _raw_request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        if path != TOKEN_PATH:
            kwargs["headers"] = {"Authorization": f"Bearer {self._token}"}
        # A redirect would send the credentials or the query somewhere else.
        return super()._raw_request(method, path, allow_redirects=False, **kwargs)

    def _authenticate(self, deadline: HuntDeadline) -> None:
        if time.monotonic() < self._token_expires_at:
            return
        secret = self._config.client_secret
        answer = self.call(
            "POST",
            TOKEN_PATH,
            deadline,
            data={
                "client_id": self._config.client_id,
                "client_secret": secret.get_secret_value() if secret else "",
            },
        )
        if not isinstance(answer, dict) or not answer.get("access_token"):
            raise HuntError("CrowdStrike gave no access token: check base_url.")
        self._token = answer["access_token"]
        lifetime = float(answer.get("expires_in") or 1800)
        self._token_expires_at = time.monotonic() + lifetime - TOKEN_MARGIN_SECONDS

    def query(
        self, query: str, start: datetime, end: datetime, deadline: HuntDeadline
    ) -> QueryResult:
        """Run a query over a period.

        Raises:
            HuntError: If LogScale refuses the query or does not finish it in time.
        """
        self._authenticate(deadline)
        created = self.call(
            "POST",
            self._jobs,
            deadline,
            json={
                "queryString": query,
                "start": int(start.timestamp() * 1000),
                "end": int(end.timestamp() * 1000),
                "isLive": False,
            },
        )
        job_id = created.get("id") if isinstance(created, dict) else None
        if not job_id:
            raise HuntError("LogScale did not start the search: check base_url.")
        path = f"{self._jobs}/{quote(str(job_id), safe='')}"
        try:
            return self._wait(path, deadline)
        finally:
            self._delete_job(path)

    def _wait(self, path: str, deadline: HuntDeadline) -> QueryResult:
        while True:
            self._authenticate(deadline)
            answer = self.call("GET", path, deadline)
            if not isinstance(answer, dict):
                raise HuntError("LogScale gave an answer that cannot be read.")
            if answer.get("cancelled"):
                raise HuntError("LogScale cancelled the search.")
            meta = answer.get("metaData") or {}
            if answer.get("done"):
                extra = meta.get("extraData") or {}
                warnings = [
                    *(answer.get("warnings") or []),
                    *(meta.get("warnings") or []),
                ]
                return QueryResult(
                    rows=answer.get("events") or [],
                    is_aggregate=bool(meta.get("isAggregate")),
                    has_more=str(extra.get("hasMoreEvents")).lower() == "true",
                    warnings=[
                        str(w.get("message") or w) if isinstance(w, dict) else str(w)
                        for w in warnings
                    ],
                )
            poll_after = meta.get("pollAfter")
            deadline.sleep(poll_after / 1000 if poll_after else POLL_SECONDS)

    def _delete_job(self, path: str) -> None:
        """Free the platform. LogScale also stops a job that is no longer polled."""
        try:
            self._raw_request("DELETE", path, timeout=10)
        except requests.RequestException:
            pass
