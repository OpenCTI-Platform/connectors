"""HTTP client of the offensive.agency API v1 (free, read-only, no key)."""

from collections.abc import Generator
from datetime import date
from typing import Any

from connectors_sdk import ApiClientError, BaseClientApi
from connectors_sdk.exceptions.error import DataRetrievalError
from offensive_agency_client.models import Agent, Domain, Host, ItemT, Level, Page
from pydantic import BaseModel, ValidationError

API_BASE_URL = "https://www.offensive.agency/api/v1"
PAGE_SIZE = 1000


class OffensiveAgencyClient(BaseClientApi):
    """Client of the offensive.agency API v1.

    `BaseClientApi` provides the session, retries on 429/5xx and the typed HTTP
    errors. Every failure is raised as a `DataRetrievalError`.
    """

    def __init__(self, page_size: int = PAGE_SIZE) -> None:
        """Initialize the client.

        Args:
            page_size: Number of records asked per page (the API accepts up to 10000).
        """
        super().__init__(base_url=API_BASE_URL)
        self._page_size = page_size

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request."""
        return {"User-Agent": "opencti-connector-offensive-agency"}

    def get_agents(self) -> list[Agent]:
        """Fetch every agent known to the tracker.

        Returns:
            The agents, tracked or only reviewed.

        Raises:
            DataRetrievalError: If the request fails or the answer is malformed.
        """
        answer = self._fetch("/agents")
        try:
            return [Agent.model_validate(item) for item in answer["data"]]
        except (KeyError, TypeError, ValidationError) as err:
            raise DataRetrievalError(
                "Malformed answer from offensive.agency on /agents"
            ) from err

    def iter_hosts(
        self, last_seen_from: date, level: Level | None
    ) -> Generator[Page[Host], None, None]:
        """Fetch the hosts seen since a day, page by page.

        Args:
            last_seen_from: First day (inclusive) of observation to fetch.
            level: Detection level to keep, or None for every level.

        Yields:
            One page of hosts at a time.
        """
        yield from self._paginate(
            "/hosts", self._filters(last_seen_from, level), Page[Host]
        )

    def iter_domains(
        self, last_seen_from: date, level: Level | None
    ) -> Generator[Page[Domain], None, None]:
        """Fetch the domain names seen since a day, page by page.

        Args:
            last_seen_from: First day (inclusive) of observation to fetch.
            level: Detection level to keep, or None for every level.

        Yields:
            One page of domain names at a time.
        """
        yield from self._paginate(
            "/domains", self._filters(last_seen_from, level), Page[Domain]
        )

    @staticmethod
    def _filters(last_seen_from: date, level: Level | None) -> dict[str, Any]:
        params: dict[str, Any] = {
            "scope": "all",
            "last_seen_from": last_seen_from.isoformat(),
        }
        if level:
            params["level"] = level
        return params

    def _paginate(
        self,
        endpoint: str,
        params: dict[str, Any],
        page_model: type[Page[ItemT]],
    ) -> Generator[Page[ItemT], None, None]:
        offset = 0
        while True:
            answer = self._fetch(
                endpoint, {**params, "limit": self._page_size, "offset": offset}
            )
            page = self._validate(page_model, answer, endpoint)
            self.logger.info(
                "Page fetched",
                meta={
                    "endpoint": endpoint,
                    "offset": offset,
                    "count": len(page.data),
                    "total": page.meta.total,
                },
            )
            yield page
            if not page.meta.next or not page.data:
                return
            offset += len(page.data)

    def _fetch(self, endpoint: str, params: dict[str, Any] | None = None) -> Any:
        try:
            return self._get(endpoint, params=params)
        except ApiClientError as err:
            raise DataRetrievalError(
                f"Failed to fetch {endpoint} from offensive.agency: {err}"
            ) from err

    @staticmethod
    def _validate(model: type[BaseModel], answer: Any, endpoint: str) -> Any:
        try:
            return model.model_validate(answer)
        except ValidationError as err:
            raise DataRetrievalError(
                f"Malformed answer from offensive.agency on {endpoint}"
            ) from err
