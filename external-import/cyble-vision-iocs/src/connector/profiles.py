"""Threat actor and malware profiles, fetched at most once per run."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from connector.errors import provider_error
from connector.helpers import names
from connectors_sdk import ApiClientError
from connectors_sdk.client.exceptions import ApiForbiddenError, ApiUnauthorizedError
from cyble_client import CybleProfileClient, profile_key


@dataclass
class PageProfiles:
    """Profiles of the threats named on one page, already fetched.

    ``transform()`` reads these, so it never calls the API itself.
    """

    actors: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    malwares: dict[str, dict[str, Any] | None] = field(default_factory=dict)

    def actor(self, name: str) -> dict[str, Any] | None:
        """Profile of a threat actor named on the page, or None."""
        return self.actors.get(name)

    def malware(self, name: str) -> dict[str, Any] | None:
        """Profile of a malware named on the page, or None."""
        return self.malwares.get(name)


class Profiles:
    """Per-run cache in front of the profile API.

    A missing profile, or a failed lookup, gives None: the threat is then
    imported with its name only, and the IOC import carries on. A rejected
    token stops the lookups for the rest of the run.
    """

    def __init__(self, client: CybleProfileClient | None, logger) -> None:
        self._client = client
        self._logger = logger
        self._cache: dict[tuple[str, str], dict[str, Any] | None] = {}

    def actor(self, name: str) -> dict[str, Any] | None:
        """Cyble profile of a threat actor, or None."""
        return self._lookup("actor", name)

    def malware(self, name: str) -> dict[str, Any] | None:
        """Cyble profile of a malware family, or None."""
        return self._lookup("malware", name)

    def prefetch(self, iocs: list[dict[str, Any]]) -> PageProfiles:
        """Fetch the profiles of every threat named on a page of IOCs."""
        page = PageProfiles()
        for ioc in iocs:
            for name in names(ioc.get("related_threat_actors")):
                page.actors[name] = self.actor(name)
            for name in names(ioc.get("related_malware")):
                page.malwares[name] = self.malware(name)
        return page

    @property
    def lookups(self) -> int:
        """Number of distinct profiles requested so far."""
        return len(self._cache)

    def _lookup(self, kind: str, name: str) -> dict[str, Any] | None:
        key = profile_key(name)
        if self._client is None or not key:
            return None
        if (kind, key) in self._cache:
            return self._cache[(kind, key)]
        fetch: Callable[[str], dict[str, Any] | None] = (
            self._client.get_actor if kind == "actor" else self._client.get_malware
        )
        profile = None
        try:
            profile = fetch(key)
        except (ApiUnauthorizedError, ApiForbiddenError) as err:
            # Reported once: lookups stop for the rest of the run.
            error = provider_error(err, "Cyble Vision profile API rejected the token")
            self._logger.error(
                "Cyble Vision profile API rejected the token, "
                "importing threat names only for the rest of this run",
                meta={"code": error.code, "error": str(err)},
            )
            self._client = None
        except ApiClientError as err:
            self._logger.warning(
                "Cyble Vision profile lookup failed, importing the name only",
                meta={"kind": kind, "key": key, "error": str(err)},
            )
        if profile is None:
            self._logger.debug(
                "No Cyble Vision profile", meta={"kind": kind, "key": key}
            )
        self._cache[(kind, key)] = profile
        return profile
