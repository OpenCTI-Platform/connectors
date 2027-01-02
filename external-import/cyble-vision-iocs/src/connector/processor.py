"""Fetch Cyble Vision IOCs slice by slice and convert them to STIX."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Generator

from connector.dedupe import SentObjects
from connector.errors import provider_error
from connector.mapper import MappingContext, UnsupportedIocType, map_ioc
from connector.profiles import PageProfiles, Profiles
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import ApiClientError, BaseDataProcessor, DataConversionError
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from cyble_client import CybleIocClient, CybleProfileClient, IocFilters

# One fetched page with the profiles of the threats it names, tagged with the
# end of the slice it belongs to and whether it is the slice's last page.
Page = tuple[list[dict[str, Any]], PageProfiles, datetime, bool]


def parse_checkpoint(value: str | None) -> datetime | None:
    """Read an ISO checkpoint from state, or None."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


class IocsProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Import IOCs whose last_seen moved since the last run."""

    work_name = "Cyble Vision IOCs import"

    def post_init(self) -> None:
        cfg = self.settings.cyble_vision_iocs
        self.client = CybleIocClient(
            base_url=str(cfg.api_base_url),
            api_token=cfg.api_token.get_secret_value(),
            logger=self.logger,
        )
        self.profile_client = (
            CybleProfileClient(
                base_url=str(cfg.profile_api_url),
                api_token=cfg.api_token.get_secret_value(),
            )
            if cfg.fetch_profiles
            else None
        )
        self.profiles = Profiles(self.profile_client, self.logger)
        self.filters = IocFilters(
            ioc_types=list(cfg.ioc_types),
            min_risk_score=cfg.min_risk_score,
            max_risk_score=cfg.max_risk_score,
            confidence_ratings=list(cfg.confidence_ratings),
            regions=list(cfg.regions),
            industries=list(cfg.industries),
            country_codes=list(cfg.country_codes),
            threat_actors=list(cfg.threat_actors),
            malware=list(cfg.malware),
            behaviour_tags=list(cfg.behaviour_tags),
        )
        self.author = OrganizationAuthor(
            name="Cyble",
            description="Cyble Vision threat intelligence and digital risk protection.",
        )
        self.marking = TLPMarking(level=cfg.tlp_level)
        self.context = MappingContext(
            author=self.author,
            marking=self.marking,
            create_observables=cfg.create_observables,
            indicator_validity=cfg.indicator_validity,
        )

    def slices(self, now: datetime) -> list[tuple[datetime, datetime]]:
        """Time slices from the checkpoint (or the first-run lookback) to now."""
        cfg = self.settings.cyble_vision_iocs
        since = parse_checkpoint(self.state.last_seen_until) or cfg.import_since
        out = []
        while since < now:
            until = min(since + cfg.window_size, now)
            out.append((since, until))
            since = until
        return out

    def collect(self) -> Generator[Page, None, None]:
        now = datetime.now(timezone.utc)
        # Profiles are cached for this run only, so the next run sees updates.
        self.profiles = Profiles(self.profile_client, self.logger)
        for since, until in self.slices(now):
            self.logger.info(
                "Collecting Cyble Vision IOCs",
                meta={"since": since.isoformat(), "until": until.isoformat()},
            )
            pending: list[dict[str, Any]] | None = None
            try:
                for page in self.client.iter_iocs(
                    filters=self.filters, since=since, until=until
                ):
                    # Hold one page back so the slice's last page is known.
                    if pending is not None:
                        yield pending, self.profiles.prefetch(pending), until, False
                    pending = page
            except ApiClientError as err:
                # Stop here: the checkpoint stays at the last complete slice,
                # and the next run retries this one. The run is not raised out
                # of, since the SDK saves state only when a run returns; the
                # recorded error is what reports the failure to OpenCTI.
                error = provider_error(err, "Cyble Vision IOC fetch failed")
                self.logger.error(
                    "Cyble Vision IOC API error, stopping this run",
                    meta={
                        "code": error.code,
                        "since": since.isoformat(),
                        "error": str(err),
                    },
                )
                return
            last = pending or []
            yield last, self.profiles.prefetch(last), until, True

    def transform(
        self, pages: Generator[Page, None, None]
    ) -> Generator[list[Any], None, None]:
        # IOC -> its content as last converted in this run.
        sent_iocs: dict[str, str] = {}
        sent_objects = SentObjects()
        for iocs, profiles, until, slice_done in pages:
            objects: list[Any] = []
            for ioc in iocs:
                key = f"{ioc.get('ioc_type')}|{ioc.get('ioc')}"
                content = json.dumps(ioc, sort_keys=True, default=str)
                # The same IOC can come back in a later slice of the same run:
                # skip an identical copy, convert a changed one.
                if sent_iocs.get(key) == content:
                    continue
                try:
                    objects.extend(map_ioc(ioc, self.context, profiles))
                    sent_iocs[key] = content
                except UnsupportedIocType as err:
                    self.logger.warning(
                        "Skipping IOC with unsupported type",
                        meta={"ioc_type": str(err)},
                    )
                except Exception as err:
                    error = DataConversionError(f"Failed to convert IOC: {err}")
                    self.logger.warning(
                        "Failed to convert IOC, skipping it",
                        meta={
                            "code": error.code,
                            "ioc_type": ioc.get("ioc_type"),
                            "error": str(err),
                        },
                    )
            new_objects = sent_objects.select_new(objects)
            if new_objects:
                yield [self.author, self.marking] + new_objects
            if slice_done:
                # Reached only after the slice's bundles were handed to OpenCTI.
                self.state.last_seen_until = until.isoformat()
        self.logger.info(
            "Cyble Vision IOC run converted",
            meta={
                "iocs": len(sent_iocs),
                "objects_sent": len(sent_objects),
                "profile_lookups": self.profiles.lookups,
            },
        )
