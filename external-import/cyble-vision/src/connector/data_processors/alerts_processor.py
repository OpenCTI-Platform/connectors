"""Import Cyble Vision alerts into OpenCTI."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Generator

from connector.mappers import AlertConversionError, map_alert
from connector.mappers.common import parse_datetime, try_parse_datetime
from connectors_sdk import ApiClientError, BaseDataProcessor
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from cyble_client import CybleVisionClient

if TYPE_CHECKING:
    from connector.settings import ConnectorSettings
    from connector.state import ConnectorState
    from connectors_sdk.models import BaseIdentifiedObject


class AlertsProcessor(BaseDataProcessor):
    """Fetch Vision alerts and convert them to STIX.

    One API request per service (required by the Alerts API). Pages are
    yielded so a large tenant never sits entirely in memory.
    """

    settings: ConnectorSettings
    state: ConnectorState

    work_name = "Cyble Vision alerts import"

    def post_init(self) -> None:
        cfg = self.settings.cyble_vision
        self.client = CybleVisionClient(
            base_url=str(cfg.api_base_url),
            api_token=cfg.api_token.get_secret_value(),
            page_size=cfg.page_size,
            logger=self.logger,
        )
        self.author = OrganizationAuthor(
            name="Cyble",
            description="Cyble Vision threat intelligence and digital risk protection.",
        )
        self.tlp_marking = TLPMarking(level=cfg.tlp_level)

    def collect(self) -> Generator[tuple[str, list[dict]], None, None]:
        """Yield ``(service, page)`` tuples of raw alerts."""
        # transform() names each work after its service; start every run from
        # the class default instead of the previous run's last service.
        self.work_name = type(self).work_name
        until = datetime.now(timezone.utc)
        services = self._services()

        for service in services:
            since = self._since_for(service)
            self.logger.info(
                "Collecting Cyble Vision alerts",
                meta={
                    "service": service,
                    "since": since.isoformat(),
                    "until": until.isoformat(),
                },
            )
            try:
                for page in self.client.iter_alerts(
                    service=service,
                    since=since,
                    until=until,
                    exclude_statuses=self.settings.cyble_vision.exclude_statuses,
                ):
                    yield service, page
            except ApiClientError as err:
                # One unentitled or failing service must not stop the whole run.
                # Its checkpoint is left as is, so the next run retries the window.
                self.logger.warning(
                    "Skipping Cyble Vision service after API error",
                    meta={"service": service, "error": str(err)},
                )
            else:
                # The SDK sends each page before asking for the next, so every
                # alert up to `until` is imported. Recording it also covers
                # services that returned nothing this run.
                self._advance_checkpoint(service, until)

    def transform(
        self, pages: Generator[tuple[str, list[dict]], None, None]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each page and advance that service's high-water mark."""
        cfg = self.settings.cyble_vision

        for service, page in pages:
            stix_objects: list[BaseIdentifiedObject] = []
            last_created = None

            for alert in page:
                try:
                    stix_objects.extend(
                        map_alert(
                            alert,
                            author=self.author,
                            marking=self.tlp_marking,
                            portal_url_template=cfg.portal_url_template,
                            include_plaintext_credentials=cfg.include_plaintext_credentials,
                            logger=self.logger,
                        )
                    )
                    last_created = (
                        try_parse_datetime(alert.get("created_at")) or last_created
                    )
                except AlertConversionError as err:
                    # Only reached when the generic fallback also failed.
                    self.logger.error(
                        "Failed to convert alert, skipping it",
                        meta={
                            "alert_id": alert.get("id"),
                            "service": service,
                            "error": str(err),
                        },
                    )

            if last_created:
                self._advance_checkpoint(service, last_created)

            if stix_objects:
                self.work_name = f"Cyble Vision alerts import - {service}"
                yield [self.author, self.tlp_marking] + stix_objects

    def _services(self) -> list[str]:
        entitled = self.client.list_services()
        allow = self.settings.cyble_vision.alert_services
        if not allow:
            selected = list(entitled)
        else:
            selected = [name for name in entitled if name in allow]
        missing = sorted(set(allow) - set(entitled))
        if missing:
            self.logger.warning(
                "Configured services are not entitled for this token",
                meta={"missing": missing},
            )
        skip = set()
        cfg = self.settings.cyble_vision
        if cfg.enable_advisories:
            skip.add("advisory")
        if cfg.enable_newsflash:
            skip.add("flash_report")
        if cfg.enable_newsfeed:
            skip.add("news_feed")
        if skip:
            dropped = [name for name in selected if name in skip]
            selected = [name for name in selected if name not in skip]
            if dropped:
                self.logger.info(
                    "Skipping document alert services; engine APIs own those Reports",
                    meta={"skipped": dropped},
                )
        return selected

    def _checkpoint(self, service: str) -> datetime | None:
        raw = (self.state.last_alert_created_at or {}).get(service)
        return parse_datetime(raw) if raw else None

    def _advance_checkpoint(self, service: str, moment: datetime) -> None:
        current = self._checkpoint(service)
        if current is None or moment > current:
            self.state.last_alert_created_at = {
                **(self.state.last_alert_created_at or {}),
                service: moment.isoformat(),
            }

    def _since_for(self, service: str) -> datetime:
        # Not the connector-wide last_run: it advances even when this service
        # failed, and a service enabled later still needs its full lookback.
        return self._checkpoint(service) or self.settings.cyble_vision.import_since
