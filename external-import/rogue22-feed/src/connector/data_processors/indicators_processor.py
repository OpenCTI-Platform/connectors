"""Import the current Rogue22 list of SSH attackers as indicators.

`collect()` asks Rogue22 for the list and keeps the addresses that pass the
configured filters (confidence, sensors, a cap). `transform()` turns each one
into an address observable (with Rogue22's confidence as its score), an
`Indicator` based on it, and the `based-on` relationship, in pages that stay
well under 10,000 objects. Everything is marked with the configured TLP
(amber+strict by default). The author and the marking go in every page, so
no reference is left dangling.

The processor never sends, saves state or schedules: `ExternalImportConnector`
does.
"""

from __future__ import annotations

from collections.abc import Generator

from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import (
    BaseIdentifiedObject,
    Indicator,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from rogue22_feed_client import FeedIndicator, Rogue22FeedClient

LABEL = "ssh-bruteforce"
PAGE_SIZE = 2000  # addresses per bundle: 3 objects each, well under 10,000 objects


class IndicatorsProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Fetch the list and convert it to STIX."""

    work_name = "Rogue22 SSH attackers import"

    def post_init(self) -> None:
        """Create the client, the author and the marking once."""
        cfg = self.settings.rogue22_feed
        self.client = Rogue22FeedClient(
            base_url=str(cfg.api_base_url),
            api_key=cfg.api_key.get_secret_value(),
        )
        self.author = OrganizationAuthor(
            name="Rogue22",
            description="Rogue22 publishes live lists of addresses attacking SSH, "
            "built from its own sensors and servers.",
        )
        self.tlp_marking = TLPMarking(level=cfg.tlp_level)

    def collect(self) -> list[FeedIndicator]:
        """Fetch the list and keep the addresses that pass the filters.

        Returns:
            At most `max_indicators` addresses, highest confidence first.
        """
        cfg = self.settings.rogue22_feed
        fetched = self.client.get_indicators(
            days=cfg.window_days,
            min_attempts=cfg.min_attempts,
            min_sensors=cfg.min_sensors,
            ttl_hours=cfg.indicator_ttl_hours,
        )
        kept = [
            item
            for item in fetched
            if item.score >= cfg.min_confidence and item.sensors >= cfg.min_sensors
        ]
        kept.sort(key=lambda item: (item.score, item.attempts), reverse=True)
        self.logger.info(
            "Rogue22 list fetched",
            meta={"fetched": len(fetched), "kept": len(kept[: cfg.max_indicators])},
        )
        return kept[: cfg.max_indicators]

    def transform(
        self, items: list[FeedIndicator]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert the addresses to STIX objects, one bundle per page.

        An address that fails to convert is logged and skipped.
        """
        for start in range(0, len(items), PAGE_SIZE):
            objects: list[BaseIdentifiedObject] = []
            for item in items[start : start + PAGE_SIZE]:
                try:
                    objects += self._convert(item)
                except Exception:  # one bad address must not stop the run
                    self.logger.warning(
                        "Failed to convert an address, skipping it",
                        meta={"ip": item.ip},
                    )
            if objects:
                yield [self.author, self.tlp_marking] + objects

    def _convert(self, item: FeedIndicator) -> list[BaseIdentifiedObject]:
        """One address: observable, indicator and the relationship between them."""
        markings = [self.tlp_marking]
        observable_class = IPV6Address if item.version == 6 else IPV4Address
        observable = observable_class(
            value=item.ip,
            score=item.score,
            labels=[LABEL],
            author=self.author,
            markings=markings,
        )
        # Leave the description unset when the feed has none, so nothing already
        # imported for the address can be overwritten with an empty value.
        optional = {"description": item.description} if item.description else {}
        indicator = Indicator(
            name=f"SSH attacker {item.ip}",
            **optional,
            pattern=f"[ipv{item.version}-addr:value = '{item.ip}']",
            pattern_type="stix",
            main_observable_type="IPv6-Addr" if item.version == 6 else "IPv4-Addr",
            indicator_types=["malicious-activity"],
            valid_from=item.valid_from,
            valid_until=item.valid_until,
            score=item.score,
            labels=[LABEL],
            author=self.author,
            markings=markings,
        )
        relationship = Relationship(
            type="based-on",
            source=indicator,
            target=observable,
            author=self.author,
            markings=markings,
        )
        return [observable, indicator, relationship]
