"""Take an earlier whatoblock verdict off an observable when a new answer drops it.

A verdict can drop on a later lookup, for example from `malicious` to
`suspicious` once its evidence ages. The bundle cannot express that: OpenCTI
only adds labels from a bundle, does not reactivate a revoked indicator and
does not move the `valid_until` of an existing indicator. So, when
`WHATOBLOCK_UPDATE_EARLIER_RESULTS` is on, the connector does these three
updates through the OpenCTI API, and only on what it wrote itself: labels with
the `whatoblock:` prefix and the indicator whose author is whatoblock.
"""

from datetime import datetime
from typing import Any

from connector.converter import (
    INDICATOR_TYPES,
    LABEL_PREFIX,
    VERDICT_COLORS,
    labels_for,
    pattern_for,
)
from connectors_sdk import EnrichmentMessage
from pycti import Indicator
from whatoblock_client import IPAnswer, iso


class EarlierResults:
    """Updates what an earlier enrichment wrote, through the OpenCTI API."""

    def __init__(self, api: Any, author_id: str, logger: Any) -> None:
        """Create the updater.

        Args:
            api: A `pycti.OpenCTIApiClient`.
            author_id: The STIX id of the connector's author.
            logger: The processor's logger.
        """
        self.api = api
        self.author_id = author_id
        self.logger = logger

    def create_verdict_labels(self) -> None:
        """Create the three verdict labels with their colors, once at start."""
        for verdict, color in VERDICT_COLORS.items():
            label = self.api.label.read_or_create_unchecked(
                value=LABEL_PREFIX + verdict, color=color
            )
            if label is None:
                self.logger.warning(
                    "Label could not be created, create it by hand to set its color",
                    meta={"label": LABEL_PREFIX + verdict},
                )

    def update(
        self,
        message: EnrichmentMessage,
        answer: IPAnswer,
        now: datetime,
        indicator_wanted: bool,
    ) -> None:
        """Bring labels and indicator in line with the new answer.

        Args:
            message: The enrichment message.
            answer: The new answer.
            now: The time of the lookup.
            indicator_wanted: Whether the new answer supports an indicator.
        """
        entity = message.enrichment_entity
        removed = self._remove_outdated_labels(entity, labels_for(answer))
        pattern = pattern_for(entity.entity_type, message.stix_entity.value)
        indicator = self._our_indicator(pattern)
        revoked = False
        if indicator and not indicator_wanted:
            revoked = self._revoke(indicator, now)
        elif indicator:
            self._refresh(indicator, answer)
        if removed or revoked:
            self.logger.info(
                "Earlier whatoblock verdict taken off",
                meta={
                    **message.to_log_metadata(),
                    "removed_labels": sorted(removed),
                    "indicator_revoked": revoked,
                },
            )

    def _remove_outdated_labels(self, entity: Any, labels: set[str]) -> set[str]:
        """A bundle only adds labels, so the labels the answer no longer gives come off by API."""
        removed = set()
        for label in getattr(entity, "objectLabel", None) or []:
            value = label.get("value", "")
            if value.startswith(LABEL_PREFIX) and value not in labels:
                self.api.stix_cyber_observable.remove_label(
                    id=entity.id, label_id=label["id"]
                )
                removed.add(value)
        return removed

    def _our_indicator(self, pattern: str) -> dict[str, Any] | None:
        """The indicator for this pattern, if this connector's author created it."""
        indicator = self.api.indicator.read(id=Indicator.generate_id(pattern))
        if (
            indicator
            and (indicator.get("createdBy") or {}).get("standard_id") == self.author_id
        ):
            return indicator
        return None

    def _revoke(self, indicator: dict[str, Any], now: datetime) -> bool:
        if indicator.get("revoked"):
            return False
        self.api.stix_domain_object.update_field(
            id=indicator["id"],
            input=[
                {"key": "revoked", "value": [True]},
                {"key": "valid_until", "value": [iso(now)]},
                {"key": "x_opencti_detection", "value": [False]},
            ],
        )
        return True

    def _refresh(self, indicator: dict[str, Any], answer: IPAnswer) -> None:
        """A bundle neither reactivates a revoked indicator nor moves its valid_until."""
        indicator_type, confidence = INDICATOR_TYPES[answer.verdict]
        self.api.stix_domain_object.update_field(
            id=indicator["id"],
            input=[
                {"key": "revoked", "value": [False]},
                {"key": "valid_until", "value": [iso(answer.valid_until)]},
                {"key": "x_opencti_score", "value": [answer.score]},
                {
                    "key": "x_opencti_detection",
                    "value": [answer.verdict == "malicious"],
                },
                {"key": "indicator_types", "value": [indicator_type]},
                {"key": "confidence", "value": [confidence]},
            ],
        )
        # The bundle adds the label of the new verdict, the one of the earlier
        # verdict comes off.
        keep = LABEL_PREFIX + answer.verdict
        for label in indicator.get("objectLabel") or []:
            value = label.get("value", "")
            if value.startswith(LABEL_PREFIX) and value != keep:
                self.api.stix_domain_object.remove_label(
                    id=indicator["id"], label_id=label["id"]
                )
