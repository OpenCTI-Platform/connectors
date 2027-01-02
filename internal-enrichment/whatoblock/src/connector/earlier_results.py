"""What an earlier enrichment left in OpenCTI, read and updated through the OpenCTI API.

A verdict can drop on a later lookup, for example from `malicious` to
`suspicious` once its evidence ages. The bundle cannot express that: OpenCTI
only adds labels from a bundle, does not reactivate a revoked indicator and
does not move the `valid_until` of an existing indicator. So, when
`WHATOBLOCK_UPDATE_EARLIER_RESULTS` is on, the connector does these three
updates through the OpenCTI API, and only on what it wrote itself: labels with
the `whatoblock:` prefix and the indicator whose author is whatoblock.

OpenCTI keeps one indicator per pattern, and the id of the connector's
indicator comes from the pattern. Whatever the setting, the connector reads the
indicator with that id before it puts one in the bundle: when another author
created it, the bundle leaves the indicator out, so that it stays as it is.

The connector reads first, builds the whole bundle, and only then updates
through the API: an answer the bundle cannot be built from leaves the earlier
results as they are.

Every read and update runs in the draft of the message, if any:
`WhatoblockConnector` sets it on the client for each message. When the bundle
of a message goes to validation (`CONNECTOR_VALIDATE_BEFORE_IMPORT`, or a
message that asks for it) and there is no draft, nothing is updated through the
API: the update would skip the validation.
"""

from dataclasses import dataclass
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


@dataclass(frozen=True)
class EarlierState:
    """What the conversion needs to know about the earlier results of an address.

    Attributes:
        foreign_indicator: Whether an indicator with the connector's id exists
            and another author created it. The bundle then leaves it out.
        our_indicator: The connector's own indicator for the address, when it
            exists and earlier results are updated, else `None`.
    """

    foreign_indicator: bool = False
    our_indicator: dict[str, Any] | None = None


class EarlierResults:
    """Reads and, when enabled, updates what an earlier enrichment wrote."""

    def __init__(self, api: Any, author_id: str, logger: Any, update: bool) -> None:
        """Create the reader.

        Args:
            api: A `pycti.OpenCTIApiClient`.
            author_id: The STIX id of the connector's author.
            logger: The processor's logger.
            update: Whether to update earlier results
                (`WHATOBLOCK_UPDATE_EARLIER_RESULTS`). When off, the client only
                reads the indicator of the address.
        """
        self.api = api
        self.author_id = author_id
        self.logger = logger
        self.update = update
        self.direct_updates = True

    def set_draft_id(self, draft_id: str) -> None:
        """Work in a draft, or in live knowledge with `""`, as pycti does for its own clients."""
        self.api.set_draft_id(draft_id)

    def allow_direct_updates(self, allowed: bool) -> None:
        """Whether this message may update earlier results through the API."""
        self.direct_updates = allowed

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

    def read(
        self,
        message: EnrichmentMessage,
        indicator_wanted: bool,
    ) -> EarlierState:
        """Read the indicator of the address. Changes nothing in OpenCTI.

        Args:
            message: The enrichment message.
            indicator_wanted: Whether the new answer supports an indicator.

        Returns:
            What the conversion and `update_earlier()` need to know.
        """
        update = self.update and self.direct_updates
        if not (update or indicator_wanted):
            return EarlierState()
        entity = message.enrichment_entity
        pattern = pattern_for(entity.entity_type, message.stix_entity.value)
        indicator = self.api.indicator.read(id=Indicator.generate_id(pattern))
        ours = bool(indicator) and self._is_ours(indicator)
        foreign = bool(indicator) and not ours
        if foreign and indicator_wanted:
            self.logger.info(
                "Indicator of another author for the address, left out of the bundle",
                meta=message.to_log_metadata(),
            )
        return EarlierState(
            foreign_indicator=foreign,
            our_indicator=indicator if ours and update else None,
        )

    def update_earlier(
        self,
        message: EnrichmentMessage,
        answer: IPAnswer,
        now: datetime,
        indicator_wanted: bool,
        state: EarlierState,
    ) -> None:
        """When enabled, bring labels and indicator in line with the new answer.

        Called once the bundle of the answer is built.

        Args:
            message: The enrichment message.
            answer: The new answer.
            now: The time of the lookup.
            indicator_wanted: Whether the new answer supports an indicator.
            state: What `read()` found.
        """
        if self.update and not self.direct_updates:
            self.logger.info(
                (
                    "Earlier results left as they are: no update through the API "
                    "while validation is on"
                    if answer.verdict == "not_seen"
                    else "Earlier results not updated: the bundle goes to validation"
                ),
                meta=message.to_log_metadata(),
            )
        if not (self.update and self.direct_updates):
            return
        removed = self._remove_outdated_labels(
            message.enrichment_entity, labels_for(answer)
        )
        indicator = state.our_indicator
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

    def _is_ours(self, indicator: dict[str, Any]) -> bool:
        """Whether this connector's author created the indicator."""
        return (indicator.get("createdBy") or {}).get("standard_id") == self.author_id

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
