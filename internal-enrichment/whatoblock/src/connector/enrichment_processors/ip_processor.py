"""Enrich IPv4 and IPv6 addresses with the whatoblock IP Intelligence API."""

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from connector.converter import (
    build_author,
    build_observable,
    context_objects,
    indicator_objects,
    indicator_wanted,
    labels_for,
    without_stale_labels,
)
from connector.earlier_results import EarlierResults, EarlierState
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import Reference
from pycti import OpenCTIApiClient
from whatoblock_client import IPAnswer, WhatoblockClient, WhatoblockError


def ssl_verify_option(value: object) -> bool | str | None:
    """`OPENCTI_SSL_VERIFY` as pycti reads it: a boolean, or a CA bundle path."""
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on"}:
            return True
        if lowered in {"false", "0", "no", "off"}:
            return False
        return value
    if isinstance(value, bool) or value is None:
        return value
    return bool(value)


# The API reads at most 45 characters, the longest form of an IPv6 address.
MAX_ADDRESS_LENGTH = 45


def refusal_reason(value: Any) -> str | None:
    """Why the API would refuse `value` (400 `invalid_ip`), or `None` when it is a single address.

    Python accepts an IPv6 zone id (`fe80::1%eth0`), the API does not.
    """
    if not isinstance(value, str):
        return "is not a single IP address"
    if "%" in value:
        return "has an IPv6 zone id, which the API does not accept"
    if len(value) > MAX_ADDRESS_LENGTH or value != value.strip():
        return "is not a single IP address"
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "is not a single IP address"
    return None


@dataclass(frozen=True)
class Lookup:
    """The answer for one address and the time it was looked up."""

    answer: IPAnswer
    checked_at: datetime
    earlier: EarlierState = EarlierState()


class IPProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an IPv4 or IPv6 address with its whatoblock verdict."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Create the API client, the author and the OpenCTI API client, once."""
        config = self.settings.whatoblock
        self.client = WhatoblockClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value(),
        )
        self.author = build_author()
        opencti = self.settings.opencti
        # The same connection options as the helper's own API client.
        api = OpenCTIApiClient(
            url=str(opencti.url),
            token=opencti.token.get_secret_value(),
            log_level=self.settings.connector.log_level,
            ssl_verify=ssl_verify_option(getattr(opencti, "ssl_verify", None)),
            custom_headers=getattr(opencti, "custom_headers", None),
            json_logging=opencti.json_logging,
            perform_health_check=False,
        )
        self.earlier_results = EarlierResults(
            api, self.author.id, self.logger, update=config.update_earlier_results
        )
        if config.update_earlier_results:
            self.earlier_results.create_verdict_labels()

    def set_draft_id(self, draft_id: str) -> None:
        """Read and update OpenCTI in the draft of the message, or live with `""`.

        Called by `WhatoblockConnector` around each message. pycti handles one
        message at a time and sets the draft on its own API clients the same way.
        """
        self.earlier_results.set_draft_id(draft_id)

    def allow_direct_updates(self, allowed: bool) -> None:
        """Whether this message may update earlier results through the API.

        Called by `WhatoblockConnector` around each message: not when its bundle
        goes to validation outside a draft.
        """
        self.earlier_results.allow_direct_updates(allowed)

    @staticmethod
    def now() -> datetime:
        return datetime.now(UTC).replace(microsecond=0)

    def process(self, message: EnrichmentMessage) -> list[Any]:
        """Look up, convert, then update earlier results through the API.

        The whole bundle is built before anything changes in OpenCTI: an answer
        it cannot be built from fails the work, and the observable keeps its
        labels and the connector's indicator.
        """
        data = self.collect(message)
        objects = list(self.transform(data=data, message=message))
        self.earlier_results.update_earlier(
            message,
            data.answer,
            data.checked_at,
            indicator_wanted(
                data.answer,
                data.checked_at,
                self.settings.whatoblock.suspicious_indicators,
            ),
            data.earlier,
        )
        return objects

    def collect(self, message: EnrichmentMessage) -> Lookup:
        """Look the address up and read its indicator in OpenCTI.

        Raises:
            UnsupportedEntityError: When the value is not a single address, such
                as a network stored as an `IPv4-Addr`. Nothing is looked up and
                the work names the reason.
            DataRetrievalError: When the lookup fails. The observable then keeps
                what it had: a failed lookup is never written as clean.
        """
        value = message.stix_entity.value
        refusal = refusal_reason(value)
        if refusal:
            self.logger.warning(
                "Skipping a value the API would refuse",
                meta={**message.to_log_metadata(), "value": value},
            )
            raise UnsupportedEntityError(f"{value!r} {refusal}, nothing sent")
        try:
            answer = self.client.lookup(value)
        except WhatoblockError as err:
            raise DataRetrievalError(str(err)) from err
        now = self.now()
        earlier = self.earlier_results.read(
            message,
            indicator_wanted(
                answer, now, self.settings.whatoblock.suspicious_indicators
            ),
        )
        self.logger.info(
            "Address looked up",
            meta={
                **message.to_log_metadata(),
                "verdict": answer.verdict,
                "score": answer.score,
            },
        )
        return Lookup(answer=answer, checked_at=now, earlier=earlier)

    def transform(self, data: Lookup, message: EnrichmentMessage) -> list[Any]:
        """Convert the answer to STIX: score and labels on the address, its context and an indicator.

        The address is rebuilt with the labels of the new answer only, so the
        bundle never carries a `whatoblock:` label of an earlier verdict.
        """
        if data.answer.verdict == "not_seen":
            return self._forwarded_without_our_labels(message)
        answer = data.answer
        entity_type = message.enrichment_entity.entity_type
        value = message.stix_entity.value
        entity = Reference(id=message.stix_entity.id)
        markings = [
            Reference(id=marking["standard_id"])
            for marking in getattr(message.enrichment_entity, "objectMarking", None)
            or []
        ]
        objects: list = [
            self.author,
            build_observable(entity_type, value, answer, labels_for(answer)),
        ]
        objects += context_objects(entity, answer, self.author, markings)
        # The indicator id comes from the pattern: an indicator another author
        # created for the address has the same id, and stays as it is.
        if not data.earlier.foreign_indicator and indicator_wanted(
            answer, data.checked_at, self.settings.whatoblock.suspicious_indicators
        ):
            objects += indicator_objects(
                entity,
                entity_type,
                value,
                answer,
                self.author,
                markings,
                data.checked_at,
            )
        return objects

    def _forwarded_without_our_labels(
        self, message: EnrichmentMessage
    ) -> list[dict[str, Any]]:
        """For `not_seen` in a playbook: the address the next step gets, without our labels.

        With `WHATOBLOCK_UPDATE_EARLIER_RESULTS` on, and no validation that held
        the API updates back, the `whatoblock:` labels came off the observable
        through the API. A copy of the address received, without them, replaces it
        in the bundle passed on. The message is not changed. Outside playbooks
        nothing is sent for `not_seen`.
        """
        if not (
            message.from_playbook
            and self.settings.whatoblock.update_earlier_results
            and self.earlier_results.direct_updates
        ):
            return []
        received = next(
            (o for o in message.stix_objects if o.get("id") == message.stix_entity.id),
            None,
        )
        if received is None:
            return []
        forwarded = without_stale_labels(received, keep=set())
        return [forwarded] if forwarded != received else []
