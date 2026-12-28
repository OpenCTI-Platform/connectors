"""Mappers for malicious infrastructure findings."""

from __future__ import annotations

from typing import Any

from connector.mappers.base import ServiceMapper
from connector.mappers.common import (
    AlertContext,
    description_lines,
    first_text,
    labeled,
)
from connector.mappers.observables import (
    attach_related,
    indicator_for,
    observable_from_value,
)
from connectors_sdk.models import (
    BaseIdentifiedEntity,
    Incident,
    IPV4Address,
    Relationship,
)
from connectors_sdk.models.enums import IncidentType, RelationshipType

_INCIDENT_TYPES = {
    "phishing": IncidentType.PHISHING,
    "suspicious_domains": IncidentType.TYPOSQUATTING,
}


class IndicatorsMapper(ServiceMapper):
    """Phishing, suspicious domains, and IP risk become indicators/observables.

    Each alert also gets its own Incident, related to those objects. The
    Indicator and observable are shared across alerts and sources, so only
    the Incident can carry this alert's severity and triage status.
    """

    services = (
        "phishing",
        "suspicious_domains",
        "ip_risk_score",
        "botnet",
        "malicious_ads",
        "iocs",
    )

    def map(
        self, payload: dict[str, Any], context: AlertContext
    ) -> list[BaseIdentifiedEntity]:
        raw = context.raw

        if context.service == "ip_risk_score":
            ip = first_text(
                raw.get("ip"),
                (
                    payload.get("value")
                    if not isinstance(payload.get("value"), list)
                    else None
                ),
            )
            if isinstance(payload.get("value"), list) and len(payload["value"]) >= 3:
                ip = first_text(payload["value"][2], ip)
            score = raw.get("new_risk_score")
            if not ip:
                return self._empty_fallback(context)
            # Vision's 0-100 risk score goes on both objects, so blocklist and
            # SIEM consumers that filter on score skip low-risk addresses.
            score = (
                max(0, min(100, int(score)))
                if isinstance(score, (int, float))
                else None
            )
            observable = IPV4Address(
                value=ip, score=score, **context.observable_kwargs()
            )
            incident = self._incident(
                context,
                ip,
                labeled("Previous risk score", raw.get("old_risk_score")),
                labeled("New risk score", raw.get("new_risk_score")),
            )
            return self._with_indicator(
                attach_related(incident, context, observable),
                context,
                observable,
                indicator_for(
                    observable,
                    context,
                    description=description_lines(
                        context.description,
                        labeled("Cyble Vision risk score", score),
                    ),
                    score=score,
                ),
            )

        if context.service == "iocs":
            ioc = first_text(raw.get("ioc"), payload.get("ioc"))
            observable = (
                observable_from_value(ioc, context, create_indicator=True)
                if ioc
                else None
            )
            if observable is None:
                return self._empty_fallback(context)
            return attach_related(self._incident(context, ioc), context, observable)

        domain = first_text(
            raw.get("domain"),
            payload.get("domain"),
            payload.get("domain_name"),
            payload.get("host_name"),
        )
        if not domain:
            return self._empty_fallback(context)
        # The Indicator is built explicitly (with the alert's description and
        # labels), so the observable must not ask OpenCTI to create another.
        observable = observable_from_value(domain, context)
        indicator = indicator_for(
            observable,
            context,
            description=first_text(context.description, raw.get("llm_explanation")),
        )
        return self._with_indicator(
            attach_related(self._incident(context, domain), context, observable),
            context,
            observable,
            indicator,
        )

    @staticmethod
    def _with_indicator(
        objects: list[BaseIdentifiedEntity],
        context: AlertContext,
        observable: BaseIdentifiedEntity | None,
        indicator: BaseIdentifiedEntity | None,
    ) -> list[BaseIdentifiedEntity]:
        """Add the Indicator, related to the Incident and based on the observable.

        Without an observable there is no Indicator: its pattern is built
        from the observable's type.
        """
        if observable is None or indicator is None:
            return objects
        incident = objects[0]
        return objects + [
            indicator,
            Relationship(
                type=RelationshipType.RELATED_TO,
                source=incident,
                target=indicator,
                author=context.author,
                markings=context.markings,
            ),
            Relationship(
                type=RelationshipType.BASED_ON,
                source=indicator,
                target=observable,
                author=context.author,
                markings=context.markings,
            ),
        ]

    def _incident(self, context: AlertContext, value: str, *details: Any) -> Incident:
        return Incident(
            name=context.incident_name(f"{context.service} - {value}"),
            description=description_lines(
                context.description,
                context.raw.get("llm_explanation"),
                labeled("Keyword", context.asset),
                labeled("Value", value),
                *details,
            ),
            incident_type=_INCIDENT_TYPES.get(context.service, IncidentType.ALERT),
            severity=context.severity,
            source="Cyble Vision",
            first_seen=context.created,
            last_seen=context.updated,
            **context.entity_kwargs(),
        )

    def _empty_fallback(self, context: AlertContext) -> list[BaseIdentifiedEntity]:
        from connector.mappers.generic import GenericMapper

        return GenericMapper().map({}, context)
