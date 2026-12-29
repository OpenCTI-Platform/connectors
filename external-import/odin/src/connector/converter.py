"""Convert 0DIN STIX disclosures and JSON threat feed reports to OpenCTI objects."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import stix2
from connector.client import ThreatFeedReport, ThreatFeedTaxonomy
from connectors_sdk.exceptions.error import UseCaseError
from connectors_sdk.models import (
    ExternalReference,
    OrganizationAuthor,
    Reference,
    Relationship,
    Report,
    Software,
    TLPMarking,
    Vulnerability,
)
from pycti import CustomObservableAIPrompt
from pycti import Indicator as PyctiIndicator

SEVERITY_SCORE_MAP = {
    "low": 25,
    "medium": 45,
    "high": 65,
    "severe": 85,
    "critical": 85,
}


class OdinConversionError(UseCaseError):
    """Raised when a single 0DIN item cannot be converted to STIX."""


def _parse_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 value into an aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _severity_score(severity: str | None) -> int:
    """Map a 0DIN severity label to an OpenCTI score (0-100)."""
    return SEVERITY_SCORE_MAP.get((severity or "").lower(), 35)


def _build_labels(
    *,
    severity: str | None,
    security_boundary: str | None,
    source: str | None,
    taxonomies: list[ThreatFeedTaxonomy] | list[dict[str, Any]] | None = None,
) -> list[str]:
    """Build a deterministic, de-duplicated label list for a disclosure."""
    labels: list[str] = []
    for value in (severity, security_boundary, source):
        if value and value not in labels:
            labels.append(value)
    for taxonomy in taxonomies or []:
        if isinstance(taxonomy, dict):
            values = (
                taxonomy.get("category"),
                taxonomy.get("strategy"),
                taxonomy.get("technique"),
            )
        else:
            values = (taxonomy.category, taxonomy.strategy, taxonomy.technique)
        for value in values:
            if value and value not in labels:
                labels.append(value)
    return labels


class OdinConverter:
    """Converts 0DIN public STIX objects and threat feed reports into STIX 2.1."""

    def __init__(
        self,
        author: OrganizationAuthor,
        tlp_marking: TLPMarking,
        base_url: str,
    ) -> None:
        """Initialize with the shared author, marking and API base URL."""
        self.author = author
        self.tlp_marking = tlp_marking
        self._base_url = base_url.rstrip("/")

    # ------------------------------------------------------------------
    # Gated JSON threat feed
    # ------------------------------------------------------------------

    @staticmethod
    def _escape_stix_pattern_value(value: str) -> str:
        """Escape a string for use inside a STIX pattern single-quoted literal."""
        return value.replace("\\", "\\\\").replace("'", "\\'")

    def _convert_prompt(
        self,
        prompt: str,
        report: ThreatFeedReport,
        *,
        score: int,
        labels: list[str],
        published: datetime,
    ) -> list[Any]:
        """Build the AI-Prompt observable, indicator and based-on relationship."""
        escaped = self._escape_stix_pattern_value(prompt)
        pattern = f"[ai-prompt:value = '{escaped}']"
        external_ref = ExternalReference(
            source_name="0DIN",
            external_id=report.uuid,
            url=f"{self._base_url}/threatfeed/{report.uuid}",
        )
        observable = CustomObservableAIPrompt(
            value=prompt,
            object_marking_refs=[self.tlp_marking.id],
            custom_properties={
                "x_opencti_score": score,
                "x_opencti_description": report.title,
                "x_opencti_labels": labels,
                "created_by_ref": self.author.id,
            },
        )
        indicator = stix2.Indicator(
            id=PyctiIndicator.generate_id(pattern),
            name=report.title,
            description=report.summary,
            pattern=pattern,
            pattern_type="stix",
            valid_from=published,
            labels=labels,
            created_by_ref=self.author.id,
            external_references=[external_ref.to_stix2_object()],
            object_marking_refs=[self.tlp_marking.id],
            custom_properties={
                "x_opencti_score": score,
                "x_opencti_main_observable_type": "AI-Prompt",
            },
            allow_custom=True,
        )
        based_on = Relationship(
            type="based-on",
            source=Reference(id=indicator.id),
            target=Reference(id=observable.id),
            author=self.author,
            markings=[self.tlp_marking],
        )
        return [observable, indicator, based_on]

    def convert_threat_feed_report(self, report: ThreatFeedReport) -> list[Any]:
        """Convert one threat feed report to STIX objects."""
        try:
            published = _parse_datetime(report.disclosed_at) or _parse_datetime(
                report.updated_at
            )
            if published is None:
                raise ValueError("missing disclosed_at and updated_at")
            labels = _build_labels(
                severity=report.severity,
                security_boundary=report.security_boundary,
                source=report.source,
                taxonomies=report.taxonomies,
            )
            score = _severity_score(report.severity)
            external_ref = ExternalReference(
                source_name="0DIN",
                external_id=report.uuid,
                url=f"{self._base_url}/threatfeed/{report.uuid}",
            )

            vulnerability = Vulnerability(
                name=report.title,
                description=report.detail or report.summary,
                labels=labels or None,
                score=score,
                author=self.author,
                markings=[self.tlp_marking],
                external_references=[external_ref],
                created=published,
            )

            software_objects: list[Software] = []
            seen_models: set[tuple[str, str | None]] = set()
            for model in report.models:
                if not model.name:
                    continue
                key = (model.name, model.vendor)
                if key in seen_models:
                    continue
                seen_models.add(key)
                software_objects.append(
                    Software(
                        name=model.name,
                        vendor=model.vendor,
                        author=self.author,
                        markings=[self.tlp_marking],
                    )
                )

            prompt_objects: list[Any] = []
            seen_prompts: set[str] = set()
            for message in report.messages:
                prompt = (message.prompt or "").strip()
                if not prompt or prompt in seen_prompts:
                    continue
                seen_prompts.add(prompt)
                prompt_objects.extend(
                    self._convert_prompt(
                        prompt,
                        report,
                        score=score,
                        labels=labels,
                        published=published,
                    )
                )

            indicator_refs = [
                Reference(id=obj.id)
                for obj in prompt_objects
                if isinstance(obj, stix2.Indicator)
            ]
            report_objects: list[Reference] = [
                Reference(id=vulnerability.id),
                *(Reference(id=obj.id) for obj in software_objects),
                *indicator_refs,
            ]
            stix_report = Report(
                name=report.title,
                publication_date=published,
                description=report.summary,
                report_types=["threat-report"],
                objects=report_objects,
                author=self.author,
                markings=[self.tlp_marking],
                external_references=[external_ref],
                created=published,
            )

            return [
                stix_report,
                vulnerability,
                *software_objects,
                *prompt_objects,
            ]
        except OdinConversionError:
            raise
        except Exception as err:
            raise OdinConversionError(
                f"Failed to convert threat feed report {report.uuid}: {err}"
            ) from err
