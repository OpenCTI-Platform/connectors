"""The report (converter.py:771-831)."""

import uuid

from stix2.v21 import ExternalReference, Report

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import ROSTI_REPORT_URL, published, record_dates


class ReportCreator(StixObjectCreator[RostiReport, Report]):
    """The ``threat-report`` of the Rösti report.

    ``object_refs`` is required and non-empty in STIX, but the creators are
    independent and do not know the other objects: it holds the report itself
    until ``link_objects_to_report`` fills it with the bundle's objects.
    """

    def transform(self, item: RostiReport) -> list[Report]:
        report_id = f"report--{uuid.uuid4()}"
        lines = []
        if item.source is not None and item.source.name:
            lines.append(f"Published by {item.source.name}.")
        if item.authors:
            lines.append(f"Authors: {', '.join(item.authors)}.")
        if item.url:
            lines.append(f"Original report: {item.url}")
        references = []
        if item.url:
            source_name = item.source.name if item.source and item.source.name else "Original report"
            references.append(ExternalReference(source_name=source_name, url=item.url))
        references.append(
            ExternalReference(
                source_name="Rösti",
                external_id=item.id,
                url=ROSTI_REPORT_URL.format(id=item.id),
            )
        )
        return [
            Report(
                id=report_id,
                name=item.title,
                published=published(item),
                description="\n".join(lines) or None,
                report_types=["threat-report"],
                object_refs=[report_id],
                labels=sorted(set(item.tags)) if item.tags else None,
                external_references=references,
                **record_dates(item),
            )
        ]
