"""A report whose id matches the one of the AlienVault external import."""

from datetime import timezone

from connectors_sdk.models import Report
from connectors_sdk.models.report import ReportStix
from pycti import Report as PyctiReport


class PulseReport(Report):
    """Report of an OTX pulse, with the id the AlienVault external import gives it.

    `external-import/alienvault` passes the naive `created` date of an OTX pulse to
    pycti `Report.generate_id`, which hashes its `isoformat()`. The connectors-sdk
    `Report` passes a timezone-aware date, which gives another id. This subclass hashes
    the publication date as a naive UTC date, so both connectors converge on one report
    for the same pulse. Every other property is the one of a plain `Report`.
    """

    def to_stix2_object(self) -> ReportStix:
        """Make the STIX report, with an id built from a naive UTC publication date.

        Returns:
            The STIX report of a plain `Report`, except for its id.
        """
        properties = dict(super().to_stix2_object())
        # The id is not in the content sent: it only identifies the report
        properties.pop("id")
        return ReportStix(
            id=PyctiReport.generate_id(
                name=self.name,
                published=self.publication_date.astimezone(timezone.utc).replace(
                    tzinfo=None
                ),
            ),
            allow_custom=True,
            **properties,
        )
