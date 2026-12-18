"""The Elastic hunt connector: listens to OpenCTI hunts and reports what Elasticsearch saw.

OpenCTI sends, on the connector queue:

    {"event_type": "INTERNAL_HUNT", "hunt_id": "...",
     "values": [{"kind": "ipv4", "value": "185.220.101.34"}, ...],
     "period": {"start": "<ISO date>", "end": "<ISO date>", "days": 7}}

The connector searches every value over the period, then calls the
`huntExecutionReport` mutation with what it searched, how, and what it found.
The credentials of Elasticsearch never leave the connector, and nothing is
written to the knowledge base: the analyst decides what to do with the results.
"""

from typing import Any

from connector.elastic import ElasticHuntClient, HuntReport, HuntValue, timed
from connector.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper

REPORT_MUTATION = """
mutation HuntExecutionReport($id: ID!, $input: HuntExecutionReportInput!) {
  huntExecutionReport(id: $id, input: $input)
}
"""


class ElasticHuntConnector:
    """Searches Elasticsearch for the values of the hunts OpenCTI sends."""

    def __init__(
        self,
        settings: ConnectorSettings,
        helper: OpenCTIConnectorHelper,
        client: ElasticHuntClient | None = None,
    ):
        self.settings = settings
        self.helper = helper
        self.config = settings.elastic_hunt
        self.client = client or ElasticHuntClient(self.config)

    def build_report(
        self,
        hunt: dict[str, Any],
        report: HuntReport,
        duration_ms: int,
        link: str | None,
    ) -> dict[str, Any]:
        """The `HuntExecutionReportInput` of a hunt."""
        searched_any = report.searched > 0 or not report.failed_values
        return {
            "source_id": self.helper.connector_id,
            "status": "completed" if searched_any else "failed",
            "error": "; ".join(report.errors)[:1000] or None,
            "searched": report.searched,
            "unsupported": report.unsupported,
            "failed_values": report.failed_values,
            "requests": report.requests,
            "duration_ms": duration_ms,
            "index": self.config.index,
            "retention_days": self.config.retention_days,
            "query_language": "KQL",
            "link": link,
            "fields": [
                {"kind": kind, "fields": fields}
                for kind, fields in report.fields.items()
            ],
            "searches": report.searches,
            "matches": report.matches,
        }

    def process_message(self, data: dict[str, Any]) -> str:
        """Handle one hunt sent by OpenCTI. Returns the message shown on the work."""
        hunt_id = data["hunt_id"]
        period = data["period"]
        values = [
            HuntValue(kind=v["kind"], value=v["value"]) for v in data.get("values", [])
        ]
        self.helper.connector_logger.info(
            "Hunting",
            {"hunt_id": hunt_id, "values": len(values), "days": period.get("days")},
        )
        report, duration_ms = timed(
            self.client.hunt, values, period["start"], period["end"]
        )
        link = self.client.hunt_link(period["start"], period["end"], report)
        payload = self.build_report(data, report, duration_ms, link)
        self.helper.api.query(REPORT_MUTATION, {"id": hunt_id, "input": payload})
        return (
            f"{report.searched} value(s) searched, {len(report.matches)} seen, "
            f"{len(report.failed_values)} failed, {report.unsupported} unsupported"
        )

    def start(self) -> None:
        self.helper.listen(message_callback=self.process_message)
