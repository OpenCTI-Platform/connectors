"""Searching Elasticsearch for the values of a hunt.

One `_msearch` request searches a batch of values: each value gets its own
search, so a failure is reported for that value only. For every value seen, the
connector returns how many events matched, on which hosts, when, and a few events
as evidence. It also returns, for every value searched, the KQL query an analyst
can paste in Kibana to check the result by hand.
"""

import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import requests
from connector.settings import ElasticHuntConfig

BATCH_SIZE = 50
# Kibana keeps a whole hunt in one link up to this many values.
LINK_MAX_VALUES = 50
TOP_HOSTS = 10
EVIDENCE_FIELDS = [
    "event.action",
    "process.name",
    "file.name",
    "source.ip",
    "destination.ip",
    "dns.question.name",
    "url.full",
    "user.name",
    "message",
]


@dataclass
class HuntValue:
    """A value to search, as OpenCTI sends it."""

    kind: str
    value: str

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.value}"


@dataclass
class HuntReport:
    """What the connector reports to OpenCTI for one hunt: the `HuntExecutionReportInput`."""

    searched: int = 0
    unsupported: int = 0
    failed_values: list[str] = field(default_factory=list)
    requests: int = 0
    fields: dict[str, list[str]] = field(default_factory=dict)
    searches: list[dict[str, Any]] = field(default_factory=list)
    matches: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def escape_kql(value: str) -> str:
    """Quote a value for a KQL phrase: backslashes and double quotes are escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_value_kql(fields: list[str], value: str) -> str:
    """The KQL query matching a value in any of the fields."""
    return " or ".join(f'{name} : "{escape_kql(value)}"' for name in fields)


def escape_rison(value: str) -> str:
    """Quote a string for rison, the format of Kibana URL state."""
    return "'" + value.replace("!", "!!").replace("'", "!'") + "'"


def build_discover_link(
    kibana_url: str | None, query: str, start: str, end: str
) -> str | None:
    """A link to Kibana Discover, running the query over the hunted period."""
    if not kibana_url:
        return None
    global_state = f"(time:(from:{escape_rison(start)},to:{escape_rison(end)}))"
    app_state = f"(query:(language:kuery,query:{escape_rison(query)}))"
    return (
        f"{str(kibana_url).rstrip('/')}/app/discover#/"
        f"?_g={quote(global_state, safe='')}&_a={quote(app_state, safe='')}"
    )


def _value_query(
    config: ElasticHuntConfig, fields: list[str], value: str, start: str, end: str
):
    return {
        "bool": {
            "filter": [
                {
                    "range": {
                        config.timestamp_field: {
                            "gte": start,
                            "lte": end,
                            "format": "strict_date_optional_time",
                        }
                    }
                },
                {
                    "bool": {
                        "should": [{"term": {name: value}} for name in fields],
                        "minimum_should_match": 1,
                    }
                },
            ]
        }
    }


def _value_search(
    config: ElasticHuntConfig, fields: list[str], value: str, start: str, end: str
):
    return {
        "size": config.max_evidences,
        "track_total_hits": True,
        "sort": [{config.timestamp_field: {"order": "desc"}}],
        "_source": [config.timestamp_field, config.host_field, *EVIDENCE_FIELDS],
        "query": _value_query(config, fields, value, start, end),
        "aggs": {
            "hosts": {"terms": {"field": config.host_field, "size": TOP_HOSTS}},
            "hosts_count": {"cardinality": {"field": config.host_field}},
            "first_seen": {"min": {"field": config.timestamp_field}},
            "last_seen": {"max": {"field": config.timestamp_field}},
        },
    }


def _get(source: dict[str, Any], path: str):
    current: Any = source
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _evidence(config: ElasticHuntConfig, hit: dict[str, Any]) -> dict[str, Any]:
    source = hit.get("_source", {})
    summary = []
    for name in EVIDENCE_FIELDS:
        value = _get(source, name)
        if value not in (None, "", []):
            summary.append(
                f"{name}: {json.dumps(value) if not isinstance(value, str) else value}"
            )
    host = _get(source, config.host_field)
    return {
        "timestamp": _get(source, config.timestamp_field),
        "host": host if isinstance(host, str) else None,
        "index": hit.get("_index", ""),
        "event_id": hit.get("_id", ""),
        "summary": " · ".join(summary)[:500],
    }


def _match(
    config: ElasticHuntConfig,
    value: HuntValue,
    response: dict[str, Any],
    query: str,
    start: str,
    end: str,
):
    total = response.get("hits", {}).get("total", {})
    events_count = total.get("value", 0) if isinstance(total, dict) else int(total)
    if events_count == 0:
        return None
    aggs = response.get("aggregations", {})
    buckets = aggs.get("hosts", {}).get("buckets", [])
    return {
        "kind": value.kind,
        "value": value.value,
        "events_count": events_count,
        "hosts": [bucket["key"] for bucket in buckets],
        "hosts_count": aggs.get("hosts_count", {}).get("value", len(buckets)),
        "host_events": [
            {"host": bucket["key"], "count": bucket["doc_count"]} for bucket in buckets
        ],
        "first_seen": aggs.get("first_seen", {}).get("value_as_string"),
        "last_seen": aggs.get("last_seen", {}).get("value_as_string"),
        "evidences": [
            _evidence(config, hit) for hit in response.get("hits", {}).get("hits", [])
        ],
        "link": build_discover_link(config.kibana_url, query, start, end),
    }


class ElasticHuntClient:
    """Runs the searches of a hunt against one Elasticsearch cluster."""

    def __init__(
        self, config: ElasticHuntConfig, session: requests.Session | None = None
    ):
        self.config = config
        self.session = session or requests.Session()
        self.session.verify = config.verify_ssl
        if config.api_key:
            self.session.headers["Authorization"] = (
                f"ApiKey {config.api_key.get_secret_value()}"
            )
        elif config.username and config.password:
            self.session.auth = (config.username, config.password.get_secret_value())

    def _msearch(self, searches: list[dict[str, Any]]) -> list[dict[str, Any]]:
        lines = []
        for search in searches:
            lines.append(
                json.dumps({"index": self.config.index, "ignore_unavailable": True})
            )
            lines.append(json.dumps(search))
        response = self.session.post(
            f"{str(self.config.url).rstrip('/')}/_msearch",
            data="\n".join(lines) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
            timeout=self.config.timeout,
        )
        response.raise_for_status()
        return response.json().get("responses", [])

    def hunt(self, values: list[HuntValue], start: str, end: str) -> HuntReport:
        """Search every value over the period. Never raises for one value: it is reported as failed."""
        report = HuntReport()
        searchable: list[tuple[HuntValue, list[str], str]] = []
        for value in values:
            fields = self.config.fields_of(value.kind)
            if not fields:
                report.unsupported += 1
                continue
            report.fields[value.kind] = fields
            query = build_value_kql(fields, value.value)
            report.searches.append(
                {
                    "kind": value.kind,
                    "value": value.value,
                    "query": query,
                    "link": build_discover_link(
                        self.config.kibana_url, query, start, end
                    ),
                }
            )
            searchable.append((value, fields, query))
        for offset in range(0, len(searchable), BATCH_SIZE):
            batch = searchable[offset : offset + BATCH_SIZE]
            report.requests += 1
            try:
                responses = self._msearch(
                    [
                        _value_search(self.config, fields, value.value, start, end)
                        for value, fields, _ in batch
                    ]
                )
            except requests.RequestException as err:
                report.errors.append(str(err))
                report.failed_values.extend(value.key for value, _, _ in batch)
                continue
            for (value, _, query), response in zip(batch, responses, strict=False):
                if "error" in response:
                    report.errors.append(json.dumps(response["error"])[:300])
                    report.failed_values.append(value.key)
                    continue
                report.searched += 1
                match = _match(self.config, value, response, query, start, end)
                if match:
                    report.matches.append(match)
        return report

    def hunt_link(self, start: str, end: str, report: HuntReport) -> str | None:
        """One link to every value of the hunt in Kibana, when it stays short enough."""
        queries = [search["query"] for search in report.searches]
        if not queries or len(queries) > LINK_MAX_VALUES:
            return None
        return build_discover_link(
            self.config.kibana_url, " or ".join(f"({q})" for q in queries), start, end
        )


def timed(function, *args):
    """Run a function and return its result with its duration in milliseconds."""
    started = time.monotonic()
    result = function(*args)
    return result, int((time.monotonic() - started) * 1000)
