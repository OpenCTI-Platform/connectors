# Rösti reports data provider

`RostiReportsDataProvider` implements the
[`StixDataProvider`](../../../shared/stix_data_provider.py) contract for the
**reports** stream of [Rösti](https://rosti.dev) (API v2), following the
[CrowdStrike actors provider](../../crowdstrike/actor/README.md).

| Step | Endpoint | Result |
|------|----------|--------|
| `poll_new_ids(cursor)` | `GET /reports?timestamp=…&sort=date&limit=1000&cursor=…` | Ids of the reports created or updated after the cursor |
| `extract(id)` | `GET /reports/{id}?mitre_ids=true&cve=true&notes=true`, then every page of `GET /reports/{id}/iocs?limit=1000` (when `count.iocs > 0`) and `GET /reports/{id}/yara-rules` (when `count.yara_rules > 0` and no `hide_yara` note) | `RostiReport`: details, MITRE ids, CVEs, notes, IOCs and YARA rules |
| `get_object_creators()`, `add_relationships(data, bundle)` | none | One bundle per report: the `threat-report` (with `object_refs` of every other object), indicators (one per IOC or `entity_ref` group, STIX or YARA pattern; OpenCTI score and detection flag as external references), observables (ipv4-addr, ipv6-addr, domain-name, url, email-addr, mutex, file), MITRE attack-patterns, courses of action, intrusion sets and campaigns, vulnerabilities, and `related-to` (indicator to observable) and `resolves-to` (domain to IP) relationships. See [transform-report.yml](transform-report.yml) |

The API maturity of this stream is in [`../api-maturity.yml`](../api-maturity.yml)
(used 3 by the connector, available 3), and its data source in
[`../datasource.yml`](../datasource.yml). API reference:
<https://registry.scalar.com/@bin/apis/rosti-api@latest>.

## Polling rules

- **All or nothing.** A poll pages until the result set is exhausted, or raises
  `RostiAPIError`. The caller then keeps its cursor and runs the whole poll
  again. Transient answers (429, 5xx) are retried 3 times by the session first.
- **Next cursor = poll start - 5 minutes** (`POLL_OVERLAP`). The margin absorbs
  clock drift, indexing lag and the one-second resolution of the `timestamp`
  filter; an id seen again is harmless.
- **Pages by an opaque token** (`meta.next_cursor`), so no sort is needed for
  completeness. The listing is still sorted on the report `date`, which an
  update does not change: the API cannot sort on the id. Ids are returned once
  per poll.
- **First run**: from `ROSTI_REPORTS_START_DATE`, or 30 days back.

## Settings

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `ROSTI_API_KEY` | yes | | API key, sent in the `X-API-Key` header (<https://rosti.dev/api>) |
| `ROSTI_API_BASE_URL` | no | `https://api.rosti.dev/v2` | Base URL of the Rösti API v2 |
| `ROSTI_REPORTS_START_DATE` | no | 30 days before the first poll | Start of the first poll (ISO 8601) |

The connector's import toggles and IOC filters (`ROSTI_IMPORT_*`,
`ROSTI_IOC_TYPES`, `ROSTI_IDS_ONLY`, `ROSTI_MAX_RISK_LEVEL`...) belong to the
transform: the provider extracts everything.

## Tests

From this directory, with [uv](https://docs.astral.sh/uv/):

```shell
uv sync                              # environment with the shared package and requests
uv run pytest -m "not integration"   # unit tests, no network
uv run mypy rosti_reports            # type check
```

Integration tests call the real API: one poll over the last 30 days must return
at least one id, and the first id must extract. They are skipped, naming the
missing variable, unless `ROSTI_API_KEY` is set, either in the environment or
in a `.env` file in this directory (git-ignored; variables already set in the
environment win over it):

```shell
cp .env.sample .env                  # then replace the fake value
uv run pytest -m integration -rs
```
