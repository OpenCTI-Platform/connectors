# CrowdStrike indicators data provider

`CrowdStrikeIndicatorsDataProvider` implements the
[`StixDataProvider`](../../../shared/stix_data_provider.py) contract for the
**indicator** stream of CrowdStrike Falcon Intelligence.

| Step | Endpoint | Result |
|------|----------|--------|
| `poll_new_ids(cursor)` | `GET /intel/queries/indicators/v1` (QueryIntelIndicatorIds) | Ids of the indicators updated after the cursor |
| `extract(id)` | `POST /intel/entities/indicators/GET/v1` (GetIntelIndicatorEntities), then `GET /intel/combined/actors/v1` (QueryIntelActorEntities) for each actor name | `CrowdStrikeIndicator`: full record + resolved actor records |
| `transform(data)` | none | STIX 2.1 bundle: the indicator (STIX pattern on its value), its observable, the intrusion sets of its resolved actors, the malware families of its labels, its vulnerabilities and targeted sectors, then the relationships from the indicator (see [`transform-report.yml`](transform-report.yml)) |

The API maturity of this stream is in [`../api-maturity.yml`](../api-maturity.yml)
(used 2 by the connector, available 3), and its data source in
[`../datasource.yml`](../datasource.yml).

## Polling rules

- **All or nothing.** A poll pages until the result set is exhausted, or raises
  `CrowdStrikeAPIError`. The caller then keeps its cursor and runs the whole
  poll again.
- **Filter**: `last_updated:>{cursor}`, plus `type:![...]` for the excluded
  indicator types.
- **Next cursor = poll start - 5 minutes** (`POLL_OVERLAP`). The margin absorbs
  clock drift and indexing lag; an id seen again is harmless.
- **Sorted on the indicator id, paged by key**: each page asks for the ids
  after the last id of the previous page (`id:>'<last id>'`, `id|asc`, 10,000
  ids a page). The id never changes, so an indicator updated during the poll
  keeps its place: a poll can return an id twice but never skip one. Offset
  paging is not used: the API refuses `offset + limit >= 50000`, and a 30-day
  poll matches ~140,000 indicators.
- **End**: an empty page, or a page holding every id the query still matches
  (`meta.pagination.total`). Ids are returned once per poll.
- **First run**: from `CROWDSTRIKE_INDICATOR_START_DATE`, or 30 days back.

## Settings

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `CROWDSTRIKE_CLIENT_ID` | yes | | API client id |
| `CROWDSTRIKE_CLIENT_SECRET` | yes | | API client secret |
| `CROWDSTRIKE_BASE_URL` | no | `https://api.crowdstrike.com` | API base URL of your CrowdStrike cloud |
| `CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES` | no | `hash_ion,hash_md5,hash_sha1,password,username` | Comma-separated indicator types left out of the poll; empty for none |
| `CROWDSTRIKE_INDICATOR_START_DATE` | no | 30 days before the first poll | Start of the first poll (ISO 8601) |

The API client needs read access to the Falcon Intelligence indicators.
Without the permission to read actors, indicators are extracted with no
resolved actor (their actor names stay in `actors`).

## Tests

From this directory, with [uv](https://docs.astral.sh/uv/):

```shell
uv sync                                  # environment with the shared package and FalconPy
uv run pytest -m "not integration"       # unit tests, no network
uv run mypy crowdstrike_indicator        # type check
```

Integration tests call the real API: one poll over the last 30 days must return
at least one id, and the first id must extract. They are skipped, naming the
missing variables, unless `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET`
and `CROWDSTRIKE_BASE_URL` are set, either in the environment or in a `.env`
file in this directory (git-ignored; variables already set in the environment
win over it):

```shell
cp .env.sample .env                      # then replace the fake values
uv run pytest -m integration -rs
```
