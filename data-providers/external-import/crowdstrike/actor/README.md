# CrowdStrike actors data provider

`CrowdStrikeActorsDataProvider` implements the
[`StixDataProvider`](../../../shared/stix_data_provider.py) contract for the
**actor** stream of CrowdStrike Falcon Intelligence. It is the reference
implementation that other providers are generated from.

| Step | Endpoint | Result |
|------|----------|--------|
| `poll_new_ids(cursor)` | `GET /intel/queries/actors/v1` (QueryIntelActorIds) | Ids of the actors modified after the cursor |
| `extract(id)` | `GET /intel/entities/actors/v1` (GetIntelActorEntities), then `GET /intel/queries/mitre/v1` (QueryMitreAttacks) | `CrowdStrikeActor`: full record + ATT&CK technique ids |
| `transform(data)` | none | STIX 2.1 bundle: the intrusion set, its origin and targeted locations, targeted sectors, ATT&CK attack patterns and malware families, then their relationships (see [`transform-report.yml`](transform-report.yml)) |

The API maturity of this stream is in [`../api-maturity.yml`](../api-maturity.yml)
(used 2 by the connector, available 3), and its data source in
[`../datasource.yml`](../datasource.yml).

## Polling rules

- **All or nothing.** A poll pages until the result set is exhausted, or raises
  `CrowdStrikeAPIError`. The caller then keeps its cursor and runs the whole
  poll again.
- **Next cursor = poll start - 5 minutes** (`POLL_OVERLAP`). The margin absorbs
  clock drift and indexing lag; an id seen again is harmless.
- **Sorted on the actor id**, which never changes: an actor updated during the
  poll keeps its place, so offset paging can return an id twice but never skip
  one. Ids are returned once per poll.
- **First run**: from `CROWDSTRIKE_ACTOR_START_DATE`, or 30 days back.

## Settings

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `CROWDSTRIKE_CLIENT_ID` | yes | | API client id |
| `CROWDSTRIKE_CLIENT_SECRET` | yes | | API client secret |
| `CROWDSTRIKE_BASE_URL` | no | `https://api.crowdstrike.com` | API base URL of your CrowdStrike cloud |
| `CROWDSTRIKE_ACTOR_START_DATE` | no | 30 days before the first poll | Start of the first poll (ISO 8601) |

The API client needs read access to the Falcon Intelligence actors. Without
the permission to read the techniques, actors are extracted with no technique.

## Tests

From this directory, with [uv](https://docs.astral.sh/uv/):

```shell
uv sync                              # environment with the shared package and FalconPy
uv run pytest -m "not integration"   # unit tests, no network
uv run mypy crowdstrike_actor       # type check
```

Integration tests call the real API: one poll over the last 30 days must return
at least one id, and the first id must extract. They are skipped, naming the
missing variables, unless `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET`
and `CROWDSTRIKE_BASE_URL` are set, either in the environment or in a `.env`
file in this directory (git-ignored; variables already set in the environment
win over it):

```shell
cp .env.sample .env                  # then replace the fake values
uv run pytest -m integration -rs
```
