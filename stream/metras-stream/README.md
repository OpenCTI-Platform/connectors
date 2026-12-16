# OpenCTI Metras Stream Connector (STREAM)

Forwards OpenCTI **Indicator** create/update/delete events to
[Metras](https://dashboard.metras.sa/) **custom blocklists**.

## Important scope limitation
Metras has **no create-IOC and no create-rule API** — `/v1/yara/rule` and `/v1/sigma/rule`
are read-only. The only indicator-writable surface is `/v1/custom-blocklist`, which accepts
**file paths only**. Therefore this connector forwards **only indicators that carry a file
name or path** (STIX `[file:name = '...']`, optionally with `directory:path`). Indicators for
IPs, domains, or hashes are **skipped** and logged (`not pushable to Metras blocklist`).

## Event mapping

| OpenCTI event | Metras action |
|---|---|
| `create` (file indicator) | `POST /v1/custom-blocklist` with `file_paths` |
| `update` | resolve by name → `PATCH /v1/custom-blocklist/{id}` |
| `delete` | resolve by name → `DELETE /v1/custom-blocklist/{id}` |

The blocklist **name** is derived from the indicator's *name* (`opencti-<slug>`), not its
volatile STIX ID, so updates/deletes resolve to the same entry across re-imports.

## Behavior
- Listens via `helper.listen_stream()`; the main thread stays alive.
- **Never raises** on a push failure — logs and continues (won't drop the stream).
- Parses `msg.data` as a JSON string (`json.loads(msg.data)["data"]`).

## Requirements
- OpenCTI **7.260803.0** (`pycti==7.260803.0`).
- A Metras API key.
- A **live stream collection** in OpenCTI (Data → Data sharing → Live streams), **activated**,
  whose UUID goes in `CONNECTOR_LIVE_STREAM_ID`.

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

`CONNECTOR_LIVE_STREAM_ID` must be the UUID of an **activated** live stream collection.

## Usage
```bash
cp config.yml.sample src/config.yml   # or use env vars / docker-compose
docker compose up -d
```
Before starting, create a **live stream collection** in OpenCTI
(Data → Data sharing → Live streams), **activate** it, and set its UUID as
`CONNECTOR_LIVE_STREAM_ID`. On startup the logs confirm the Metras API connection
(`[CONNECTOR] Metras API connection verified`) and that the stream listener has
started; the connector then forwards Indicator create/update/delete events to Metras
custom blocklists.

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| HTTP 410 "live stream is stopped" | The stream collection isn't activated — set `stream_live=true` |
| Connector exits right after startup | `CONNECTOR_LIVE_STREAM_ID` missing/invalid |
| Indicator not pushed | It has no file name/path — only file indicators are forwardable |
