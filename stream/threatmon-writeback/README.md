# OpenCTI ThreatMon Writeback Connector

| Status    | Date | Comment |
|-----------|------|---------|
| Community | -    | -       |

The ThreatMon Writeback connector keeps [ThreatMon](https://threatmon.io) in sync with the triage your analysts do in OpenCTI. When an analyst moves a ThreatMon Incident or Case to another workflow status, the connector sets the original ThreatMon alarm to the matching status.

It is a companion to the [ThreatMon import connector](../../external-import/threatmon), which imports the ThreatMon alarms as Incidents or Cases. The import connector must run with alarms enabled (`THREATMON_EXTERNAL_API_KEY`).

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
- [Configuration](#configuration)
- [Behavior](#behavior)
- [Troubleshooting](#troubleshooting)

## Introduction

```mermaid
flowchart LR
    A[Analyst moves a ThreatMon Incident or Case<br/>to a workflow status] --> B[OpenCTI live stream]
    B --> C[ThreatMon Writeback]
    C -->|PATCH /v1/incident/status| D[ThreatMon alarm status<br/>+ history remark]
```

Default status mapping (OpenCTI workflow status → ThreatMon alarm status):

| OpenCTI workflow status | ThreatMon status |
|---|---|
| New, Open | Open |
| In progress | In Progress |
| Closed, Resolved, Done | Resolved |
| Declined, Rejected, Canceled, Ignored | Ignore |
| False positive | False Positive |

Other workflow statuses (for example *To be qualified* or *Analyzed*) are not written back unless you add them to `THREATMON_WRITEBACK_STATUS_MAPPING`.

Resolving an alarm in ThreatMon also resolves all its findings.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- The ThreatMon import connector, with alarms enabled
- A workflow on Incident (and on Case-Incident if the import creates Cases): Settings > Customization > Entity types > Incident > Workflow. A fresh OpenCTI has no workflow, so there is no status to change.
- A ThreatMon External API Key (ThreatMon dashboard, Settings > Integrations > Settings). If IP whitelisting is enabled for your ThreatMon account, the public IP address of the server running the connector must be whitelisted: send it to support@threatmonit.io.

### Find the import connector's user

The connector only writes back Incidents and Cases created by the import connector, and never sends back a change made by it. It needs the ID of the OpenCTI user the import connector runs as (the user whose token is in the import connector's `OPENCTI_TOKEN`): Settings > Security > Users, open the user, and copy the ID from the URL.

### Live stream

Create a live stream in Data sharing > Live streams, filtered on entity type *Incident* and *Case-Incident* (and, optionally, author *ThreatMon*), and use its ID as `CONNECTOR_LIVE_STREAM_ID`. The global stream (`live`) works too, but carries every change in the platform.

The user of the writeback connector's `OPENCTI_TOKEN` must be able to read the stream.

### Docker

Use the [docker-compose.yml](docker-compose.yml) file of this folder, set the values marked `ChangeMe`, then:

```shell
docker compose up -d
```

To build the image yourself: `docker build . -t opencti/connector-threatmon-writeback:latest`.

### Manual

```shell
cd src
pip3 install -r requirements.txt
cp ../config.yml.sample config.yml   # then edit config.yml
python3 main.py
```

## Configuration

Every option can be set as an environment variable or in `config.yml`; environment variables take precedence. See [CONNECTOR_CONFIG_DOC.md](__metadata__/CONNECTOR_CONFIG_DOC.md) for the full list.

| Environment variable | Required | Default | Description |
|---|---|---|---|
| `OPENCTI_URL` | yes | | The OpenCTI URL. |
| `OPENCTI_TOKEN` | yes | | The OpenCTI API token of the writeback connector's user. |
| `CONNECTOR_LIVE_STREAM_ID` | yes | | The live stream ID (see above), or `live`. |
| `CONNECTOR_ID` | no | `1bc79362-0a82-496b-a304-108a766e5673` | A UUIDv4, different from the import connector's. |
| `CONNECTOR_SCOPE` | no | `Incident,Case-Incident` | The entity types whose changes are written back. |
| `THREATMON_WRITEBACK_API_KEY` | yes | | The ThreatMon External API Key. |
| `THREATMON_WRITEBACK_IMPORT_USER_IDS` | yes | | The ID of the import connector's OpenCTI user (comma-separated if several). |
| `THREATMON_WRITEBACK_CUSTOMER_NAME` | no | empty | MSSP accounts only: the sub company, the same value as the import connector's `THREATMON_CUSTOMER_NAME`. |
| `THREATMON_WRITEBACK_STATUS_MAPPING` | no | see above | `NAME:Status` pairs separated by commas, e.g. `CLOSED:Resolved,ANALYZED:Resolved,DECLINED:False Positive`. Names are matched without case; spaces and dashes count as underscores. A wrong ThreatMon status stops the connector at startup. |
| `THREATMON_WRITEBACK_API_URL` | no | `https://external.threatmonit.io/api/threatmon/external` | The ThreatMon External API base URL. |

## Behavior

- **What is written back.** Only workflow status changes of Incidents and Cases (Case-Incident) that the import connector created (the creator is set by the platform, so editing an external reference on another Incident is not enough). The alarm is found by the `ThreatMon` external reference that the import connector adds (the alarm code). That code is only used when the entity's STIX IDs include the ID the import connector derives from it, so an external reference edited to point to another alarm is skipped (logged as a warning). `CONNECTOR_SCOPE` can narrow the types (`Incident`, `Case-Incident`). Other changes (description, severity, labels, deletion) are not written back.
- **Remark.** Every update adds a remark to the alarm history in ThreatMon, e.g. `Set to Resolved in OpenCTI: Incident moved to workflow status CLOSED. Incident: [ThreatMon #23359573] ...`.
- **No echo.** Changes made by the import connector's user are never sent to ThreatMon. The import connector does not change the workflow status, so a status set from ThreatMon is never sent back either.
- **First start.** On its first start the connector writes back the changes made from that moment on. Changes made before it was deployed are not sent (they could overwrite newer statuses in ThreatMon). To start from an earlier point, set `CONNECTOR_LIVE_STREAM_START_TIMESTAMP` (epoch milliseconds) before the first start.
- **Restarts.** The stream position is saved after every event: changes made while the connector was stopped are written back when it starts again.
- **Already the same status.** ThreatMon reports it as skipped; nothing changes in ThreatMon.
- **Errors and retries.** Changes are sent by a background worker, so a slow or unavailable ThreatMon never holds the stream. A change that fails because of a rate limit (429), a server or network error, a refused key (401/403), or a success answer that does not confirm the update (not the expected JSON) is retried after 10 seconds, then with a doubling delay (up to 5 minutes) for one hour. If an alarm changes again in OpenCTI while a change is waiting, only the newest one is sent; moving the entity to a status that is not mapped cancels the waiting change. A change ThreatMon refuses (for example an invalid status) is not retried. Every failure is logged and shown on the connector's page in OpenCTI, with an error code that names the cause (`api.authentication`, `api.authorization`, `api.rate_limit`, `api.server`, `api.connection`, `api.invalid_response`, ...).
- **Pending changes and restarts.** Waiting changes are kept in memory: changes still waiting when the connector stops are lost. Each one was logged as a failure first: change the status again in OpenCTI to resend it.
- **Rate limit.** At most 10 requests in any 10 seconds (the ThreatMon limit).

## Troubleshooting

Set `CONNECTOR_LOG_LEVEL=info` to see every write-back, or `debug` to also see why an event was skipped.

| Log message | Cause and fix |
|---|---|
| `ThreatMon refused the request (403). Possible causes: ...` | The External API Key is wrong or was renewed; or IP whitelisting is on and the server's public IP is not whitelisted (send it to support@threatmonit.io); or `THREATMON_WRITEBACK_CUSTOMER_NAME` is not a sub company of the account (case-sensitive). |
| `ThreatMon alarm not updated: not found, passive or not visible to this API key` | The alarm does not exist for this key, is passive, or is in a ThreatMon analyst status. On an MSSP account, check `THREATMON_WRITEBACK_CUSTOMER_NAME`. |
| `Workflow status is not mapped to a ThreatMon status` | Add the status to `THREATMON_WRITEBACK_STATUS_MAPPING` if it should be written back. |
| `Skipping, not created by the ThreatMon import` (debug) | `THREATMON_WRITEBACK_IMPORT_USER_IDS` is not the import connector's user. |
| Nothing is logged when a status changes | Check that the live stream includes Incidents and Cases, and that the writeback user can read it. |
