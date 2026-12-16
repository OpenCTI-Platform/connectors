# OpenCTI HC IntelLab Connector

Imports your team's threat intelligence from [HC IntelLab](https://hellocyberlab.io/?utm_source=opencti&utm_medium=connector&utm_campaign=hc-intellab-connector) into OpenCTI.

| Status | Date | Comment |
|---|---|---|
| Community | - | - |

## Introduction

HC IntelLab is where analysts capture intel from web pages and reports, and link threat actors, malware and observables to their evidence. This connector brings that work into OpenCTI.

It reads an HC IntelLab **Data API** in STIX 2.1 format and imports:

| HC IntelLab | OpenCTI |
|---|---|
| Adversary | Threat Actor |
| Malware, Tool | Malware, Tool |
| Asset, other entity | Infrastructure (the original type is kept in `x_hc_entity_type`) |
| Identity | Identity |
| IPs, domains, URLs, emails, file hashes | Observables, related to their entity |
| Analyst notes and highlights | Notes, with the source page as external reference |
| Linked ATT&CK groups, software, techniques | Intrusion Sets, Malware/Tools, Attack Patterns |

Which entities and fields are included is set on the Data API in HC IntelLab.

**MITRE ATT&CK objects keep MITRE's identifiers.** If OpenCTI already has ATT&CK (from the MITRE connector), linked groups, software and techniques merge with the existing objects instead of creating copies. The connector sends them unchanged, without its own author or marking.

## Requirements

- OpenCTI 6.8.12 or later.
- An HC IntelLab plan with the Data API (Enterprise or On-Prem).
- A Data API with its format set to **STIX 2.1**. In HC IntelLab, open **Data API**, create one, choose the entities and fields to share, and copy its URL and auth code.

## How it works

1. **First run:** reads every entity the Data API returns, page by page, and sends one bundle per page.
2. **Later runs** (every `CONNECTOR_DURATION_PERIOD`): ask only for entities changed since the last sync.
3. **Full sync:** every `HC_INTELLAB_FULL_SYNC_PERIOD`, it reads everything again to catch anything an incremental sync could miss.
4. **Deletions:** entities deleted in HC IntelLab are reported on the first page of an incremental sync. Depending on `HC_INTELLAB_DELETIONS`, they are ignored (default), marked revoked, or deleted in OpenCTI.
5. **Interrupted sync:** the checkpoint is saved only after the last page, so an interrupted sync simply runs again next time. Imports are idempotent, because HC IntelLab gives every record the same STIX id in every export.

The connector's own objects get the author `HC_INTELLAB_AUTHOR_NAME` and the TLP marking `HC_INTELLAB_TLP_LEVEL` (default amber, since this is your team's own intelligence).

## Configuration variables

Set them as environment variables or in `config.yml` (see `config.yml.sample`).

### OpenCTI

| Parameter | config.yml | Environment variable | Required | Description |
|---|---|---|---|---|
| URL | `opencti.url` | `OPENCTI_URL` | Yes | The URL of the OpenCTI platform. |
| Token | `opencti.token` | `OPENCTI_TOKEN` | Yes | The token of a user with permission to create and update objects. |

### Connector

| Parameter | config.yml | Environment variable | Default | Description |
|---|---|---|---|---|
| ID | `connector.id` | `CONNECTOR_ID` | built-in | A unique UUIDv4 for this connector instance. |
| Name | `connector.name` | `CONNECTOR_NAME` | `HC IntelLab` | Name shown in OpenCTI. |
| Log level | `connector.log_level` | `CONNECTOR_LOG_LEVEL` | `error` | `debug`, `info`, `warn` or `error`. |
| Period | `connector.duration_period` | `CONNECTOR_DURATION_PERIOD` | `PT1H` | Time between two syncs (ISO 8601). |

### HC IntelLab

| Parameter | config.yml | Environment variable | Default | Description |
|---|---|---|---|---|
| Data API URL | `hc_intellab.api_url` | `HC_INTELLAB_API_URL` | required | The URL shown on the Data API page, e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>`. On-prem: your own host. |
| Auth code | `hc_intellab.export_key` | `HC_INTELLAB_EXPORT_KEY` | required | The Data API's auth code. Keep it secret. |
| Page size | `hc_intellab.page_size` | `HC_INTELLAB_PAGE_SIZE` | `100` | Entities per request, 1 to 500. |
| Full sync period | `hc_intellab.full_sync_period` | `HC_INTELLAB_FULL_SYNC_PERIOD` | `P7D` | How often to read every entity again. |
| Deletions | `hc_intellab.deletions` | `HC_INTELLAB_DELETIONS` | `ignore` | `ignore`, `revoke` or `delete`. |
| Author | `hc_intellab.author_name` | `HC_INTELLAB_AUTHOR_NAME` | `HC IntelLab` | Organization set as author of imported objects. |
| TLP | `hc_intellab.tlp_level` | `HC_INTELLAB_TLP_LEVEL` | `amber` | `clear`, `green`, `amber`, `amber+strict` or `red`. |

## Deployment

### Docker

Add the service from `docker-compose.yml` to your OpenCTI stack, set the variables, then:

```shell
docker compose up -d connector-hc-intellab
```

To build the image yourself:

```shell
docker build . -t opencti/connector-hc-intellab:latest
```

### Manual

```shell
cd src
pip3 install -r requirements.txt
cp ../config.yml.sample ../config.yml   # then fill it in
python3 main.py
```

## Usage

The connector runs on its own every `CONNECTOR_DURATION_PERIOD`. To sync now: **Data → Ingestion → Connectors → HC IntelLab → Refresh**. To start over with a full sync, reset the connector's state on the same page.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. Common errors:

- **"This Data API doesn't return STIX":** set the Data API's format to STIX 2.1 in HC IntelLab.
- **401 / DATA_API_UNAUTHORIZED:** wrong auth code, or the Data API was disabled or deleted.
- **403:** the team's plan no longer includes the Data API.

## Development

```shell
python -m venv venv && . venv/bin/activate
pip install -r tests/test-requirements.txt
python -m pytest tests
```

---

Maintained by [HC IntelLab](https://hellocyberlab.io/?utm_source=opencti&utm_medium=connector&utm_campaign=hc-intellab-connector).
