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
4. **Deletions:** entities deleted in HC IntelLab are reported on the first page of an incremental sync; before a full sync, the connector asks for them with a one-entity request. Depending on `HC_INTELLAB_DELETIONS`, they are ignored (default), marked revoked, or deleted in OpenCTI. Revocations and deletions are sent in the bundles as OpenCTI operations and applied by the workers; one that cannot be applied (for example, on an object already deleted) shows as an error of the work.
5. **Interrupted sync:** the checkpoint is saved only after the last page, so an interrupted sync simply runs again next time. Imports are idempotent, because HC IntelLab gives every record the same STIX id in every export.

The connector's own objects get the author `HC_INTELLAB_AUTHOR_NAME` and the TLP marking `HC_INTELLAB_TLP_LEVEL` (default amber, since this is your team's own intelligence).

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

Set them as environment variables or in `config.yml` (see `config.yml.sample`). `OPENCTI_TOKEN` should be the token of an OpenCTI service account, and `HC_INTELLAB_API_URL` and `HC_INTELLAB_EXPORT_KEY` are the URL and auth code shown on the Data API page in HC IntelLab.

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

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
