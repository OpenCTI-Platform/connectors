# OpenCTI Internal Enrichment Connector: NRD Lookup Table

| Status    | Date | Comment |
|-----------|------|---------|
| Community | -    | -       |

Labels a domain name or a hostname that was registered in the last 7, 30 or 60 days. No account, no API key, nothing to configure beyond the OpenCTI connection.

## Introduction

Newly registered domains are common in phishing and malware campaigns. The connector checks `Domain-Name` and `Hostname` observables against the [NRD Lookup Table](https://domainkits.com/download/nrd-lookup-table) published by DomainKits.

It downloads the table files and looks observables up in its own container. The values are not sent to any service.

## Requirements

- OpenCTI platform >= 6.8.12
- Outbound HTTPS to `domainkits.com` (table files)

## Usage

| To check | Do this |
|----------|---------|
| One observable | Open it and run the **NRD Lookup Table** enrichment. |
| Many observables | Filter the observables list by entity type (`Domain-Name` or `Hostname`), select the rows or select all, choose **Enrichment** in the toolbar and switch on **NRD Lookup Table**. Then filter the list by label. |
| Every new observable | Set `CONNECTOR_AUTO=true`. |

## Result

A domain found in the table gets one label: `newly-registered-7d`, `newly-registered-30d` or `newly-registered-60d` (the narrowest window that lists it). Any other observable is left unchanged.

A hostname is checked through its registered domain: `login.example.co.uk` is looked up as `example.co.uk`.

The label reflects the day of the check. The history of the observable shows when it was added.

## Configuration

Values come from environment variables or from `config.yml` (see `config.yml.sample`).

| Environment variable | config.yml | Default | Description |
|----------------------|------------|---------|-------------|
| `OPENCTI_URL` | `opencti.url` | | URL of the OpenCTI platform. Mandatory. |
| `OPENCTI_TOKEN` | `opencti.token` | | API token. Mandatory. |
| `CONNECTOR_ID` | `connector.id` | `6f1c2a7e-3b9d-4c58-9a41-2d7e5b0c8f13` | Unique UUIDv4 of this connector instance. |
| `CONNECTOR_NAME` | `connector.name` | `NRD Lookup Table` | Name shown in OpenCTI. |
| `CONNECTOR_SCOPE` | `connector.scope` | `Domain-Name,Hostname` | Entity types to enrich. |
| `CONNECTOR_AUTO` | `connector.auto` | `false` | Enrich new observables automatically. |
| `CONNECTOR_MAX_TLP` | `connector.max_tlp` | `red` | Highest TLP to enrich. The lookup runs inside the connector. |
| `CONNECTOR_LOG_LEVEL` | `connector.log_level` | `error` | `debug`, `info`, `warning` or `error`. |

## Deployment

### Docker

```shell
docker build . -t opencti/connector-nrd-lookup-table:latest
docker compose up -d
```

### Manual

```shell
cd src
pip install -r requirements.txt
python main.py
```

## Table files

The tables are rebuilt about every hour. The connector loads them on the first enrichment and looks for a new version every 6 hours; a file is downloaded only when its checksum changed, and is verified against that checksum. The three files are replaced together. If a refresh fails, the connector keeps using the copy it has.

The table files are published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). To check a list of domains outside OpenCTI, and for the accuracy figures, see <https://github.com/domainkits/nrd-lookup-table>.

## Troubleshooting

- **The work ends with "The NRD Lookup Table is not available"**: the connector could not download the files. Check outbound HTTPS to `domainkits.com`. The next attempt is made 10 minutes after a failure.
- **The work ends with "The daily download limit of the NRD Lookup Table is reached"**: table downloads are limited per IP address and day. A running connector stays well below the limit, but every restart downloads the three files again.
- **The work ends with "The NRD Lookup Table files are not valid"**: the download was altered or incomplete. Check whether a proxy replaces the response of `domainkits.com`.
- **A domain gets no label**: it is older than 60 days, it was registered after the current table was built, or its suffix is not covered. The table covers nearly 1,400 gTLDs and ccTLDs.
