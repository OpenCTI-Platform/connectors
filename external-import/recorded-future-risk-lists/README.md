# OpenCTI Recorded Future Risk Lists Connector

| Status | Date | Comment |
|--------|------|---------|
| Error Observability | 2026-12-14 | Total |

> **Proof of concept.** Splits the Risk Lists out of the `recorded-future`
> connector and reads them from the Fusion v3 API. Tested on 2026-12-14 against
> the real Recorded Future API and a local OpenCTI (ip, domain, url and
> vulnerability lists). The hash list was converted but not ingested in OpenCTI,
> and a list outside the subscription was only simulated.

## Introduction

Imports the Recorded Future Risk Lists into OpenCTI:

| Risk list       | Fusion file                                              | Imported as                                       |
|-----------------|----------------------------------------------------------|---------------------------------------------------|
| `ip`            | `/public/opencti/default_ip.csv`                         | Indicator + IPv4/IPv6 observable (`based-on`)     |
| `domain`        | `/public/opencti/default_domain.csv`                     | Indicator + Domain-Name observable                |
| `url`           | `/public/opencti/default_url.csv`                        | Indicator + Url observable                        |
| `hash`          | `/public/opencti/default_hash.csv`                       | Indicator + File observable (MD5/SHA-1/256/512)   |
| `vulnerability` | `/public/opencti/opencti_default_vulnerability_v2.csv`   | Vulnerability                                     |

Each entry carries its risk score (`x_opencti_score`), the Markdown table of its
triggered risk rules and, optionally, the rules as labels. The related Malware,
Threat Actors and MITRE ATT&CK techniques of the `Links` column are linked with
`indicates` (indicators) or `targets` (vulnerabilities).

The ids are the ones the `recorded-future` connector generates, so moving the
Risk Lists from one connector to the other does not duplicate anything.

## Behavior

- One OpenCTI work per risk list, so each list shows its own progress.
- A `HEAD /fusion/v3/files/{path}` reads the ETag of the file first. A list
  whose ETag did not change since the last successful run is not downloaded,
  unless a setting that shapes the objects changed since (threshold, TLP, labels,
  related entity types): the list is then imported again.
  A list whose ETag changed is imported again in full, whatever the `LastSeen`
  of its rows: a risk score or its rules can change without `LastSeen` moving.
  Objects keep the same ids, so this updates them and creates no duplicate.
- Recorded Future regenerates the files daily, so each list is normally imported
  in full once a day. At the default threshold of 70 this is on the order of
  750,000 objects across the five lists, about 400,000 of them from the hash
  list. Raise `RECORDED_FUTURE_RISK_LISTS_RISK_LIST_THRESHOLD` to reduce the
  volume, or leave the lists you do not need out of
  `RECORDED_FUTURE_RISK_LISTS_RISK_LISTS`.
- The file is streamed to a temporary file, then read row by row: memory does
  not grow with the size of the list.
- Rows are sent in bundles of about 5,000 objects, with the entities shared by
  several rows (malware, techniques) sent once per bundle.
- Rows below `RECORDED_FUTURE_RISK_LISTS_RISK_LIST_THRESHOLD` are skipped.
- With `RECORDED_FUTURE_RISK_LISTS_RISKLIST_AS_LABEL=true`, the name of the list
  is added as a label (`risk-list:ip`, `risk-list:domain`, ...) on the
  indicators, their observables and the vulnerabilities, so they can be filtered.
- A list outside the subscription (HTTP 403, typically the vulnerability list)
  is skipped with a warning. A list that cannot be read (other HTTP error,
  network error) is skipped with a warning and read again on the next run; the
  other lists are not affected.

## IOC expiration

The connector never sets `valid_until` on the indicators it creates, as the
`recorded-future` connector does not. An IOC that Recorded Future removes from a
risk list is not deleted and does not expire by itself: the connector only reads
the current content of each list, so it cannot see a removal.

Expiration relies on the decay rules of OpenCTI, which lower the score of an
indicator over time and revoke it once the score falls under the revoke score.
If you need a removed IOC to stop being blocked sooner, adjust the decay rule
that applies to these indicators on the platform.

## Errors

The connector reports the errors of each run to OpenCTI with the standard
connector errors of `connectors_sdk`. A list that cannot be read is skipped and
read again on the next run, and its error is reported:

| Situation | Error code | Criticity |
|-----------|------------|-----------|
| Invalid token (401) | `api.authentication` | CRITICAL |
| Access refused (403) while downloading a file | `api.authorization` | CRITICAL |
| Fusion file not found (404) | `api.not_found` | CRITICAL |
| Rate limit (429) | `api.rate_limit` | ERROR |
| Recorded Future server error (5xx) | `api.server` | ERROR |
| Request timeout | `api.timeout` | ERROR |
| Recorded Future unreachable (network, DNS, TLS) | `api.connection` | ERROR |
| Download cut short, CSV unreadable or file not in UTF-8 | `api.invalid_response` | ERROR |
| Other HTTP error | `api.unknown` | ERROR |
| Rows of a list that cannot be converted (one error per list, the rows are in the logs) | `data.conversion` | WARNING |
| Any other failure | `other.unknown` | CRITICAL |

A list outside the subscription (HTTP 403 when its ETag is read, or no
Vulnerability module) is skipped with a warning and is not reported as an error:
it is a documented case, and the default configuration asks for every list.

## Configuration variables

See [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md). The
variables keep the names of the `recorded-future` connector, with the
`RECORDED_FUTURE_RISK_LISTS_` prefix instead of `RECORDED_FUTURE_`
(`RECORDED_FUTURE_TLP` becomes `RECORDED_FUTURE_RISK_LISTS_TLP`).

When running both connectors, set `RECORDED_FUTURE_PULL_RISK_LIST=false` on the
`recorded-future` connector.

Differences with the risk list settings of the `recorded-future` connector:

| Legacy setting | In this connector |
|---|---|
| `RECORDED_FUTURE_RISK_LIST_THRESHOLD_<LIST>` (one threshold per list) | Not supported: `RECORDED_FUTURE_RISK_LISTS_RISK_LIST_THRESHOLD` applies to every list, vulnerabilities included (default `70`). Leave it empty to import every entry. |
| `RECORDED_FUTURE_TA_TO_INTRUSION_SET` | Not supported: threat actors are always imported as Threat Actor (Group). |
| `RECORDED_FUTURE_RISKLIST_RELATED_ENTITIES` values `Hash` and `URL` | Accepted, but ignored with a warning. |

## Deployment

```shell
docker build . -t opencti/connector-recorded-future-risk-lists:latest
docker compose up -d
```

Or locally: `pip install -r src/requirements.txt`, fill `config.yml` from
`config.yml.sample`, then `python src/main.py`.
