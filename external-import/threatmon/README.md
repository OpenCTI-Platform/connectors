# OpenCTI ThreatMon Connector

The ThreatMon connector imports [ThreatMon](https://threatmon.io) threat intelligence into OpenCTI:

- **IOC feed**: the indicators of the ThreatMon TAXII 2.1 server, with ThreatMon's score, status, expiry and context.
- **Alarms** (optional): the alarms of your ThreatMon account (External API), as Incidents or Case-Incidents, with their phishing, leak and stealer observables.

Table of Contents

- [OpenCTI ThreatMon Connector](#opencti-threatmon-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [IOC feed](#ioc-feed)
    - [Alarms](#alarms)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

ThreatMon is a threat intelligence, digital risk protection and external attack surface management platform. It publishes its IOCs through a TAXII 2.1 server, and every indicator carries ThreatMon properties (`x_threatmon_score`, `x_threatmon_status`, `x_threatmon_severity`, `x_threatmon_source`, ...).

The generic [TAXII 2 connector](../taxii2) can read the ThreatMon server, but it drops these properties. This connector maps them to OpenCTI:

- the ThreatMon score becomes the indicator and observable score;
- inactive IOCs are revoked, and the ThreatMon score drives the OpenCTI indicator decay;
- severity, confidence, sources, categories and ports become labels;
- IP addresses are linked to their country;
- values that ThreatMon publishes with the wrong type (IP addresses, `ip:port`, URLs and Ethereum wallets as domain names) get the right observable type;
- the same IOC published in several collections is one indicator.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- A ThreatMon subscription:
  - **IOC feed**: the IOC/Feed API Key;
  - **Alarms**: the External API Key, and the public IP address of the connector host whitelisted by ThreatMon.

Both keys are in the ThreatMon dashboard, under **Settings > Integrations > Settings**. They are two different keys. To get your IP address whitelisted, write to support@threatmonit.io.

Set one key or both: each key enables its part of the connector.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

The most used ones:

| Variable | Default | Description |
|---|---|---|
| `THREATMON_IOC_API_KEY` | | IOC/Feed API Key. Enables the IOC feed. |
| `THREATMON_COLLECTIONS` | all | TAXII collections to import, by title or ID, comma-separated. |
| `THREATMON_IMPORT_FROM` | `P1D` | How far back the first run reads the IOC feed. |
| `THREATMON_MIN_SCORE` | `0` | Skip indicators with a lower ThreatMon score. Inactive IOCs are always imported, so that an indicator imported earlier is revoked. |
| `THREATMON_TLP_LEVEL` | | Override the TLP that ThreatMon publishes with each indicator. |
| `THREATMON_EXTERNAL_API_KEY` | | External API Key. Enables the alarm import. |
| `THREATMON_CUSTOMER_NAME` | | MSSP accounts only: the sub company to import. |
| `THREATMON_ALARMS_IMPORT_FROM` | `P7D` | How far back the first run reads the alarms. |
| `THREATMON_ALARMS_AS` | `incident` | `incident` or `case` (Case-Incident). |
| `THREATMON_ALARMS_MIN_SEVERITY` | `information` | Skip alarms with a lower severity. |
| `THREATMON_ALARMS_TLP_LEVEL` | `amber+strict` | TLP of the alarms and their observables. |

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

## Deployment

### Docker Deployment

Before building the Docker container, set the version of pycti in `requirements.txt` to the version of OpenCTI you run, for example `pycti==6.8.12`.

Build a Docker image with the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-threatmon:latest
```

Set the environment variables in `docker-compose.yml` (at least `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and one ThreatMon key), then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`, and replace the `ChangeMe` values.

Install the Python dependencies (preferably in a virtual environment):

```shell
pip3 install -r requirements.txt
```

Then start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

The ThreatMon IOC feed publishes more than 75,000 indicators a day across its collections (December 2026); with the observables and relationships, the first day is more than 230,000 STIX objects for OpenCTI to ingest. Use `THREATMON_COLLECTIONS` or `THREATMON_MIN_SCORE` to import less.

The connector runs every `CONNECTOR_DURATION_PERIOD` (default: every hour) and only reads what changed since the last run.

To start a run now, go to **Data management > Ingestion > Connectors**, open the ThreatMon connector and click the refresh button. Resetting the connector state makes the next run start again from `THREATMON_IMPORT_FROM` and `THREATMON_ALARMS_IMPORT_FROM`.

## Behavior

Every object is created by the **ThreatMon** organization, which carries a reference to https://threatmon.io.

### IOC feed

The connector reads each TAXII collection with `added_after` and the server's `next` cursor. It saves the position in the connector state after each page that OpenCTI accepted, so a stopped run continues where it stopped. Every run reads the last 3 hours again (`THREATMON_LOOKBACK`), because the server can publish an IOC with an earlier date than the time it appears in the feed. The same IOC read again without changes is not sent again.

The state is saved after every page, so even a killed container resumes where it stopped. One run reads at most `THREATMON_MAX_PAGES_PER_RUN` pages (500 IOCs each), shared by the collections. A collection that fails is skipped and retried on the next run; the other collections are still imported.

**Objects created for each ThreatMon indicator**

```mermaid
graph LR
    Indicator -- based-on --> Observable
    Observable -- located-at --> Country
```

- an **Indicator** with the STIX pattern;
- an **Observable** (IPv4-Addr, IPv6-Addr, Domain-Name, Url, StixFile, Email-Addr or Cryptocurrency-Wallet), unless `THREATMON_CREATE_OBSERVABLES=false`;
- for IP addresses, the **Country** from `x_threatmon_geo_location`, unless `THREATMON_CREATE_LOCATIONS=false`.

**Mapping**

| ThreatMon | OpenCTI |
|---|---|
| `x_threatmon_score` (0-100) | Indicator and observable score |
| `x_threatmon_severity` | Label `severity:<value>`. Score when there is no `x_threatmon_score` (critical 90, high 75, medium 50, low 25). |
| `x_threatmon_confidence_level` | Label `confidence:<value>` |
| `x_threatmon_status` = `inactive` | Indicator revoked, `valid_until` set to now, score 0 (OpenCTI applies a revoke to an existing indicator only when its score changes; the ThreatMon score stays in the description) |
| `valid_until` | `valid_until` (see the note on decay rules below) |
| no `valid_until` | `x_threatmon_last_seen` (or `valid_from`) + the ThreatMon lifetime of the type: IP and URL 30 days, domain and email 90 days, file hash 180 days, wallet 365 days |
| `x_threatmon_categories`, `labels` | Labels |
| `x_threatmon_source` | Labels `source:<value>` |
| `x_threatmon_port` | Label `port:<value>` |
| `x_threatmon_geo_location` | `located-at` Country, named like the OpenCTI datasets (`TR` → Turkey), so it is the country already in the platform |
| `x_threatmon_isp`, `x_threatmon_resolved_ips`, `x_threatmon_last_seen`, confidence | Description |
| TLP marking | The same TLP (the most restrictive if there are several, TLP:AMBER if there is none), or `THREATMON_TLP_LEVEL` |

**Decay rules.** When the OpenCTI indicator decay rules are enabled (the default), OpenCTI computes `valid_until` from the indicator score and the decay rule of its type, and revokes the indicator when its score decays below the revoke score: the `valid_until` sent by the connector is then not kept. A high ThreatMon score (critical: 100) keeps an indicator valid longer than a low one. To keep the ThreatMon expiry instead, add a decay exclusion rule for the author **ThreatMon** (**Settings > Customization > Decay rules**, exclusion rules; filter: Author = ThreatMon). The built-in decay rules cannot be edited. Revocation of inactive IOCs works in both cases.

**Values with the wrong type.** ThreatMon publishes some values as `domain-name` that are not domain names. The connector checks the shape of the value:

| Value | Imported as |
|---|---|
| `192.0.2.10`, `192.0.2.10:8080` | IPv4-Addr (the port is a label) |
| `2001:db8::1` | IPv6-Addr |
| `ws://example.com/path` | Url |
| `0x` + 40 hex characters | Cryptocurrency-Wallet |
| `Example.COM.` | Domain-Name `example.com` |

**Reactivated IOCs.** STIX cannot carry `revoked: false` (the STIX libraries drop it), so an IOC that ThreatMon marks inactive and later active again stays revoked in OpenCTI. Un-revoke it by hand if needed.

**Deduplication.** The indicator ID is computed from the normalized pattern, so the same IOC in several collections, or published again later, updates one indicator. The connector remembers the last version it sent of each indicator (by its TAXII `modified` time): a version read again (another collection, the lookback) is not re-sent, and an older version read after a newer one does not overwrite it.

### Alarms

The connector reads the alarms changed since the last run (`/v1/vulnerabilities` with `lastUpdateStartDate` and `afterAlarmCode`), and creates or updates one Incident (or one Case-Incident with `THREATMON_ALARMS_AS=case`) per alarm. The incident ID depends only on the alarm code, so a status or title change in ThreatMon updates the same incident. ThreatMon indexes the changes a few minutes late and not in order, so every run reads the last 30 minutes again (`THREATMON_ALARMS_LOOKBACK`); an alarm that did not change is not sent again.

| ThreatMon alarm | OpenCTI |
|---|---|
| Code and title | Name `[ThreatMon #<code>] <title>` |
| Severity | Severity (`information` → `low`); for cases, priority P1 (critical) to P4 (low) |
| Sub category and title | Incident type: phishing, typosquatting, data-leak, ransomware, compromise, cybercrime, reputation-damage, or alert (attack surface, vulnerability and regional intelligence alarms). In Case mode, data-leak and ransomware also set the Case response type. |
| Category, sub category | Labels |
| Alarm date | Created, first seen |
| Last update | Last seen |
| Status, type, source, dates, description, mitigation, findings (first 20 rows) | Description (Markdown) |
| Alarm link | External reference `ThreatMon`, with the alarm code |
| Domains, URLs, emails and public IP addresses in the findings | Observables, `related-to` the incident (or contained in the case), at most `THREATMON_ALARMS_MAX_OBSERVABLES`. The company's own assets (the `Domain`, `FQDN` and `Machine IP` columns) are only listed in the description of an Incident, because OpenCTI shows an Incident's related domains and IPs as adversary infrastructure; a Case contains them. |

Passwords, API keys and other secrets in the findings are masked (only the first 2 characters are kept), card numbers keep only the last 4 digits, and personal data (phone, identity number, address) is replaced by `[redacted]`. Alarms are marked TLP:AMBER+STRICT by default.

Use `THREATMON_ALARMS_MIN_SEVERITY`, `THREATMON_ALARMS_CATEGORIES` and `THREATMON_ALARMS_STATUSES` to import only part of the alarms.

The connector only reads from ThreatMon. It does not change alarm statuses and does not request takedowns.

## Debugging

Errors of a run (a rejected key, an unreachable server, a collection that could not be read) are reported to OpenCTI and shown on the connector page, with an SDK error code that names the cause (`api.authentication`, `api.authorization`, `api.rate_limit`, `api.server`, `api.connection`, `api.invalid_response`, ...). Redirects are not followed, so the API key is never sent to another host: a redirect is reported as `api.invalid_response` (check the URL settings).

Set `CONNECTOR_LOG_LEVEL=info` to see a summary of each run per feed (pages read, objects sent, items skipped and why), or `debug` for details.

Common errors:

| Error | Cause |
|---|---|
| TAXII `401` | Wrong IOC/Feed API Key. The External API Key does not work on the TAXII server. |
| External API `403` | Wrong External API Key, the connector's public IP address is not whitelisted (write to support@threatmonit.io), or a wrong `THREATMON_CUSTOMER_NAME`. |
| Cloudflare `1010` | A proxy replaced the connector's User-Agent. |
| `429` | Rate limit. The connector waits and retries. |

## Additional information

- ThreatMon support: support@threatmonit.io
- ThreatMon integrations: https://dashboard.threatmonit.io/integrations
