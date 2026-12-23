# OpenCTI Whisper Connector

The Whisper connector enriches `IPv4-Addr`, `IPv6-Addr`, `Domain-Name`, and
`Autonomous-System` observables with relationship context from the
[Whisper](https://whisper.security) graph — the internet's largest
infrastructure graph (7.39 billion nodes, 39 billion edges) spanning DNS,
BGP, WHOIS, GeoIP, web links, email infrastructure, and threat intelligence.

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
  - [OpenCTI environment variables](#opencti-environment-variables)
  - [Base connector environment variables](#base-connector-environment-variables)
  - [Whisper connector environment variables](#whisper-connector-environment-variables)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Supported observables](#supported-observables)
  - [Requests and quota](#requests-and-quota)
  - [Domain-Name enrichment](#domain-name-enrichment)
  - [IP / ASN enrichment](#ip--asn-enrichment)
  - [Indicators and threat actors](#indicators-and-threat-actors)
  - [Notes](#notes)
  - [Playbooks](#playbooks)
- [Debugging](#debugging)
- [Additional information](#additional-information)

## Introduction

When an analyst (or a playbook) requests enrichment of a supported observable,
OpenCTI dispatches the request to this connector over RabbitMQ. The connector
runs bounded one-hop queries against the Whisper graph API, translates the
result into a STIX 2.1 bundle, and ships it back to OpenCTI. All STIX IDs are
deterministic, so re-enrichment is idempotent and never duplicates objects.
Every non-empty bundle is led by a `Whisper` author `Identity` (organization)
that all other objects reference — SDOs, relationships, and Notes via
`created_by_ref`, SCOs via the OpenCTI `x_opencti_created_by_ref` custom
property — so analysts can filter Whisper-sourced intel by author in the UI.

## Installation

### Requirements

- OpenCTI Platform >= 7.260604.0
- A Whisper API key (`WHISPER_API_KEY`) and graph API URL (`WHISPER_API_URL`).

## Configuration variables

Configuration is provided via environment variables (Docker) or a `config.yml`
file (manual deployment). See [`config.yml.sample`](config.yml.sample).

### OpenCTI environment variables

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
|---------------|------------|-----------------------------|-----------|------------------------------------------------------|
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

| Parameter       | config.yml | Docker environment variable | Default                                        | Mandatory | Description                                                         |
|-----------------|------------|-----------------------------|------------------------------------------------|-----------|---------------------------------------------------------------------|
| Connector ID    | id         | `CONNECTOR_ID`              |                                                | Yes       | A unique `UUIDv4` identifier for this connector instance.           |
| Connector Name  | name       | `CONNECTOR_NAME`            | Whisper                                        | No        | Name of the connector.                                              |
| Connector Scope | scope      | `CONNECTOR_SCOPE`           | IPv4-Addr,IPv6-Addr,Domain-Name,Autonomous-System | No     | The observable types the connector will enrich.                    |
| Connector Type  | type       | `CONNECTOR_TYPE`            | INTERNAL_ENRICHMENT                            | Yes       | Should always be `INTERNAL_ENRICHMENT` for this connector.          |
| Log Level       | log_level  | `CONNECTOR_LOG_LEVEL`       | error                                          | No        | Verbosity of the logs: `debug`, `info`, `warn`, or `error`.        |
| Auto Mode       | auto       | `CONNECTOR_AUTO`            | false                                          | No        | Enables or disables automatic enrichment of observables.           |
| Max TLP         | max_tlp    | `CONNECTOR_MAX_TLP`         | TLP:AMBER+STRICT                               | No        | Maximum TLP of an observable the connector will enrich. Replaces the deprecated `WHISPER_MAX_TLP`. |

### Whisper connector environment variables

| Parameter | config.yml       | Docker environment variable | Default                          | Mandatory | Description                                                              |
|-----------|------------------|-----------------------------|----------------------------------|-----------|--------------------------------------------------------------------------|
| API URL   | whisper.api_url  | `WHISPER_API_URL`           |                                  | Yes       | Base URL of the Whisper graph API, e.g. `https://graph.whisper.security` (the connector POSTs to `/api/query`). |
| API Key   | whisper.api_key  | `WHISPER_API_KEY`           |                                  | Yes       | Whisper API key, sent as the `X-API-Key` header. Never logged. Spaces and newlines around the key are ignored, so a key read from a secret file works. Use a dedicated key for this connector. |
| Indicator level | whisper.indicator_min_level | `WHISPER_INDICATOR_MIN_LEVEL` | MEDIUM                  | No        | Lowest Whisper verdict level that also creates an Indicator for an IP address or domain: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` or `OFF`. `OFF` creates none. See [Indicators and threat actors](#indicators-and-threat-actors). |

## Deployment

### Docker Deployment

Build the image and run it with the environment variables above:

```shell
docker build . -t opencti/connector-whisper:latest
```

Or use the provided [`docker-compose.yml`](docker-compose.yml): set the
variables and run `docker compose up -d`.

### Manual Deployment

```shell
pip3 install -r src/requirements.txt
cp config.yml.sample config.yml   # then edit config.yml
cd src && python3 main.py
```

## Usage

After the connector is registered, enrich a supported observable from the
OpenCTI UI (**Enrichment** → **Whisper**) or wire it into a playbook. The
connector is `playbook_compatible`: out-of-scope observables arriving through a
playbook chain are passed through unchanged.

## Behavior

### Supported observables

`IPv4-Addr`, `IPv6-Addr`, `Domain-Name`, `Autonomous-System`. Unsupported types
return a clear status and do not raise.

### Requests and quota

Each lookup is one request against the API key's quota. The connector reads the
quota first (that read is not charged) and names in the work item anything it
skipped, did not run or could not read.

| Seed | Lookups |
|------|---------|
| `Domain-Name` | 10, plus up to 4 counts when a pivot category comes back full |
| `IPv4-Addr` | 8 |
| `IPv6-Addr` | 7 |
| `Autonomous-System` | 4 |

- **Low quota:** the least important lookups are skipped
  (`skipped to stay within quota: ...`).
- **Spent quota:** the enrichment stops before any lookup and says which limit
  is spent and when it resets.
- **Data not in the key's plan:** that lookup is reported as
  `not in the key's plan` and the rest continue.
- **Rejected key or outage:** the enrichment fails instead of reporting
  "No Whisper data". 429, 5xx and transport errors are retried three times with
  backoff; a `Retry-After` above 60 seconds is not waited for.

Domains are looked up in the graph's spelling, lowercase and IDNA-encoded
(`münchen.de` becomes `xn--mnchen-3ya.de`). The observable keeps its own
spelling.

### Domain-Name enrichment

Domain enrichment is deterministic and category-targeted (not a single broad
one-hop query). Each category produces relationships with a stable, readable
`description`:

| Category | Output |
|----------|--------|
| A / AAAA | `resolves-to` → `IPv4-Addr` / `IPv6-Addr` (`a-record` / `aaaa-record`) |
| CNAME | `related-to` → `Domain-Name` (`cname`) |
| NS / MX | `related-to` → `Domain-Name` (`name-server` / `mx-server`) |
| Registrar / Previous registrar / Registered org | `related-to` → `Identity` (`registrar` / `previous-registrar` / `registered-by`) |
| WHOIS email | `related-to` → `Email-Addr` (`whois-email`) |
| Capped pivots | `nameserver-for-domain`, `mail-server-for-domain`, `subdomain`, `cname-pointing-to-seed`, inbound/outbound web links — each capped, with an overflow Note |

### IP / ASN enrichment

IP seeds get their hostnames and location, the announcing network, the
registered prefix and reverse DNS. AS seeds get the AS profile and BGP
neighbours. Graph edges become `related-to` relationships whose `description`
names the edge (`ANNOUNCED_BY`, `HAS_PTR`, `HAS_COUNTRY`, ...).

Every seed type also runs the
[whisper.security catalog](https://github.com/whisper-sec/whisper-catalog)
procedures `whisper.assess` and `whisper.explain` (and `whisper.identify` for
IPv4 and domain seeds). Their signals go into one
`Whisper graph catalog assessment` Note. A procedure that fails does not stop
the others.

### Indicators and threat actors

An IP address or domain (the seed or a neighbour) also gets a STIX `Indicator`
when its Whisper verdict has the coverage `malicious-evidenced` and its level is
at least `WHISPER_INDICATOR_MIN_LEVEL`:

| Verdict level | `x_opencti_score` |
|---------------|-------------------|
| `LOW`         | 30                |
| `MEDIUM`      | 50                |
| `HIGH`        | 75                |
| `CRITICAL`    | 90                |

The Indicator has a STIX pattern, the score above, the label
`whisper:malicious-evidenced`, `valid_from` set to the last listing time, and a
`based-on` relationship to the observable. Its ID comes from the pattern, so a
re-enrichment updates it, and a changed level changes the score. A verdict
with the coverage `known-clean` or `ambiguous` never creates an Indicator.

Threat actors the graph names for the seed become `Intrusion Set` objects with
a `related-to` relationship from the seed. The ID matches the one the MITRE
ATT&CK connector makes for the same name, so the link joins the existing actor.

### Notes

Data without a clean STIX object goes into Notes on the seed. A Note's ID
depends on the seed and the abstract, not on its text, so a re-enrichment
updates the Note instead of adding a second one. An empty Note is not created.

| Abstract | Seeds | Content |
|----------|-------|---------|
| `Whisper threat intelligence` | IP, domain | Verdict level and score with what its coverage means, listing dates, threat categories, the feeds that list the seed or a host resolving to it, threat actors and ATT&CK techniques. The verdict is supporting evidence, not an authoritative one. |
| `Whisper domain profile` | domain | Company, registration and expiry dates, status, SPF, DMARC, DKIM and MTA-STS state, popularity rank. |
| `Whisper past DNS records` | IP, domain | DNS records that no longer hold, newest first. |
| `Whisper network profile` | AS | Operator, registry, network type, AS rank, routed prefixes, highest threat level of its prefixes. |
| `Whisper network context` | IP | Announcing networks, announced and registered prefixes, routing flags, RPKI status, prefix threat level. |
| `Whisper SPF policy` | domain | SPF mechanisms grouped by kind. |
| `Whisper WHOIS phone contacts` | domain | Phone numbers from WHOIS, when the key's plan includes contact data. |
| `Whisper domain variants` | domain | Registered lookalike domains, most similar first. Registration alone is not a sign of abuse. |
| `Whisper graph catalog assessment` | all | Operator identity, posture and score from the catalog procedures. |
| `Whisper results not shown` | all | Every category that hit its cap, with the real total where the graph gave one. |
| `Whisper dropped non-RFC-1035 DNS records` | all | Names such as `_spf.example.com` that OpenCTI rejects as `domain-name` observables. |

`UNKNOWN` from the catalog procedures reads "Not assessed (UNKNOWN): Whisper
holds no data on this. That is not a clean result." It is never shown as clean.

### Playbooks

A playbook step always gets back the bundle it sent, because the next step
only sees what this connector sends. With Whisper data, the received objects
come first and Whisper fills in what they lack. With no data, a TLP refusal, a
missing value or an out-of-scope type, the bundle goes on unchanged and the
status line says why.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` for verbose logging. The work item's status
line names every lookup that was skipped, failed or is missing from the key's
plan. On startup the connector
waits quietly for the OpenCTI API if it isn't ready yet (logging a one-line
retry message rather than crash-looping); tune via `OPENCTI_STARTUP_MAX_RETRIES`
and `OPENCTI_STARTUP_RETRY_DELAY`.

## Additional information

Whisper API access requires a key; request one at
[whisper.security](https://whisper.security). Requests identify the connector
with `User-Agent: whisper-opencti/<version>` and the `X-Whisper-Client` and
`X-Whisper-Client-Version` headers. The version is the image's pycti version,
which each release pins to the OpenCTI version. The connector code is Apache-2.0
licensed and the upstream source of value is the Whisper graph behind the API.