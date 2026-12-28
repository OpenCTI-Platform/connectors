# OpenCTI NetAPI Connector

| Status    | Date | Comment |
|-----------|------|---------|
| Community | -    | -       |

The NetAPI connector checks domain names, hostnames and URLs against the free [NetAPI compromised domain feed](https://netapi.com/compromised-urls/), the hosts that public threat feeds report for malware or phishing, and IPv4 addresses against the free [NetAPI compromised IP feed](https://netapi.com/compromised-ips/), the addresses that attacked the sensors of NetAPI Nightwatch, NetAPI's own honeypot network. It adds the position of a listed domain in the [NetAPI Top 1M](https://netapi.com/top-1-mln-websites/). No account or API key is needed.

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Usage](#usage)
- [Behavior](#behavior)
- [Debugging](#debugging)
- [Additional information](#additional-information)

## Introduction

[NetAPI](https://netapi.com/) publishes a feed of compromised domains collected from public threat feeds (CERT Polska, blackbook and other sources), refreshed daily, a feed of compromised IPv4 addresses, and a daily Top 1M ranking of the most popular domains. Both feeds give the date each entry was first and last seen. The IP feed is NetAPI's own: the addresses that attacked the sensors of NetAPI Nightwatch, NetAPI's own honeypot network (brute force, exploits, malware downloads, etc.), updated every hour. All three are free (CC BY 4.0) and reachable through the [NetAPI JSON API](https://netapi.com/help/api/#json-api).

For each observable the connector makes one request to the `compromised-check` method and, for a listed domain, one more to `domain-rank`. A listed observable is enriched in place: it gets the label `netapi-compromised` when it is in the current feed, an external reference to NetAPI, optionally a score, and one note with the details. An observable that was never listed is left as it is.

## Installation

### Requirements

- OpenCTI Platform >= 7.261016.0
- No NetAPI account. An optional [API token](https://netapi.com/signinup/) (free accounts included) only raises the request limits: without one the API allows 30 requests a minute and 1,000 a day per IP address.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

No API token is needed: `NETAPI_API_TOKEN` only raises the request limits (30 requests a minute and 1,000 a day per IP without one), which is why `CONNECTOR_AUTO` is off by default.

## Deployment

### Docker Deployment

Build a Docker image using the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-netapi:latest
```

Set the environment variables in `docker-compose.yml` (at least `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID`), then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create `config.yml` from `config.yml.sample`, install the dependencies and start the connector from the `src` directory:

```shell
pip3 install -r requirements.txt
python3 main.py
```

## Usage

Open a Domain-Name, Hostname, Url or IPv4-Addr observable in OpenCTI and run the NetAPI enrichment from its Enrichment panel, or let it run automatically with `CONNECTOR_AUTO=true`. The connector can also be a step of a playbook: it always hands the bundle on, enriched or unchanged.

## Behavior

For each observable the connector:

1. checks the entity type against the scope and the TLP of the observable against `CONNECTOR_MAX_TLP` before anything leaves the platform.
2. takes the value to look up: a domain name or hostname in lower case and punycode, the host of a URL, or a public IPv4 address. Private, reserved and multicast addresses, IPv6 addresses, IP addresses in a Domain-Name or Hostname and URLs without a host are skipped.
3. calls `compromised-check`. A hostname is also matched through its registered domain, and the answer says which entry matched, when it was first and last seen, the feed that reported it (for an IP address, the attack type) and the registrar of the domain.
4. calls `domain-rank` for a listed domain or hostname (`NETAPI_INCLUDE_RANK`).

```mermaid
graph LR
    A[Domain-Name / Hostname / Url / IPv4-Addr] -->|compromised-check| B{Listed?}
    B -->|never| C[Nothing changes]
    B -->|now or in the past| D[Observable: label, external reference, optional score]
    B -->|now or in the past| E[Note: status, first and last seen, feed, registrar, Top 1M rank]
    E -.->|domain-rank| F[NetAPI Top 1M]
```

What is sent back:

- **Listed now** (seen within the last 24 hours for a domain, 48 hours for an IP address): the observable gets the label `netapi-compromised`, an external reference to the feed page and, when `NETAPI_UPDATE_SCORE` is true, the configured score. One note is attached with the status, the matched entry, first and last seen, the reporting feed or the attack type, the registrar and the Top 1M rank.
- **Listed in the past only**: the same note and external reference, but no new label and no score. A label set by an earlier enrichment stays, because OpenCTI merges the labels of an imported bundle, while the note is updated to the past status. Most such entries reflect past incidents, often a legitimate site that was compromised and fixed.
- **Never listed**: nothing is changed or created. Absence from the feed is not a clearance.

The connector adds only the label `netapi-compromised` and replaces only its own external reference: labels and references of other sources stay as they are. The note's STIX id derives from the observable, so re-enrichment updates the note instead of adding another one. The note carries the TLP of `NETAPI_TLP_LEVEL` plus every marking of the observable. Markings are read from both the OpenCTI entity and the STIX entity, and an observable with a marking that cannot be resolved is not sent to NetAPI.

An API failure (network error, HTTP error, request limit reached) puts the work in error with the message of the API, for example `NetAPI error 429 (rate_limited): Too many requests (retry after 42 s)`.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` or `info` to see the value sent to NetAPI and the status of each enrichment. Every call can be reproduced with curl, for example:

```shell
curl "https://netapi.com/api-json/?method=compromised-check&value=example.com"
curl "https://netapi.com/api-json/?method=domain-rank&domain=example.com"
```

## Additional information

- The feed and the Top 1M are published by NetAPI under CC BY 4.0. Feed page: <https://netapi.com/compromised-urls/>, IP page: <https://netapi.com/compromised-ips/>, Top 1M: <https://netapi.com/top-1-mln-websites/>.
- API documentation: <https://netapi.com/help/api/#json-api>. The full lists are also available for download there (one domain or IP per line).
- Disclosure: this connector is contributed by NetAPI.
