# OpenCTI IPGeolocation.io Connector

| Status    | Date | Comment |
|-----------|------|---------|
| Community | -    | -       |

The IPGeolocation.io connector enriches IPv4 and IPv6 observables with IP intelligence from [IPGeolocation.io](https://ipgeolocation.io): geolocation, autonomous system, company, threat intelligence and abuse contact.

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

For each observable, the connector makes one request to the IPGeolocation.io [IP Location API](https://ipgeolocation.io/documentation/ip-location-api.html) and sends back:

- the observable with a score, labels (`vpn`, `tor`, `known-attacker`, `risk:high`, ...) and a link to its IPGeolocation.io page
- its country and city, autonomous system, operating organization, cloud provider and hostname, with relationships
- an indicator when the risk score reaches a threshold
- a note with the full enrichment report, including the abuse contact

## Installation

### Requirements

- OpenCTI Platform >= 7.261002.0
- An IPGeolocation.io API key ([sign up](https://app.ipgeolocation.io/signup)). Free plans return location and ASN; the threat intelligence, abuse contact and hostname modules need a [paid plan](https://ipgeolocation.io/pricing.html).

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

`IPGEOLOCATION_MAX_TLP_LEVEL` is deprecated: use `CONNECTOR_MAX_TLP` instead (default: `TLP:AMBER+STRICT`).

## Deployment

### Docker Deployment

Build the image:

```shell
docker build . -t opencti/connector-ipgeolocation:latest
```

Set the environment variables in `docker-compose.yml`, then start the connector:

```shell
docker compose up -d
```

### Manual Deployment

Create `config.yml` from `config.yml.sample`, then install the dependencies and start the connector:

```shell
cd src
pip3 install -r ../requirements.txt
python3 main.py
```

## Usage

In OpenCTI, open an IPv4 or IPv6 observable, click the enrichment button and choose IPGeolocation.io. With `CONNECTOR_AUTO=true`, new observables are enriched as they are created. The connector also works as a playbook step.

## Behavior

### Objects created

| IPGeolocation.io data             | OpenCTI                                                                    |
|-----------------------------------|----------------------------------------------------------------------------|
| Country, city                     | Country and City locations; observable `located-at` both, city `located-at` country |
| Autonomous system                 | Autonomous System; observable `belongs-to` it                              |
| ASN organization or company       | Organization; autonomous system `related-to` it                            |
| Cloud provider                    | Organization; observable `related-to` it                                   |
| Hostname                          | Hostname; hostname `resolves-to` the observable                            |
| Threat score and security flags   | Observable score and labels; optionally an Indicator `based-on` the observable from the threshold |
| Everything, including abuse contact | Note attached to the observable                                          |

All new objects carry the IPGeolocation.io author and the configured TLP marking, and use the deterministic IDs of the connectors SDK, so enriching the same observable again updates the same entities. The observable keeps its own markings and author.

### Risk score

The score set on the observable is the IPGeolocation.io threat score (0-100) as is: it already takes the security flags into account, so the connector does not weight them again. The score gives the risk level used in the `risk:` label: low (0-20), medium (21-50), high (51-80), critical (81-100). The flags that are set (Tor, VPN, proxy, known attacker, ...) become labels and are listed in the note and in the indicator description.

Without the security module (free plan, or `include_security=false`), the connector sets no score, no risk label and no indicator, and the note says the threat intelligence was not part of the lookup.

### Credits

A lookup costs 1 credit, plus 2 with the security module and 1 with the abuse module. When the plan does not include those modules, the connector falls back to the base lookup by itself.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` for detailed logs. API errors (invalid key, used-up quota, private address) are reported in the connector's work in OpenCTI with the message returned by IPGeolocation.io; the API key never appears in logs or messages.

## Additional information

- Observables with a TLP above `CONNECTOR_MAX_TLP` are never sent to IPGeolocation.io.
- Private and reserved addresses (such as `10.0.0.1`) are skipped without calling the API.
- Support: support@ipgeolocation.io
