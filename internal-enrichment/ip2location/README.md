# OpenCTI IP2Location.io Connector

Enrich IPv4 and IPv6 observables with the [IP2Location.io](https://www.ip2location.io) IP geolocation API.

Table of Contents

- [OpenCTI IP2Location.io Connector](#opencti-ip2locationio-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [Plans and fields](#plans-and-fields)
    - [Mapping](#mapping)
    - [Labels](#labels)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

[IP2Location.io](https://www.ip2location.io) is an IP geolocation API that returns the location, network and proxy
information of an IPv4 or IPv6 address. This connector sends one HTTPS request to `https://api.ip2location.io/` per IP
address and adds the result to OpenCTI: country, city with coordinates, autonomous system, ISP, and proxy, VPN, Tor,
hosting and threat labels when the plan of the API key returns them.

This connector uses the IP2Location.io web API only. It does not read the downloadable IP2Location databases.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- An IP2Location.io API key. A [Free plan](https://www.ip2location.io/pricing) key is enough for the location and the
  autonomous system.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

The API key is sent in the `Authorization: Bearer` header, never in the URL.

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-ip2location:latest
```

Replace the environment variables in `docker-compose.yml` with the appropriate configurations for your environment.
Then, start the docker container with the provided `docker-compose.yml`.

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`, and replace the `ChangeMe` values.

Install the required python dependencies (preferably in a virtual environment):

```shell
pip3 install -r src/requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

The connector enriches `IPv4-Addr` and `IPv6-Addr` observables:

- manually, from the "Enrichment" button of an observable;
- automatically, when an observable is created, if `CONNECTOR_AUTO` is `true`. Every lookup counts against the
  IP2Location.io plan quota, so it is off by default;
- from a playbook, with the "Enrich through connector" step.

## Behavior

The connector uses `InternalEnrichmentConnector` from `connectors-sdk`. For each IP address, it:

1. skips the observable if its TLP is higher than `CONNECTOR_MAX_TLP` (default `amber`): the address is never sent to
   IP2Location.io;
2. skips networks (a CIDR wider than `/32` or `/128`) and non public addresses (private, reserved, loopback,
   link-local, multicast, documentation, shared address space...) without calling the API;
3. calls `GET https://api.ip2location.io/?ip=<address>` and converts the response to STIX;
4. sends the new objects to OpenCTI.

### Plans and fields

The fields returned depend on the [plan](https://www.ip2location.io/pricing) of the API key. Fields that are missing,
or set to `-` by the API, are skipped.

| Plan | Fields used by the connector |
|---|---|
| Free | Country, region, city, coordinates, ZIP code, time zone, `asn`, `as`, `is_proxy` (open proxies only) |
| Starter | Adds `isp`, `domain` and `usage_type` (`is_proxy` still covers open proxies only) |
| Plus | `is_proxy` also covers VPN, Tor, data center and the other proxy types |
| Security | Adds the `proxy` object (`proxy_type`, `provider`, `threat`, `is_vpn`, `is_tor`, `is_data_center`...) and `fraud_score` |

### Mapping

| IP2Location.io field | OpenCTI |
|---|---|
| `country_code` | Country, named after its ISO 3166 name, with the alpha-2 code as alias. IP `located-at` Country |
| `city_name`, `latitude`, `longitude` | City with coordinates. IP `located-at` City, City `located-at` Country |
| `asn`, `as` | Autonomous System (number and name). IP `belongs-to` Autonomous System |
| `isp` (Starter and above) | Organization. IP `related-to` Organization |
| `is_proxy`, `usage_type`, `proxy` flags | Labels on the IP (see below) |
| Region, ZIP code, time zone, domain, usage type, proxy type, provider, threat, fraud score | Note attached to the IP (`IP2LOCATION_CREATE_NOTE`) |

The IP also gets an external reference to its page on `https://www.ip2location.io/`.

All the objects are created by the `IP2Location.io` organization. The `IP2LOCATION_TLP_LEVEL` marking (default `clear`)
is applied to the relationships and the note only. Countries, cities, autonomous systems and organizations are shared
entities, so the connector never marks them. The enriched IP keeps its own author and markings.

All the ids are deterministic, so enriching the same address twice updates the same objects.

### Labels

When `IP2LOCATION_CREATE_LABELS` is `true` (default):

| Condition | Label |
|---|---|
| `is_proxy` is true and there is no `proxy` object (Free, Starter, Plus) | `proxy` |
| `usage_type` contains `DCH` (data center, hosting or transit) | `hosting` |
| `proxy.is_vpn` | `vpn` |
| `proxy.is_tor` | `tor` |
| `proxy.is_public_proxy` or `proxy.is_web_proxy` | `proxy` |
| `proxy.is_residential_proxy` | `residential-proxy` |
| `proxy.is_consumer_privacy_network` | `relay` |
| `proxy.is_data_center` | `hosting` |
| `proxy.is_spammer`, `proxy.is_scanner`, `proxy.is_botnet`, `proxy.is_bogon` | `spammer`, `scanner`, `botnet`, `bogon` |

## Debugging

To see more logs, set `CONNECTOR_LOG_LEVEL` to `debug`.

An invalid API key, an exhausted quota or a network error puts the work in error, with the HTTP status in the message.

## Additional information

- API documentation: https://www.ip2location.io/ip2location-documentation
- Pricing and plans: https://www.ip2location.io/pricing
