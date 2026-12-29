# OpenCTI IPWho.org Connector

Enrich IPv4 and IPv6 observables with the [IPWho.org](https://www.ipwho.org) IP geolocation API.

Table of Contents

- [OpenCTI IPWho.org Connector](#opencti-ipwhoorg-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [Mapping](#mapping)
    - [What the connector does not do](#what-the-connector-does-not-do)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

[IPWho.org](https://www.ipwho.org) is an IP geolocation API that returns the location and network data of an IPv4 or
IPv6 address. This connector makes one lookup, an HTTPS request to `https://api.ipwho.org/ip/<address>`, per IP address
and adds the result to OpenCTI: country, city, autonomous system, organization, and a note with the other location
and network details (the estimated coordinates of the IP address included).

The connector adds location and network data only. It does not read the security fields of the API.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- An IPWho.org API key. A Free plan key is enough: [get a key](https://www.ipwho.org/pricing).

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

The API key is sent in the `X-API-Key` header, never in the URL.

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-ipwho:latest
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
  IPWho.org plan quota, so it is off by default;
- from a playbook, with the "Enrich through connector" step.

## Behavior

The connector uses `InternalEnrichmentConnector` from `connectors-sdk`. For each IP address, it:

1. skips the observable if its TLP is higher than `CONNECTOR_MAX_TLP` (default `green`): the address is never sent to
   IPWho.org. An observable with no TLP marking is sent;
2. skips networks (a CIDR wider than `/32` or `/128`) and non public addresses (private, reserved, loopback,
   link-local, site-local, multicast, documentation, shared address space, scoped addresses...) without calling the API.
   An IPv6 address is only sent when it is in `2000::/3` (global unicast), so addresses that embed an IPv4 address
   (`::10.0.0.1`, `64:ff9b::10.0.0.1`) are not sent. An IPv4-mapped IPv6 address (`::ffff:8.8.8.8`) is looked up as the
   IPv4 address it wraps;
3. calls `GET https://api.ipwho.org/ip/<address>` and converts the response to STIX. The reply must say
   `success: true` and be for the address that was requested. An address the API does not know (HTTP 404) is not an
   error: nothing is added;
4. sends the new objects to OpenCTI.

Redirects are not followed (a redirect is an error), and nothing is retried automatically: a lookup that fails, because
of an exhausted quota for example, puts the work in error and can be run again. An error message and the validation
errors never hold the API key or the content of the response.

A field the API has no value for is skipped. `region`, `city` and `postal_Code` can be `null`, and a lookup can return
no location at all. A value of the wrong type or out of range (a latitude above 90, an AS number of `0`...) is skipped
too, without dropping the other fields. So is a placeholder text with no letter or digit in it (`-`), a text of more than
255 characters, and a country code that is not two ASCII letters. When there is no country, city, autonomous system or
organization but there are other details, only the note is created.

### Mapping

| IPWho.org field | OpenCTI |
|---|---|
| `geoLocation.countryCode` | Country, named after its ISO 3166 name, with the alpha-2 code as alias. IP `located-at` Country. A code that is not ISO 3166 falls back to `geoLocation.country` |
| `geoLocation.city` | City, identified by its name, with no coordinates. IP `located-at` City, City `located-at` Country |
| `connection.asn_number`, `connection.asn_org` | Autonomous System (number and name). IP `belongs-to` Autonomous System |
| `connection.org`, else `connection.isp` | Organization. IP `related-to` Organization |
| `geoLocation.region`, `postal_Code`, `latitude` and `longitude`, `accuracy_radius` (km), `connection.isp`, `connection.org` | Note attached to the IP (`IPWHO_CREATE_NOTE`). The coordinates and the accuracy radius are an estimate for this IP address, so they are kept in the note only |

All the objects are created by the `IPWho.org` organization. The `IPWHO_TLP_LEVEL` marking (default `clear`) is applied
to the relationships and the note only, and when the enriched IP address has a stricter TLP (`TLP:GREEN` for example),
that stricter level is used instead, because the note repeats the address. Countries, cities, autonomous systems and organizations are shared entities, so
the connector never marks them. The enriched IP is not modified: the relationships and the note point to it.

All the ids are deterministic, so enriching the same address again with the same data updates the same objects. The id
of the note comes from its content: if the details change, a new note is added and the old one stays. As for every
OpenCTI connector, a city is identified by its name only, so two cities with the same name in different countries share
one entity.

An IP location is an estimate. The note gives the accuracy radius when the API returns it.

### What the connector does not do

The connector never reads the `security` object or `connection_type` of the API response. It creates no label and no
score, and it does not tell whether an address is a VPN, a proxy, a data center or a threat.

## Debugging

To see more logs, set `CONNECTOR_LOG_LEVEL` to `debug`.

An invalid API key, an exhausted quota or a network error puts the work in error. The message holds the HTTP status, or
the type of the exception for a network error.

## Additional information

- API documentation: https://www.ipwho.org/docs
- Pricing and plans: https://www.ipwho.org/pricing
