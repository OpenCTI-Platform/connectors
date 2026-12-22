# OpenCTI Internal Enrichment Connector - Rogue22

Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
- [Debugging](#debugging)
- [Additional information](#additional-information)

## Introduction

[Rogue22](https://rogue22.com) publishes live lists of the addresses attacking SSH, built from its own network of
honeypot sensors and real servers. This connector enriches the IPv4 and IPv6 addresses in OpenCTI with what Rogue22
knows about them. Where a plain blocklist only says "listed", Rogue22 tells an analyst how sure it is, how much it
saw, from where, since when, and whether the public lists agree.

> **Licence of the service:** Rogue22 is a commercial service, **free for now**: a free API key currently includes
> 1,000 lookups a day. The connector itself is open source (Apache 2.0).

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- A Rogue22 API key. Create one on <https://rogue22.com/account> after signing in. Each lookup spends one of the
  key's daily credits (the free plan has 1,000 a day; see <https://rogue22.com/docs>), and the key's plan decides how
  much history and detail the API returns.

## Configuration variables

The options specific to this connector (the `opencti` and `connector` options are the standard ones):

| Variable | Default | Description |
|---|---|---|
| `ROGUE22_API_KEY` | required | Rogue22 API key. |
| `ROGUE22_API_BASE_URL` | `https://api.rogue22.net/v1` | Rogue22 API base URL. |
| `ROGUE22_INDICATOR_TTL_HOURS` | `48` | Hours the indicator is valid (1 to 720). |
| `ROGUE22_CREATE_AUTONOMOUS_SYSTEM` | `true` | Create the autonomous system of the address. |
| `ROGUE22_CREATE_COUNTRY` | `true` | Create the country of the address. |
| `ROGUE22_CREATE_ATTACK_PATTERN` | `true` | Link the indicator to MITRE T1110 Brute Force. |
| `ROGUE22_CREATE_NOTE` | `true` | Add a note with the evidence. |
| `CONNECTOR_SCOPE` | `IPv4-Addr,IPv6-Addr` | Entity types the connector enriches. |
| `CONNECTOR_MAX_TLP` | `amber+strict` | Highest TLP of the entities to enrich. |
| `CONNECTOR_AUTO` | `false` | Enrich automatically (off by default: each lookup spends a daily credit). |

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

## Deployment

### Docker Deployment

Before building the Docker container, set the version of `pycti` in `src/requirements.txt` equal to the version of
your OpenCTI platform. The `connectors-sdk` pins its own `pycti` version, so also pick a `connectors-sdk` revision
(branch or tag) that matches that platform version in the same file; the defaults (`pycti` 7.261215.0 with the SDK on
`master`) go together. The image runs as an unprivileged user.

Build a Docker image using the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-rogue22:latest
```

Make sure to replace the environment variables in `docker-compose.yml` with the appropriate configurations for your
environment (at least `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and `ROGUE22_API_KEY`). Then, start the docker
container with the provided `docker-compose.yml`:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`, then:

```shell
pip3 install -r src/requirements.txt
cd src
python3 main.py
```

## Usage

The connector enriches an IPv4 or IPv6 address on demand (the enrichment button on the observable, or a playbook).
Automatic enrichment is off by default (`CONNECTOR_AUTO=false`): the Rogue22 API has a daily request limit per plan,
so enriching every address automatically can use it up quickly.

## Behavior

For an address that Rogue22 has seen attacking SSH, the connector adds, all marked **TLP:AMBER+STRICT** (Rogue22's
data is for the customer's own organisation):

| What | How |
|---|---|
| Score and label | The address gets Rogue22's confidence (0-100) as its score and the label `ssh-bruteforce`. |
| Indicator | An `Indicator` with the STIX pattern for the address, `based-on` the address, valid from the first sighting. |
| Sighting | A `Sighting` of the indicator by the organisation Rogue22: count of login attempts, first and last seen. |
| Network | The autonomous system (number and operator) with a `belongs-to` relationship. |
| Country | The country with a `located-at` relationship. |
| ATT&CK | The technique T1110 Brute Force, linked from the indicator with `indicates`. |
| Note | The evidence in plain text: attempts, attempts after discounting known users, independent sensors, first and last seen, days active, public lists that also carry the address, and the regions of the sensors. |

An address Rogue22 has not seen is left untouched (no objects are created).

Attacker-supplied text (the usernames tried by attackers) is deliberately never copied into OpenCTI.

```mermaid
flowchart LR
    A[IPv4/IPv6 observable] -->|enrichment| B[Rogue22 API<br/>GET /v1/ip/&#123;ip&#125;]
    B --> C[Score + label on the address]
    B --> D[Indicator + Sighting]
    B --> E[AS, Country, T1110]
    B --> F[Note]
```

Each option of the form `ROGUE22_CREATE_*` turns one group of objects off.

The OpenCTI decay rules can replace the indicator's `valid_until`; `ROGUE22_INDICATOR_TTL_HOURS` is the value the
connector proposes.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. The connector never logs the API key. A `403` from the API means the key is not valid
for the request; a `429` means the daily limit of the key was reached (it resets at 00:00 UTC).

## Additional information

- Rogue22 API documentation: <https://rogue22.com/docs>
- Network and country information comes from DB-IP Lite (<https://db-ip.com>, CC BY 4.0).
- Rogue22 also publishes STIX 2.1 bundles for paid plans; see the API documentation.
- Support: support@rogue22.com
