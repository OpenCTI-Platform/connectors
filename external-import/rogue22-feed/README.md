# OpenCTI External Import Connector - Rogue22 Feed

Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Choosing the filters](#choosing-the-filters)
- [Behavior](#behavior)
- [Debugging](#debugging)
- [Additional information](#additional-information)

## Introduction

[Rogue22](https://rogue22.com) publishes live lists of the addresses attacking SSH, built from its own network of
honeypot sensors and real servers. This connector imports the current list into OpenCTI on a schedule, so the
addresses are in the platform before anyone looks them up: alerts, playbooks and detection rules can match against
them straight away.

> **Licence of the service:** Rogue22 is a commercial service, **free for now**: a free API key currently includes
> realtime data. The connector itself is open source (Apache 2.0).

For one address at a time, with the sighting, network, country and MITRE ATT&CK technique, use the companion
[Rogue22 enrichment connector](../../internal-enrichment/rogue22).

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- A Rogue22 API key **with realtime data**. Create one on <https://rogue22.com/account> after signing in. The STIX
  feed the connector reads is a realtime feature (see <https://rogue22.com/docs>); the connector makes one request per
  run, so an hourly schedule uses 24 of the key's daily requests.

## Configuration variables

The options specific to this connector (the `opencti` and `connector` options are the standard ones):

| Variable | Default | Description |
|---|---|---|
| `ROGUE22_FEED_API_KEY` | required | Rogue22 API key with realtime data. |
| `ROGUE22_FEED_API_BASE_URL` | `https://api.rogue22.net/v1` | Rogue22 API base URL. |
| `ROGUE22_FEED_WINDOW_DAYS` | `1` | Days back the list looks (1 to 90). |
| `ROGUE22_FEED_MIN_ATTEMPTS` | `3` | Minimum login attempts for an address to be listed. |
| `ROGUE22_FEED_MIN_SENSORS` | `3` | Minimum independent Rogue22 sensors that saw the address. |
| `ROGUE22_FEED_MIN_CONFIDENCE` | `80` | Minimum Rogue22 confidence (0 to 100). |
| `ROGUE22_FEED_MAX_INDICATORS` | `5000` | Most addresses per run, highest confidence first. |
| `ROGUE22_FEED_INDICATOR_TTL_HOURS` | `48` | Hours each indicator is valid (1 to 720). |
| `ROGUE22_FEED_TLP_LEVEL` | `amber+strict` | TLP marking of everything the connector creates. |
| `CONNECTOR_DURATION_PERIOD` | `PT1H` | Time between two runs (ISO 8601 duration). |
| `CONNECTOR_SCOPE` | `Indicator,IPv4-Addr,IPv6-Addr` | Types of entities the connector imports. |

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
docker build . -t opencti/connector-rogue22-feed:latest
```

Make sure to replace the environment variables in `docker-compose.yml` with the appropriate configurations for your
environment (at least `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and `ROGUE22_FEED_API_KEY`). Then, start the
docker container with the provided `docker-compose.yml`:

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

The connector runs by itself every `CONNECTOR_DURATION_PERIOD` (one hour by default, which matches how often Rogue22
rebuilds the list). There is nothing to trigger.

## Choosing the filters

The defaults give a high-confidence core list. These are the numbers measured on Rogue22's data for one day
(21 December 2026, about 30 sensors); they will move as Rogue22 adds sensors, so treat them as a guide:

| Setting | Addresses per day | Share of all attack attempts |
|---|---|---|
| confidence >= 80, sensors >= 3 (**default**) | about 400 | about 55% |
| confidence >= 88, sensors >= 3 | about 300 | about 53% |
| confidence >= 80, sensors >= 2 | about 800 | about 73% |
| confidence >= 88, sensors >= 5 | about 70 | about 25% |
| no filter (confidence >= 0, sensors >= 1) | about 2,000 | 100% |

- `ROGUE22_FEED_MIN_CONFIDENCE` is the Rogue22 confidence, 0 to 100: 80 means at least 20 login attempts, 88 at least
  100, 95 at least 1,000, and addresses seen by several sensors are lifted.
- `ROGUE22_FEED_MIN_SENSORS` is how many of Rogue22's independent sensors must have seen the address: 3 or more is
  the strongest sign of a real scanner rather than noise aimed at one machine.
- Raise both for a short list you can act on automatically; lower them for wider coverage.
- `ROGUE22_FEED_MAX_INDICATORS` keeps a misconfiguration from flooding the platform: addresses are cut at that number,
  highest confidence first.

## Behavior

For each address that passes the filters the connector creates, all marked **TLP:AMBER+STRICT** by default (Rogue22's
data is for the customer's own organisation):

| What | How |
|---|---|
| Observable | An IPv4 or IPv6 address with Rogue22's confidence as its score and the label `ssh-bruteforce`. |
| Indicator | An `Indicator` with the STIX pattern of the address, valid from the start of the day, for `ROGUE22_FEED_INDICATOR_TTL_HOURS` hours. |
| Relationship | The indicator is `based-on` the observable. |

An indicator has one identity per address, so every run updates the same indicator instead of adding a new one. The
OpenCTI decay rules can replace `valid_until`.

```mermaid
flowchart LR
    A[Rogue22 STIX feed<br/>GET /v1/feed/daily.stix.json] -->|every hour| B[Filters: confidence, sensors, cap]
    B --> C[Observable + score + label]
    B --> D[Indicator]
    C --- D
```

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. The connector never logs the API key. A `403` from the API means the key does not
have realtime data; a `429` means the daily limit of the key was reached (it resets at 00:00 UTC).

## Additional information

- Rogue22 API documentation: <https://rogue22.com/docs>
- Support: support@rogue22.com
