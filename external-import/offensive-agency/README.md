# OpenCTI Offensive Agency Connector

Imports into OpenCTI the IPs and domain names that expose the console of an
offensive AI agent (autonomous penetration testing frameworks driven by a
language model, such as ARTEX, CyberStrikeAI, PentAGI or HexStrike AI), as
tracked by [offensive.agency](https://www.offensive.agency) from
[ONYPHE](https://www.onyphe.io) Internet scanning data.

Table of Contents

- [OpenCTI Offensive Agency Connector](#opencti-offensive-agency-connector)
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

offensive.agency fingerprints the web consoles and APIs of offensive AI agents
in ONYPHE data (`ctiscan` for IPs, `ctiurl` for domain names). It never
connects to the hosts it lists. Each detection is either:

- **confirmed**: two independent fingerprint families (page, favicon,
  certificate...) on the same host, or the ONYPHE "Offensive Agent" device class;
- **probable**: a single fingerprint family.

The data is public and free, through a read-only API that needs no key. Data
by ONYPHE, published by offensive.agency: please credit both.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.13
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk) library matching your OpenCTI version
- Outbound HTTPS access to `www.offensive.agency`

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-offensive-agency:latest
```

Set the environment variables in `docker-compose.yml`, then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample` and
replace the "**ChangeMe**" values.

Install the Python dependencies (preferably in a virtual environment), then
start the connector from the `src` directory:

```shell
pip3 install -r ../requirements.txt
python3 main.py
```

## Usage

The connector runs every `CONNECTOR_DURATION_PERIOD` (12 hours by default:
the source publishes new data once a day).

To force a new import from the start date, go to `Data management` ->
`Ingestion` -> `Connectors`, find the connector and reset its state.

## Behavior

On each run, the connector imports the hosts and domain names observed since
the last imported data day (`OFFENSIVE_AGENCY_IMPORT_START_DATE` on the first
run, the last 7 days by default). Hosts seen again are imported again.

| offensive.agency | OpenCTI |
|---|---|
| Agent | `Tool` with the tool type `ai-offensive-tool`, linked to its page and source code repository |
| Host | `IPv4-Addr` or `IPv6-Addr` observable and its STIX `Indicator`, linked to the agent's tool (`indicates`, `related-to`) |
| Host network | `Autonomous-System` (`belongs-to`) and `Country` (`located-at`) |
| Domain name | `Domain-Name` observable and its STIX `Indicator`, linked to the agent's tool and resolving to its IPs |
| Co-hosted C2 framework, cluster | Labels `c2:<name>` and `cluster:<slug>` |

- **Score**: 100 for a confirmed detection, 50 for a probable one (the highest
  level among the agents of the host or domain name).
- **Validity**: an indicator is valid from the last observation; the first
  observation is kept as its creation date. With indicator decay enabled (the
  OpenCTI default), OpenCTI ignores the `valid_until` sent by a connector and
  computes it from `valid_from` and the score: starting from the first
  observation, possibly weeks ago, would create indicators that are already
  revoked. `OFFENSIVE_AGENCY_INDICATOR_VALIDITY` (30 days after the last
  observation by default, strictly positive) only applies when decay is
  disabled.
  Limit: the decay starts when the indicator is first imported. Importing it
  again with the same score does not restart it, so a host still listed after
  the decay is over (about a month with the default rule) ends up revoked
  although it is still exposed.
- **Detection level**: only confirmed detections are imported by default
  (`OFFENSIVE_AGENCY_MIN_LEVEL=confirmed`). Set it to `probable` to also import
  single-family detections.
- **CDN fronts are never imported as IPs**: their address is shared by many
  unrelated websites. The domain name served through the CDN carries the
  detection instead.
- All the objects are marked `TLP:CLEAR` and created by the `offensive.agency`
  organization.

### What a match means

The agents tracked here are legitimate penetration testing tools as well as
attack tools. A listed IP or domain name runs an exposed agent console: it says
nothing about who runs it or why. Researchers, students, penetration testers
and attackers all appear in this data. A confirmed score of 100 measures the
certainty of the detection, not malicious intent: review it before blocking or
attributing on this data alone. Cloud IPs can change owner quickly: compare
the dates of your own logs with the validity of the indicator.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` to log every page fetched and every skipped
CDN front.

## Additional information

- API documentation: <https://www.offensive.agency/api>
- Method and data sources: <https://www.offensive.agency/about>
