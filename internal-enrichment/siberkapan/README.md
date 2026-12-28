# OpenCTI SiberKapan Connector

Table of Contents

- [OpenCTI SiberKapan Connector](#opencti-siberkapan-connector)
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

[SiberKapan](https://siberkapan.org) is a threat intelligence platform based in Turkey.

- Its **IP reputation** data comes only from its own sensors: honeypots, Fail2ban, nginx and web sensors.
- Its **domain** data comes from its own phishing detection (Certificate Transparency monitoring, mostly brands
  operating in Turkey) and from the public USOM list of the Turkish national CERT.

This connector enriches `IPv4-Addr`, `Domain-Name`, `Hostname` and `Url` observables with the public SiberKapan API.
The API needs no API key and no registration.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.13
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk) library matching your OpenCTI version

## Configuration variables

The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other
connector. For more information, please refer to
[OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/).

The connector sets these defaults for the common `connector` options:

| Parameter       | config.yml | Docker environment variable | Default                              | Description                                                     |
|-----------------|------------|-----------------------------|--------------------------------------|-----------------------------------------------------------------|
| Connector name  | `name`     | `CONNECTOR_NAME`            | `SiberKapan`                         | Name of the connector.                                          |
| Connector scope | `scope`    | `CONNECTOR_SCOPE`           | `IPv4-Addr,Domain-Name,Hostname,Url` | Entity types to enrich.                                         |
| Max TLP         | `max_tlp`  | `CONNECTOR_MAX_TLP`         | `green`                              | Entities marked with a higher TLP are never sent to SiberKapan. |
| Auto enrichment | `auto`     | `CONNECTOR_AUTO`            | `false`                              | Enrich new entities automatically.                              |

Options specific to this connector:

| Parameter                | config.yml                 | Docker environment variable           | Default                  | Description                                                                                     |
|--------------------------|----------------------------|---------------------------------------|--------------------------|-------------------------------------------------------------------------------------------------|
| API base URL             | `api_base_url`             | `SIBERKAPAN_API_BASE_URL`             | `https://siberkapan.org` | SiberKapan API base URL.                                                                        |
| Create autonomous system | `create_autonomous_system` | `SIBERKAPAN_CREATE_AUTONOMOUS_SYSTEM` | `true`                   | Create the autonomous system of a listed IP address, with a `belongs-to` relationship.          |
| Create parent domain     | `create_parent_domain`     | `SIBERKAPAN_CREATE_PARENT_DOMAIN`     | `true`                   | Create the listed parent domain of a domain, hostname or URL, with a `related-to` relationship. |

## Deployment

### Docker Deployment

Build a Docker image using the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-siberkapan:latest
```

Make sure to replace the environment variables in `docker-compose.yml` with the appropriate configuration for your
environment. Then, start the docker container with the provided `docker-compose.yml`:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample` and replace the configuration variables
(especially the "**ChangeMe**" variables) with the appropriate configuration for your environment.

Install the required Python dependencies (preferably in a virtual environment):

```shell
pip3 install -r src/requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

After installation, the connector requires no further action. It enriches the entities of its scope when an
analyst asks for an enrichment in OpenCTI, or automatically when `CONNECTOR_AUTO` is `true`. You can also use it in
playbooks.

## Behavior

The connector creates its objects with the `SiberKapan` organization as author and the `TLP:CLEAR` marking, as
SiberKapan data is public.

### IPv4 addresses

The connector calls `GET /api/v1/ip/{ip}`. When the IP address is listed, the connector:

- sets the score of the IP address to the SiberKapan threat score (0-100);
- adds the observed attack types and the background noise class (`noise-mass-scanning`, `noise-focused` or
  `noise-opportunistic`)
  as labels;
- adds an external reference to the IP page on siberkapan.org;
- creates the autonomous system of the IP address with a `belongs-to` relationship, unless
  `create_autonomous_system` is `false`.

An IP address that is not listed (HTTP 404) is left unchanged.

### Domain names, hostnames and URLs

The connector calls `GET /api/v1/domain?q={value}`. For a URL, the connector extracts the hostname locally and sends
only the hostname, never the full URL, so credentials, query strings and paths are not shared. A SiberKapan
record can match the queried host **exactly**, or one of its **parent domains**: `login.example.test` matches a record
for `example.test` as a parent domain match.

- **Exact match:** the connector enriches the entity itself. Its score is derived from the record criticality level,
  which goes from 1 to 10 (level x 10, so level 7 gives 70). Its labels are the record category (such as `phishing` or
  `financial-phishing`) and origin (`siberkapan-detection` or `usom`).
- **Parent domain match:** the connector creates the listed parent domain, with the same score and labels, and a
  `related-to` relationship from the enriched entity, unless `create_parent_domain` is `false`. The enriched entity
  itself is not changed.

SiberKapan has no per-domain page, so domain matches get no external reference.

An entity that is not listed is left unchanged. Not being listed does not mean that an entity is safe.

### Rate limits

The public API is rate limited per client IP (about 60 lookups per minute, with a short burst). The SDK client
retries automatically on HTTP 429.

## Debugging

Set `CONNECTOR_LOG_LEVEL` to `debug` to see the details of each enrichment in the connector logs.

## Additional information

SiberKapan is also available as a MISP default feed and as a misp-modules expansion module.
