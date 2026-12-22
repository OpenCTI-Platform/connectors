# OpenCTI LastInfoSec Connector

| Status | Date | Comment |
|--------|------|---------|
| Partner | -    | -       |

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration](#configuration)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Data Flow](#data-flow)
  - [API Endpoints](#api-endpoints)
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

LastInfoSec (now part of Gatewatcher) provides a Threat Feed that makes it easier to detect threats within information systems. The feed contains enriched compromised evidence to reduce the time of threat analysis once detected.

This connector enriches files, domains, hostnames, and URLs using the LastInfoSec STIX 2.1 API, providing threat intelligence data in a standardized format.

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- LastInfoSec API key ([Contact LastInfoSec](https://info.gatewatcher.com/en/lp/opencti))
- Network access to LastInfoSec API

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml.sample` are the same as for any other connector.
For more information regarding these variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

> **Note:** `CONFIG_LIS_APIKEY_CTI` is deprecated. Use `LASTINFOSEC_API_KEY_CTI` instead.

> **Note:** `opencti.proxy_http` / `opencti.proxy_https` in `config.yml` are deprecated. Use `proxy.http` / `proxy.https` instead; both are still accepted, and the new ones take precedence. The environment variables `PROXY_HTTP` and `PROXY_HTTPS` are unchanged.

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-lastinfosec-enrichment:
    image: opencti/connector-lastinfosec-enrichment:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - LASTINFOSEC_API_KEY_CTI=ChangeMe
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `src/config.yml.sample` to `src/config.yml` and configure
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run the connector

---

## Usage

The connector enriches observables by:
1. Querying the LastInfoSec API for threat intelligence
2. Importing STIX 2.1 bundles from the response
3. Creating relationships between entities

Trigger enrichment:
- Manually via the OpenCTI UI
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[File/Domain/URL] --> B[LastInfoSec Connector]
    B --> C{LastInfoSec API}
    C --> D[STIX 2.1 Bundle]
    D --> E[OpenCTI Import]
```

### API Endpoints

| API Endpoint | Observable Type | Description |
|--------------|-----------------|-------------|
| `/v2/stix21/search_hash/{hash}` | StixFile | Search by file hash |
| `/v2/stix21/search_host/{host}` | Domain-Name, Hostname, Url | Search by host |

### Generated STIX Objects

The connector imports STIX 2.1 bundles from LastInfoSec, which may include:

| Object Type | Description |
|-------------|-------------|
| Indicator | Threat indicators |
| Malware | Malware information |
| Threat Actor | Associated threat actors |
| Attack Pattern | TTPs |
| Relationship | Links between entities |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- API requests and responses
- STIX bundle processing

---

## Additional Information

- LastInfoSec has been acquired by Gatewatcher
- [Gatewatcher LastInfoSec](https://www.gatewatcher.com/en/our-solutions/lastinfosec/)
- [Get API Key](https://info.gatewatcher.com/en/lp/opencti)
