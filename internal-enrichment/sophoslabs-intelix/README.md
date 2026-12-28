# OpenCTI SophosLabs Intelix Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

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
  - [Enrichment Mapping](#enrichment-mapping)
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

[SophosLabs Intelix](https://api.labs.sophos.com/doc/index.html) provides threat intelligence lookup services for URLs, IP addresses, domains, and file hashes. This connector enriches OpenCTI observables with threat analysis data from SophosLabs.

Key features:
- URL reputation lookup
- IP address reputation lookup
- Domain reputation lookup
- File hash (SHA256) analysis
- Generous free tier available

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- SophosLabs Intelix API credentials (Client ID and Client Secret)
- Network access to SophosLabs Intelix API

### Registration

Register for API credentials in the AWS Marketplace. Instructions can be found in the [SophosLabs Intelix documentation](https://api.labs.sophos.com/doc/index.html#registration-howto).

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding these variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
services:
  connector-sophoslabs-intelix:
    image: opencti/connector-sophoslabs-intelix:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - INTELIX_CLIENT_ID=ChangeMe
      - INTELIX_CLIENT_SECRET=ChangeMe
      # - INTELIX_REGION_URI=https://us.api.labs.sophos.com # Optional, default: 'https://us.api.labs.sophos.com'
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `config.yml.sample` to `config.yml` and configure
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run the connector

---

## Usage

The connector enriches observables by:
1. Sending lookup requests to SophosLabs Intelix
2. Processing reputation and analysis results
3. Adding threat context to observables

Trigger enrichment:
- Automatically if `CONNECTOR_AUTO=true` (disabled by default)
- Manually via the OpenCTI UI
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Observable] --> B[SophosLabs Connector]
    B --> C{Intelix API}
    C --> D[URL Lookup]
    C --> E[IP Lookup]
    C --> F[Domain Lookup]
    C --> G[File Lookup]
    D --> H[Reputation Data]
    E --> H
    F --> H
    G --> H
    H --> I[OpenCTI]
```

### Enrichment Mapping

| Observable Type | API Endpoint | Description |
|-----------------|--------------|-------------|
| URL | URL Lookup | URL reputation and threat analysis |
| IPv4-Addr | IP Lookup | IP address reputation |
| Domain | Domain Lookup | Domain reputation |
| File/Artifact | File Lookup | File hash analysis (SHA256) |

### Generated STIX Objects

| Object Type | Description |
|-------------|-------------|
| Labels | Threat classification labels |
| External Reference | Link to SophosLabs analysis |
| Observable Update | Score and description updates |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- API request/response details
- Enrichment processing steps
- Authentication details

---

## Additional Information

- [SophosLabs Intelix](https://api.labs.sophos.com/doc/index.html)
- [Registration Instructions](https://api.labs.sophos.com/doc/index.html#registration-howto)

### Regional Endpoints

| Region | URI |
|--------|-----|
| US | https://us.api.labs.sophos.com |
| EU | https://eu.api.labs.sophos.com |
| AP | https://ap.api.labs.sophos.com |

### Free Tier

SophosLabs Intelix has a generous free tier for data lookup, making it suitable for automatic enrichment. The connector has auto-lookup enabled by default.
