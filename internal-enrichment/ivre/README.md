# OpenCTI IVRE Connector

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
  - [Data Sources](#data-sources)
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

[IVRE](https://ivre.rocks) is an open-source network reconnaissance framework that makes it easy to build self-hosted, fully controlled alternatives to services such as Shodan, ZoomEye, Censys (wide network scans), GreyNoise (scanners monitoring), and PassiveDNS.

This connector enriches network observables using data from your IVRE instance, creating relationships and adding contextual information from:
- Network scan results (Nmap)
- Passive DNS data
- MaxMind geolocation data

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- Access to an IVRE instance (database or web API)
- Network access to IVRE data sources

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

Only `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` are mandatory; every other option has a default (see `docker-compose.yml` and `src/config.yml.sample`).

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding these variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

> **Note:** `IVRE_MAX_TLP` is deprecated: use `CONNECTOR_MAX_TLP` (default: `amber`) instead. The legacy variable is still migrated automatically.

When the `IVRE_DB_URL*` options are not set, the database URLs of the IVRE configuration (e.g. `/etc/ivre.conf`) are used, if any.

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-ivre:
    image: opencti/connector-ivre:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      # - CONNECTOR_AUTO=false # optional (default: false)
      # - CONNECTOR_MAX_TLP=amber # optional (default: 'amber')
      # - IVRE_DB_URL=mongodb://host/ivre # optional (default: DB of the IVRE configuration)
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `src/config.yml.sample` to `src/config.yml` and configure
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run from the `src` directory: `python main.py`

---

## Usage

The connector enriches network observables by:
1. Querying IVRE data sources for matching records
2. Creating relationships between observables
3. Adding new observables discovered in IVRE data

Trigger enrichment:
- Manually via the OpenCTI UI
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Observable] --> B[IVRE Connector]
    B --> C{Data Sources}
    C -->|Scans| D[Nmap Results]
    C -->|Passive| E[Passive DNS]
    C -->|Data| F[MaxMind GeoIP]
    D --> G[Related IPs/Domains]
    D --> H[Services/Ports]
    E --> I[DNS Records]
    F --> J[Geolocation]
    G --> K[STIX Bundle]
    H --> K
    I --> K
    J --> K
    K --> L[OpenCTI]
```

### Data Sources

| Source | Purpose | Observable Types |
|--------|---------|------------------|
| Scans (Nmap) | Network scan results | IP addresses, domains, services |
| Passive | Passive DNS data | Domain resolutions, DNS records |
| Data (MaxMind) | Geolocation data | IP to country/city mapping |

### Generated STIX Objects

| Object Type | Description |
|-------------|-------------|
| IPv4-Addr | IP addresses from scans and DNS resolution |
| IPv6-Addr | IPv6 addresses from scans and DNS resolution |
| Domain-Name | Domains from passive DNS |
| MAC-Addr | MAC addresses from network scans |
| X509-Certificate | SSL/TLS certificates from scans |
| Autonomous System | ASN information |
| Location | Geolocation from MaxMind |
| Relationship | Various relationships between entities |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- Database queries
- Data source results
- STIX object creation

Common issues:
- **Database connection**: Verify IVRE database URLs
- **Empty results**: Ensure IVRE has data for the queried observables
- **TLP Restrictions**: Check entity TLP against `CONNECTOR_MAX_TLP`

---

## Additional Information

- [IVRE Website](https://ivre.rocks/)
- [IVRE Documentation](https://doc.ivre.rocks/)
- [IVRE GitHub Repository](https://github.com/ivre/ivre)
- [IVRE Use Cases](https://doc.ivre.rocks/en/latest/usage/use-cases.html)

### Example Visualizations

The connector creates relationships between observables, enabling rich investigation graphs:

- IP addresses linked to domains via DNS resolution
- Certificates linked to IP addresses via SSL/TLS scans
- Geolocation data for IP addresses
- Service information from network scans
