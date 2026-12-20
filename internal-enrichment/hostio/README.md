# OpenCTI Host.io Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Data Flow](#data-flow)
  - [Enrichment Mapping](#enrichment-mapping)
  - [Processing Details](#processing-details)
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

Host.io is a comprehensive domain data service that provides detailed information about domains, their DNS records, and associated infrastructure. This connector also integrates with IPinfo for IP address enrichment.

This internal enrichment connector enriches IP addresses and domain names using Host.io's domain data and IPinfo's IP data services, providing:
- DNS record information (A, AAAA, CNAME, MX, NS)
- IP address geolocation
- ASN information
- Company/organization data
- Related domains
- Privacy information (VPN, proxy, hosting, etc.)

---

## Installation

### Requirements

- OpenCTI Platform >= 7.261215.0
- Host.io/IPinfo API token
- Network access to Host.io and IPinfo APIs

---

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

`HOSTIO_TLP_MAX` is deprecated: use `CONNECTOR_MAX_TLP` instead (default: `TLP:WHITE`).

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-hostio:
    image: opencti/connector-hostio:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_MAX_TLP=TLP:AMBER
      - HOSTIO_TOKEN=ChangeMe
      - HOSTIO_LIMIT=5
      - HOSTIO_LABELS=hostio,osint
      - HOSTIO_MARKING_REFS=TLP:WHITE
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `config.yml.sample` to `config.yml` and configure it
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run: `python src/main.py`

---

## Usage

The connector enriches IP addresses and domain names by:
1. Querying Host.io for domain data (DNS, related domains)
2. Querying IPinfo for IP address data (geolocation, ASN, company)
3. Creating STIX objects and relationships

Trigger enrichment:
- Manually via the OpenCTI UI
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[IPv4/IPv6/Domain] --> B[Host.io Connector]
    B --> C{Entity Type}
    C -->|Domain| D[Host.io API]
    C -->|IP| E[IPinfo API]
    D --> F[DNS Records]
    D --> G[Related Domains]
    E --> H[Geolocation]
    E --> I[ASN Data]
    E --> J[Company Info]
    E --> K[Privacy Data]
    F --> L[STIX Bundle]
    G --> L
    H --> L
    I --> L
    J --> L
    K --> L
    L --> M[OpenCTI]
```

### Enrichment Mapping

| Source | OpenCTI Entity | Relationship |
|--------|----------------|--------------|
| DNS A records | IPv4-Addr | `resolves-to` |
| DNS AAAA records | IPv6-Addr | `resolves-to` |
| DNS CNAME records | Domain-Name | `resolves-to` |
| IPinfo ASN | Autonomous System | `belongs-to` |
| IPinfo company | Identity (Organization) | `resolves-to` |
| IPinfo domains | Domain-Name | `resolves-to` |
| IPinfo country | Location (Country) | `located-at` |
| IPinfo city | Location (City) | `located-at` |
| IPinfo hostname | Domain-Name | `resolves-to` |
| IPinfo privacy | Labels | VPN, proxy, hosting flags |

### Processing Details

1. **Domain Enrichment**:
   - Fetches DNS records (A, AAAA, CNAME, MX, NS)
   - Retrieves IP information for resolved addresses
   - Creates relationships between domain and resolved IPs

2. **IP Enrichment**:
   - Fetches geolocation data (country, city, coordinates)
   - Retrieves ASN information
   - Identifies company/organization
   - Checks privacy flags (VPN, proxy, hosting)
   - Finds related domains

### Generated STIX Objects

| Object Type | Description |
|-------------|-------------|
| Autonomous System | Network autonomous systems |
| Domain-Name | Domain name entities and resolved domains |
| IPv4-Addr | IPv4 addresses from DNS resolution |
| IPv6-Addr | IPv6 addresses from DNS resolution |
| Identity (Organization) | Companies associated with domains/IPs |
| Location (Country) | Country-level geolocation |
| Location (City) | City-level geolocation |
| Relationship | Links between entities (resolves-to, belongs-to, located-at) |
| Note | Raw results from Host.io and IPinfo |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see detailed connector operations including:
- API requests and responses
- STIX object creation
- Relationship building

Common issues:
- **API Rate Limits**: Adjust `HOSTIO_LIMIT` based on your subscription
- **Invalid Token**: Verify your Host.io/IPinfo API token
- **TLP Restrictions**: Check that entity TLP does not exceed `CONNECTOR_MAX_TLP`

---

## Additional Information

- [Host.io Documentation](https://host.io/docs)
- [IPinfo Documentation](https://ipinfo.io/developers)
- Users should be aware of API rate limits and ensure proper API keys are configured
