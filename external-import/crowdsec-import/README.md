# OpenCTI CrowdSec External Import Connector

| Status | Date | Comment |
|--------|------|---------|
| Partner Verified | -    | -       |

The CrowdSec External Import Connector imports IP address threat intelligence from CrowdSec's Cyber Threat Intelligence (CTI) API into OpenCTI. It enriches IP observables with comprehensive threat data including reputation scores, attack patterns, MITRE techniques, vulnerabilities (CVEs), and behavioral analysis.

## Table of Contents

- [OpenCTI CrowdSec External Import Connector](#opencti-crowdsec-external-import-connector)
  - [Table of Contents](#table-of-contents)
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

CrowdSec is a collaborative security engine that leverages crowd intelligence to detect and block malicious IPs. The CrowdSec CTI API provides access to a comprehensive database of malicious IP addresses observed attacking infrastructure across their global network.

This connector retrieves IP addresses using configurable Lucene queries from the CrowdSec CTI `smoke/search` endpoint and creates enriched observables with:

- **Reputation classifications**: malicious, suspicious, known, or safe
- **Attack behaviors**: SSH bruteforce, HTTP probing, etc.
- **MITRE ATT&CK techniques**: mapped attack patterns and tactics
- **CVE associations**: related vulnerabilities
- **Geolocation data**: origin and targeted countries
- **Temporal information**: first/last seen timestamps

## Installation

### Requirements

- OpenCTI Platform >= 5.3.7
- CrowdSec CTI API key - [Get your API key](https://docs.crowdsec.net/docs/next/cti_api/getting_started/#getting-an-api-key)

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Before building the Docker container, ensure you have set the version of `pycti` in `requirements.txt` to match the version of OpenCTI you are running (e.g., `pycti==5.12.20`).

Build the Docker image:

```bash
docker build -t opencti/connector-crowdsec-import:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-crowdsec-import:
    image: opencti/connector-crowdsec-import:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=CrowdSec Import
      - CONNECTOR_SCOPE=crowdsec
      - CONNECTOR_LOG_LEVEL=info
      - CONNECTOR_UPDATE_EXISTING_DATA=false
      - CROWDSEC_KEY=ChangeMe
      - CROWDSEC_IMPORT_QUERY=behaviors.label:"SSH Bruteforce"
      - CROWDSEC_IMPORT_QUERY_SINCE=24
      - CROWDSEC_ENRICHMENT_THRESHOLD_PER_IMPORT=2000
      - CROWDSEC_TLP_LEVEL=amber
      - CROWDSEC_INDICATOR_CREATE_FROM=malicious,suspicious,known
      - CROWDSEC_CREATE_NOTE=true
      - CROWDSEC_CREATE_SIGHTING=true
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `config.yml` based on `config.yml.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 main.py
```

## Usage

The connector runs automatically at a regular interval specified in your configuration via `duration_period`. To force an immediate run:

**Data Management → Ingestion → Connectors**

Find the connector and click the refresh button to reset the connector's state and trigger a new data fetch.

## Behavior

The connector queries CrowdSec CTI API using the configured Lucene query and creates enriched IP observables in OpenCTI.

### Data Flow

```mermaid
graph LR
    subgraph CrowdSec CTI
        direction TB
        API[smoke/search API]
        IPData[IP Intelligence]
    end

    subgraph OpenCTI
        direction LR
        Identity[Identity - CrowdSec]
        Observable[IPv4/IPv6 Observable]
        Indicator[Indicator]
        AttackPattern[Attack Pattern]
        Vulnerability[Vulnerability]
        Location[Location]
        Sighting[Sighting]
        Note[Note]
    end

    API --> IPData
    IPData --> Observable
    Observable --> Indicator
    IPData --> AttackPattern
    IPData --> Vulnerability
    IPData --> Location
    Observable --> Sighting
    Observable --> Note
    Indicator -- based-on --> Observable
    Indicator -- indicates --> AttackPattern
```

### Entity Mapping

| CrowdSec Data        | OpenCTI Entity      | Description                                      |
|----------------------|---------------------|--------------------------------------------------|
| IP Address           | IPv4-Addr/IPv6-Addr | IP address observable with enrichment data       |
| Reputation           | Indicator           | Created based on reputation type (configurable)  |
| Reputation           | Label               | Color-coded reputation label                     |
| Behaviors            | Label               | Attack behavior labels                           |
| Scenarios            | Label               | Scenario name/label                              |
| MITRE Techniques     | Attack Pattern      | MITRE ATT&CK technique mapping                   |
| CVEs                 | Vulnerability       | Associated CVE vulnerabilities                   |
| CVEs                 | Label               | CVE-based labels                                 |
| Country              | Location            | Geolocation information                          |
| Sighting Info        | Sighting            | Temporal observation data                        |
| Enrichment Details   | Note                | Detailed enrichment information                  |

### Processing Details

For each imported IP address, the connector creates:

1. **Observable**: IPv4-Addr or IPv6-Addr with basic IP information
2. **Labels**: Configurable color-coded labels for reputation, scenarios, CVEs, and MITRE techniques
3. **External References**: Links to CrowdSec CTI and related threat intelligence sources
4. **Indicators**: Generated based on reputation (configurable which reputation types)
5. **Attack Patterns**: Created from MITRE ATT&CK techniques with relationships to indicators
6. **Vulnerabilities**: Generated from associated CVE information
7. **Locations**: Country-based locations for geolocation context
8. **Sightings**: Temporal information about when the IP was observed
9. **Notes**: Detailed enrichment information including confidence levels and behavioral analysis

### Lucene Query Examples

Configure `CROWDSEC_IMPORT_QUERY` with Lucene syntax:

| Query | Description |
|-------|-------------|
| `behaviors.label:"SSH Bruteforce"` | SSH brute force attacks |
| `behaviors.label:"HTTP Admin Interface Probing"` | HTTP admin probing |
| `behaviors.label:("SSH Bruteforce" OR "HTTP Probing")` | Multiple attack types |
| `reputation:("malicious" OR "suspicious")` | Filter by reputation |
| `behaviors.label:"SSH Bruteforce" AND reputation:"malicious"` | Combined filters |

See [CrowdSec query documentation](https://docs.crowdsec.net/u/cti_api/search_queries/) for complete syntax reference.

### Import Performance

Import performance varies based on server specifications and enrichment configuration:

| IPs Imported | Approximate Time (8-core, 32GB RAM) |
|--------------|-------------------------------------|
| 2,000 IPs    | ~1.5 hours                          |
| 10,000 IPs   | ~8.5 hours                          |
| 50,000 IPs   | ~3.5 days                           |

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log levels available:
- `debug`: Detailed debugging information including API calls and data processing
- `info`: General operational information (default)
- `warn`: Warning messages for potential issues
- `error`: Error messages only

### Common Issues

| Issue | Solution |
|-------|----------|
| Authentication Errors | Verify `CROWDSEC_KEY` is valid and has appropriate permissions |
| Import Failures | Review Lucene query syntax in `CROWDSEC_IMPORT_QUERY` |
| Performance Issues | Reduce `CROWDSEC_ENRICHMENT_THRESHOLD_PER_IMPORT` or disable unnecessary enrichment features |
| TLP Level Conflicts | Ensure `CROWDSEC_MAX_TLP` matches your organization's classification scheme |

## Additional information

- **API Integration**: Uses CrowdSec CTI API `smoke/search` endpoint - [API Documentation](https://crowdsecurity.github.io/cti-api/#/Freemium/get_smoke_search)
- **STIX 2.1 Compliance**: All created objects follow STIX 2.1 specifications
- **Related Connectors**: Consider pairing with **CrowdSec Internal Enrichment Connector** for enriching existing observables
- **API Key**: Get your API key at [CrowdSec Getting Started](https://docs.crowdsec.net/docs/next/cti_api/getting_started/#getting-an-api-key)
