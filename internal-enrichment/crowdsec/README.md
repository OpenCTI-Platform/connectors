# OpenCTI CrowdSec Connector

| Status | Date | Comment |
|--------|------|---------|
| Partner Verified | -    | -       |

The CrowdSec connector enriches IPv4 and IPv6 address observables with threat intelligence from CrowdSec's Cyber Threat Intelligence (CTI) API, providing reputation scores, attack behaviors, MITRE ATT&CK mappings, CVEs, and targeted country information.

## Table of Contents

- [OpenCTI CrowdSec Connector](#opencti-crowdsec-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenCTI environment variables](#opencti-environment-variables)
    - [Base connector environment variables](#base-connector-environment-variables)
    - [Connector extra parameters environment variables](#connector-extra-parameters-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

CrowdSec is an open-source and collaborative security platform that leverages crowd-sourced threat intelligence to protect systems and networks. The CrowdSec CTI API provides comprehensive threat intelligence data about IP addresses, including reputation scoring, attack behaviors, MITRE ATT&CK technique mappings, associated CVEs, and geographical targeting information.

This connector integrates CrowdSec CTI with OpenCTI to:
- Enrich IP observables with reputation scores (malicious, suspicious, known, safe)
- Create MITRE ATT&CK technique mappings
- Generate vulnerability entities from CVEs
- Add targeted country information with sighting relationships
- Create indicators with STIX patterns for malicious/suspicious IPs
- Apply customizable labels for various threat attributes

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- CrowdSec CTI API key (available from [CrowdSec Console](https://app.crowdsec.net))

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

`CROWDSEC_MAX_TLP` is deprecated: use `CONNECTOR_MAX_TLP` instead. `CONNECTOR_TYPE` no longer needs to be set.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-crowdsec:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-crowdsec:
    image: opencti/connector-crowdsec:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe_UUID4
      - CONNECTOR_NAME=CrowdSec
      - CONNECTOR_SCOPE=IPv4-Addr,IPv6-Addr
      - CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_AUTO=true
      - CONNECTOR_MAX_TLP=TLP:AMBER
      - CONNECTOR_UPDATE_EXISTING_DATA=false
      - CROWDSEC_KEY=ChangeMe
      - CROWDSEC_API_VERSION=v2
      - CROWDSEC_LABELS_SCENARIO_NAME=true
      - CROWDSEC_LABELS_CVE=true
      - CROWDSEC_LABELS_MITRE=true
      - CROWDSEC_LABELS_REPUTATION=true
      - CROWDSEC_INDICATOR_CREATE_FROM=malicious,suspicious,known
      - CROWDSEC_ATTACK_PATTERN_CREATE_FROM_MITRE=true
      - CROWDSEC_CREATE_NOTE=true
      - CROWDSEC_CREATE_SIGHTING=true
      - CROWDSEC_CREATE_TARGETED_COUNTRIES_SIGHTINGS=true
      - CROWDSEC_VULNERABILITY_CREATE_FROM_CVE=true
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Copy and configure `config.yml` from the provided `config.yml.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 main.py
```

## Usage

The connector enriches IPv4 and IPv6 address observables with CrowdSec CTI data.

**Observations → Observables**

Select an IPv4-Addr or IPv6-Addr observable, then click the enrichment button and choose CrowdSec.

## Behavior

The connector queries the CrowdSec CTI API and creates comprehensive threat intelligence around the IP address.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI Input
        IP[IPv4-Addr / IPv6-Addr]
    end

    subgraph CrowdSec CTI API
        CTI[CTI v2 API]
    end

    subgraph OpenCTI Output
        Labels[Labels]
        ExtRef[External Reference]
        Indicator[Indicator]
        AttackPattern[Attack Pattern]
        Vulnerability[Vulnerability]
        Country[Country Location]
        Sighting[Sighting]
        Note[Enrichment Note]
    end

    IP --> CTI
    CTI --> Labels
    CTI --> ExtRef
    CTI --> Indicator
    CTI --> AttackPattern
    CTI --> Vulnerability
    CTI --> Country
    CTI --> Sighting
    CTI --> Note
```

### Enrichment Mapping

| CrowdSec CTI Data        | OpenCTI Entity           | Description                                              |
|--------------------------|--------------------------|----------------------------------------------------------|
| reputation               | Label                    | IP reputation (malicious, suspicious, known, safe)       |
| reputation               | Indicator                | STIX pattern indicator for matching reputations          |
| behaviors                | Labels                   | Attack behavior names                                    |
| attack_details           | Labels                   | Scenario names and labels                                |
| mitre_techniques         | Attack Pattern           | MITRE ATT&CK technique entities                          |
| mitre_techniques         | Labels                   | MITRE technique IDs as labels                            |
| cves                     | Vulnerability            | CVE vulnerability entities                               |
| cves                     | Labels                   | CVE identifiers as labels                                |
| target_countries         | Country (Location)       | Countries targeted by this IP                            |
| target_countries         | Sighting                 | Sightings to targeted countries with count               |
| history.first_seen       | Sighting                 | First seen timestamp                                     |
| history.last_seen        | Sighting                 | Last seen timestamp                                      |
| references               | External Reference       | Blocklist and reference URLs                             |
| CTI URL                  | External Reference       | Link to CrowdSec CTI page for the IP                     |

### Reputation Scoring

| Reputation   | Confidence Mapping | Description                                    |
|--------------|-------------------|------------------------------------------------|
| malicious    | high → 90         | Known malicious IP with high confidence        |
| suspicious   | medium → 60       | Suspicious activity detected                   |
| known        | low → 30          | IP known to CrowdSec network                   |
| safe         | 0                 | IP deemed safe                                 |

### Generated STIX Objects

| STIX Object Type | Condition                           | Description                                              |
|------------------|-------------------------------------|----------------------------------------------------------|
| External Reference | Always                            | Link to CrowdSec CTI and blocklist references            |
| Labels           | Based on configuration              | Scenario, CVE, MITRE, behavior, reputation labels        |
| Indicator        | When reputation in configured list  | STIX pattern for the IP address                          |
| Attack Pattern   | When MITRE techniques present       | MITRE ATT&CK technique entities                          |
| Vulnerability    | When CVEs present                   | CVE vulnerability entities                               |
| Country          | When target countries present       | Country location entities                                |
| Sighting         | When enabled                        | Sighting from CrowdSec organization                      |
| Note             | When enabled                        | Summary note with all enrichment data                    |

### Relationships Created

| Relationship Type | Source              | Target              | Description                                |
|-------------------|---------------------|---------------------|--------------------------------------------|
| `based-on`        | Indicator           | IP Observable       | Indicator based on observable              |
| `indicates`       | Indicator           | Attack Pattern      | Indicator indicates attack technique       |
| `related-to`      | IP Observable       | Attack Pattern      | When no indicator created                  |
| `related-to`      | Vulnerability       | IP Observable       | CVE associated with IP                     |
| `targets`         | Attack Pattern      | Country             | Attack pattern targets country             |
| Sighting          | IP Observable       | CrowdSec Identity   | Sighting relationship                      |
| Sighting          | Indicator           | CrowdSec Identity   | Indicator sighting                         |
| Sighting          | Observable/Indicator| Country             | Country-specific sightings with count      |

### Note Content

When `create_note` is enabled, the Note includes:
- Reputation status
- Confidence level
- First and last seen dates
- Origin country and city
- Behaviors with descriptions
- Most targeted countries with percentages

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- CTI API response data
- Label creation status
- Bundle object details
- Enrichment completion status

## Additional information

- **API Documentation**: [CrowdSec CTI API Documentation](https://docs.crowdsec.net/docs/cti_api/intro)
- **API Quota**: CrowdSec CTI API has rate limits based on subscription tier
- **Enrichment Throttling**: Use `min_delay_between_enrichments` to prevent excessive API calls
- **Organization Identity**: Creates a "CrowdSec" organization identity for attribution
- **External Import Connector**: CrowdSec also offers an external import connector for bulk data import
- **Playbook Support**: This connector supports OpenCTI playbook automation
