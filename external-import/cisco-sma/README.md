# OpenCTI Cisco SMA Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The Cisco SMA connector imports threat intelligence data from the Cisco Secure Malware Analytics (formerly ThreatGrid) feeds into OpenCTI.

## Table of Contents

- [OpenCTI Cisco SMA Connector](#opencti-cisco-sma-connector)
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

Cisco Secure Malware Analytics (SMA), formerly known as ThreatGrid, is a unified malware analysis and threat intelligence platform. The SMA feeds provide daily threat indicators derived from sandbox analysis of malware samples.

This connector retrieves domain-based IOCs from various categories of malicious activity and imports them as Domain-Name observables and Indicators into OpenCTI.

> **Note**: The connector retrieves only the current day's IOCs on a daily basis. Historical data is not available. Setting the interval to less than 24 hours will only reimport already-retrieved IOCs.

## Installation

### Requirements

- OpenCTI Platform >= 6.2.0
- Cisco SMA API key

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

### Deprecated `config.yml` keys

Legacy `config.yml` files keep working, with a deprecation warning at startup:

| Legacy key (`cisco_sma` section)                                                            | Use instead                                     |
|---------------------------------------------------------------------------------------------|-------------------------------------------------|
| Hyphenated feed flags (`autorun-registry`, `banking-dns`, ..., `stolen-cert-dns`, 16 in all) | Same name with underscores (`autorun_registry`) |
| `marking_definition`                                                                        | `marking`                                       |
| `interval` (hours)                                                                          | `duration_period` in the `connector` section    |

Environment variables are unchanged.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-cisco-sma:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-cisco-sma:
    image: opencti/connector-cisco-sma:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=CISCO_SMA
      - CONNECTOR_SCOPE=cisco-sma
      - CONNECTOR_LOG_LEVEL=info
      - CISCO_SMA_API_KEY=ChangeMe
      - CISCO_SMA_URL=https://panacea.threatgrid.eu/api/v3/feeds/
      - CONNECTOR_DURATION_PERIOD=PT24H
      - CISCO_SMA_IOC_SCORE=50
      - CISCO_SMA_MARKING=TLP:AMBER+STRICT
      # Enable desired feed categories:
      - CISCO_SMA_RANSOMWARE_DNS=true
      - CISCO_SMA_RAT_DNS=true
      - CISCO_SMA_BANKING_DNS=false
      - CISCO_SMA_DGA_DNS=false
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
python3 cisco_sma.py
```

## Usage

The connector runs automatically at the interval defined by `CONNECTOR_DURATION_PERIOD`. To force an immediate run:

**Data Management → Ingestion → Connectors**

Find the connector and click the refresh button to reset the state and trigger a new data fetch.

## Behavior

The connector fetches domain-based IOCs from Cisco SMA feeds and imports them as Domain-Name observables with corresponding Indicators.

### Data Flow

```mermaid
graph LR
    subgraph Cisco SMA
        direction TB
        Feeds[Daily Feed JSON Files]
    end

    subgraph OpenCTI
        direction LR
        Identity[Identity - Cisco SMA]
        Domain[Domain-Name Observable]
        Indicator[Indicator]
        Relationship[Relationship]
    end

    Feeds --> Identity
    Feeds --> Domain
    Domain --> Indicator
    Indicator -- based-on --> Domain
```

### Entity Mapping

| Cisco SMA Data       | OpenCTI Entity      | Description                                      |
|----------------------|---------------------|--------------------------------------------------|
| Domain               | Domain-Name         | Observable with category as label                |
| Domain               | Indicator           | STIX pattern `[domain-name:value = '...']`       |
| Description          | Description         | Threat description from feed                     |
| Category             | Label               | Feed category (e.g., ransomware-dns, rat-dns)    |
| -                    | Relationship        | `based-on` from Indicator to Observable          |

### Processing Details

For each domain in the enabled feeds, the connector creates:

1. **Domain-Name Observable** with:
   - `x_opencti_score`: Configured IOC score (default: 50)
   - `x_opencti_description`: Threat description from feed
   - TLP marking as configured

2. **Indicator** with:
   - Pattern: `[domain-name:value = '<domain>']`
   - Labels: Feed category name
   - `x_opencti_main_observable_type`: "Domain-Name"

3. **Relationship**: `based-on` linking Indicator to Observable

### Available Feed Categories

| Category          | Description                                          | Default |
|-------------------|------------------------------------------------------|---------|
| autorun-registry  | Persistence-related registry modifications           | Off     |
| banking-dns       | Banking trojan C2 communications                     | Off     |
| dga-dns           | Domain Generation Algorithm domains                  | Off     |
| dll-hijacking-dns | DLL sideloading/hijacking related                    | Off     |
| doc-net-com-dns   | Malicious document network activity                  | Off     |
| downloaded-pe-dns | Payload download domains                             | Off     |
| dynamic-dns       | Dynamic DNS abuse                                    | Off     |
| irc-dns           | IRC-based C2 communications                          | Off     |
| modified-hosts-dns| Hosts file modification related                      | Off     |
| parked-dns        | Parked/sinkhole domains                              | Off     |
| public-ip-check-dns| IP discovery services                               | Off     |
| ransomware-dns    | Ransomware C2 infrastructure                         | **On**  |
| rat-dns           | Remote Access Trojan communications                  | **On**  |
| scheduled-tasks   | Scheduled task persistence                           | Off     |
| sinkholed-ip-dns  | Sinkholed domain communications                      | Off     |
| stolen-cert-dns   | Domains from samples with stolen certificates        | Off     |

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- API request URLs
- Feed processing status
- Entity creation details
- Bundle sending status

## Additional information

- **Daily Feeds Only**: Cisco SMA provides feeds for the previous day only. No historical data is available.
- **Recommended Interval**: Set `CONNECTOR_DURATION_PERIOD` to `PT24H`. Shorter intervals will reimport the same data; longer intervals may miss days.
- **Domain Focus**: Currently, only domain indicators are imported. IPs and hashes are available in the feeds but not yet implemented.
- **TLP Default**: Data is marked as TLP:AMBER+STRICT by default due to commercial nature of the feed.

![Cisco SMA Data](assets/Cisco_SMA_data.png)
