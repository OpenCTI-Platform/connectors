# OpenCTI QRadar Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The QRadar connector streams OpenCTI threat intelligence to IBM QRadar reference sets for SIEM correlation and threat detection.

## Table of Contents

- [OpenCTI QRadar Connector](#opencti-qradar-connector)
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

This connector enables organizations to feed QRadar reference sets with OpenCTI threat intelligence. Reference sets can be used in QRadar rules and searches for threat detection and correlation.

Key features:
- Real-time streaming of indicators to QRadar reference sets
- Automatic reference set creation per observable type
- Support for create, update, and delete operations

## Installation

### Requirements

- OpenCTI Platform >= 5.0.0
- IBM QRadar >= 7.5.0
- QRadar API token with reference set management permissions

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-qradar:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-qradar:
    image: opencti/connector-qradar:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe # ID of the live stream created in the OpenCTI UI
      # - CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true
      # - CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true
      # - CONNECTOR_NAME=QRadar
      # - CONNECTOR_SCOPE=qradar
      # - CONNECTOR_LOG_LEVEL=error
      - QRADAR_URL=https://qradar1.changeme.com
      # - QRADAR_SSL_VERIFY=true
      - QRADAR_TOKEN=ChangeMe
      # - QRADAR_REFERENCE_NAME=OpenCTI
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
python3 qradar.py
```

## Usage

1. Create an API token in QRadar with reference set permissions
2. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
3. Configure the stream to include indicators
4. Copy the Live Stream ID to the connector configuration
5. Start the connector

## Behavior

The connector listens to OpenCTI live stream events and manages QRadar reference sets.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI
        direction TB
        Stream[Live Stream]
        Indicators[Indicator Events]
    end

    subgraph Connector
        direction LR
        Listen[Event Listener]
        Map[Map to Reference]
    end

    subgraph QRadar
        direction TB
        API[REST API]
        RefSets[Reference Sets]
    end

    Stream --> Indicators
    Indicators --> Listen
    Listen --> Map
    Map --> API
    API --> RefSets
```

### Event Processing

| Event Type | Action                                                |
|------------|-------------------------------------------------------|
| create     | Creates entry in QRadar reference set                 |
| update     | Updates entry in QRadar reference set                 |
| delete     | Removes entry from QRadar reference set               |

### Reference Set Naming

Reference sets are created at startup (if missing) per observable type, named `{base_name} - {label}`.
The base name comes from `QRADAR_REFERENCE_NAME` (default `OpenCTI`):

| Observable Type | Reference Set Name (default base name) | QRadar Entry Type |
|-----------------|----------------------------------------|-------------------|
| IPv4-Addr       | OpenCTI - IPv4 Addresses               | IP                |
| IPv6-Addr       | OpenCTI - IPv6 Addresses               | ALNIC             |
| Domain-Name     | OpenCTI - Domain Names                 | ALNIC             |
| Hostname        | OpenCTI - Hostnames                    | ALNIC             |
| URL             | OpenCTI - URLs                         | ALNIC             |
| Email-Addr      | OpenCTI - Email Addresses              | ALNIC             |
| MD5 hash        | OpenCTI - MD5 File Hashes              | ALNIC             |
| SHA-1 hash      | OpenCTI - SHA1 File Hashes             | ALNIC             |
| SHA-256 hash    | OpenCTI - SHA256 File Hashes           | ALNIC             |
| SHA-512 hash    | OpenCTI - SHA512 File Hashes           | ALNIC             |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| Authentication errors          | Verify QRadar API token is correct                    |
| Reference set not created      | Check API permissions for reference set management    |
| SSL certificate errors         | Set `QRADAR_SSL_VERIFY=false` for testing             |
| Connection refused             | Verify network connectivity to QRadar instance        |

## Additional information

- **Reference Set Per Type**: Separate reference sets are created for each observable type
- **QRadar Rules**: Reference sets can be used in QRadar rules for threat detection
