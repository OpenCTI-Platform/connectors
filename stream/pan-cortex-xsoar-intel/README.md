# OpenCTI PAN Cortex XSOAR Intel Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The PAN Cortex XSOAR Intel connector streams OpenCTI indicators to Palo Alto Networks Cortex XSOAR for threat intelligence and security orchestration.

## Table of Contents

- [OpenCTI PAN Cortex XSOAR Intel Connector](#opencti-pan-cortex-xsoar-intel-connector)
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

This connector enables organizations to push threat indicators from OpenCTI to PAN Cortex XSOAR (formerly Demisto). It synchronizes indicators in real-time for use in security orchestration, automation, and response workflows.

Key features:
- Real-time streaming of indicators to Cortex XSOAR
- Multi-threaded consumer architecture
- Optional Prometheus metrics for monitoring
- Support for create, update, and delete operations

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- PAN Cortex XSOAR instance with API access
- XSOAR API key with appropriate permissions

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

> **Stream start point.** With `CONNECTOR_LIVE_STREAM_RECOVER=true` (default), the connector first receives the current matching data from the OpenCTI database (up to `CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE` if set) as an initial snapshot, then live events. With `false`, there is no database snapshot: without `CONNECTOR_LIVE_STREAM_START_TIMESTAMP` it reads from the oldest event still kept in the platform stream (limited by the platform's `redis:trimming` setting, about one month by default), so older data that did not change since is never sent. To start from a point in time, set `CONNECTOR_LIVE_STREAM_START_TIMESTAMP` to an epoch in milliseconds (13 digits). These settings only apply on the first run, when the connector has no state yet.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-pan-cortex-xsoar-intel:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-pan-cortex-xsoar-intel:
    image: opencti/connector-pan-cortex-xsoar-intel:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe
      - XSOAR_URL=ChangeMe
      - XSOAR_KEY_ID=ChangeMe
      - XSOAR_KEY=ChangeMe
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

1. Create API credentials in Cortex XSOAR
2. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
3. Configure the stream to include indicators
4. Copy the Live Stream ID to the connector configuration
5. Start the connector

## Behavior

The connector listens to OpenCTI live stream events and pushes indicators to Cortex XSOAR.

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
        Convert[Convert Format]
    end

    subgraph XSOAR
        direction TB
        API[XSOAR API]
        TI[Threat Intel]
    end

    Stream --> Indicators
    Indicators --> Listen
    Listen --> Convert
    Convert --> API
    API --> TI
```

### Event Processing

| Event Type | Action                                       |
|------------|----------------------------------------------|
| create     | Creates indicator in Cortex XSOAR            |
| update     | Updates indicator in Cortex XSOAR            |
| delete     | Removes indicator from Cortex XSOAR          |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

### Prometheus Metrics

When enabled (`METRICS_ENABLE=true`), metrics are exposed on the configured port.

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| Authentication errors          | Verify XSOAR key ID and key are correct               |
| API URL issues                 | Ensure URL is correct (check for "api-" prefix)       |
| Connection refused             | Verify network connectivity to XSOAR instance         |

## Additional information

- **API Prefix**: PAN cloud instances often use "api-" prefix in the URL
- **Multi-threading**: Adjust `CONNECTOR_CONSUMER_COUNT` based on throughput requirements
- **Metrics**: Enable Prometheus metrics for monitoring connector health
