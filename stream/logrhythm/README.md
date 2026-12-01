# OpenCTI LogRhythm Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The LogRhythm connector streams OpenCTI threat intelligence to LogRhythm SIEM lists for threat detection and correlation.

## Table of Contents

- [OpenCTI LogRhythm Connector](#opencti-logrhythm-connector)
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

This connector enables organizations to feed LogRhythm SIEM lists using OpenCTI threat intelligence. It automatically creates type-specific lists based on the configured base name (e.g., `opencti_Url`, `opencti_Domain-Name`) and maintains them with create and delete events.

Key features:
- Automatic list creation per observable type
- Multi-threaded consumer architecture for high throughput
- Entity type filtering
- Optional Prometheus metrics for monitoring
- Support for create and delete events

## Installation

### Requirements

- OpenCTI Platform >= 5.0.0
- LogRhythm SIEM with Admin API access
- API token with list management permissions

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `src/config.yml` (for manual deployment, next to `logrhythm.py`). Environment variables take precedence over `config.yml`.

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-logrhythm:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-logrhythm:
    image: opencti/connector-logrhythm:latest
    environment:
      # Generic parameters (connection with OpenCTI)
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      # Common parameters for connectors of type STREAM
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe # ID of the live stream created in the OpenCTI UI
      # - CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true # optional (default: true)
      # - CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true # optional (default: true)
      # - CONNECTOR_NAME=Logrhythm # optional (default: 'Logrhythm')
      # - CONNECTOR_SCOPE=logrhythm # optional (default: 'logrhythm')
      # - CONNECTOR_LOG_LEVEL=error # optional (default: 'error')
      # - CONNECTOR_CONSUMER_COUNT=5 # optional (default: 5)
      # LogRhythm parameters
      - LOGRHYTHM_URL=ChangeMe # e.g. https://LRIP:8501/lr-admin-api
      - LOGRHYTHM_TOKEN=ChangeMe
      # - LOGRHYTHM_SSL_VERIFY=false # optional (default: false)
      - LOGRHYTHM_ENTITY=ChangeMe # Entity name from the LogRhythm console or the /identities/ API
      # - LOGRHYTHM_LIST_NAME=prefix # optional (default: 'prefix')
      # - LOGRHYTHM_IGNORE_TYPES=label,marking-definition,identity,organization # optional (default: 'label,marking-definition,identity,organization')
      # Prometheus metrics parameters
      # - METRICS_ENABLE=true # optional (default: true)
      # - METRICS_PORT=9113 # optional (default: 9113)
      # - METRICS_ADDR=0.0.0.0 # optional (default: '0.0.0.0')
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `src/config.yml` (next to `logrhythm.py`) based on `src/config.yml.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 logrhythm.py
```

## Usage

1. Get the entity name from LogRhythm console or via API call to `/identities/`
2. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
3. Configure the stream to include desired entity types
4. Copy the Live Stream ID to the connector configuration
5. Start the connector

## Behavior

The connector listens to OpenCTI live stream events and manages LogRhythm lists.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI
        direction TB
        Stream[Live Stream]
        Entities[Entity Events]
    end

    subgraph Connector
        direction LR
        Producer[Producer Thread]
        Queue[Message Queue]
        Consumers[Consumer Threads]
    end

    subgraph LogRhythm
        direction TB
        API[Admin API]
        Lists[SIEM Lists]
    end

    Stream --> Entities
    Entities --> Producer
    Producer --> Queue
    Queue --> Consumers
    Consumers --> API
    API --> Lists
```

### Event Processing

| Event Type | Action                                                |
|------------|-------------------------------------------------------|
| create     | Creates list item (auto-creates list if not exists)   |
| update     | Not supported by LogRhythm API                        |
| delete     | Removes item from LogRhythm list                      |

### List Naming Convention

Lists are automatically created with the format: `{base_name}_{observable_type}`

| Base Name | Observable Type | Resulting List Name |
|-----------|-----------------|---------------------|
| opencti   | Url             | opencti_Url         |
| opencti   | Domain-Name     | opencti_Domain-Name |
| opencti   | IPv4-Addr       | opencti_IPv4-Addr   |

### List Configuration

Lists are created with the following default settings:

| Setting            | Value                                           |
|--------------------|-------------------------------------------------|
| listType           | GeneralValue                                    |
| status             | Active                                          |
| useContext         | DomainOrigin, DomainImpacted, Subject, Object, Hash |
| readAccess         | PublicAll                                       |
| writeAccess        | PublicAll                                       |
| timeToLiveSeconds  | 1200                                            |
| doesExpire         | false                                           |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- Message processing status
- List creation/update operations
- API response status codes

### Prometheus Metrics

When enabled (`METRICS_ENABLE=true`), the following metrics are exposed:

| Metric              | Type    | Description                                |
|---------------------|---------|-------------------------------------------|
| processed_messages  | Counter | Number of processed messages by action    |
| current_state       | Gauge   | Current connector state (event timestamp) |

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| Authentication errors          | Verify LogRhythm API token is correct                 |
| Entity not found               | Get correct entity name from LR console or /identities/ API |
| List creation failed           | Check API permissions for list management             |
| SSL certificate errors         | Set `LOGRHYTHM_SSL_VERIFY=false` for testing          |

## Additional information

- **List Segregation**: Lists are created per observable type for better organization and use case building
- **Update Limitation**: LogRhythm API does not support list item updates; items are only created or deleted
- **Entity Name**: The entity name must match exactly as shown in LogRhythm database or console
- **Ignore Types**: Common types to ignore: `label`, `marking-definition`, `identity`, `organization`
- **Multi-threading**: Adjust `CONNECTOR_CONSUMER_COUNT` based on throughput requirements
