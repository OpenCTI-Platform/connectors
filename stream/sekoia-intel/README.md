# OpenCTI Sekoia.io Intel Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Sekoia.io Intel connector streams OpenCTI indicators to Sekoia.io IOC collections for threat detection and intelligence sharing.

## Table of Contents

- [OpenCTI Sekoia.io Intel Connector](#opencti-sekoiaio-intel-connector)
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

This connector enables organizations to feed Sekoia.io IOC collections with OpenCTI threat intelligence. It synchronizes indicators in real-time for threat detection and intelligence sharing.

Key features:
- Real-time streaming of indicators to Sekoia.io IOC collections
- STIX pattern support
- Delete events handled via revocation
- One connector per IOC collection architecture

## Installation

### Requirements

- Python 3.11.x (not compatible with 3.12 and above)
- OpenCTI Platform >= 6.8.x
- pycti >= 6.8.x
- stix-shifter >= 7.1.x
- Sekoia.io account with API access

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Before building the Docker container, ensure you have set the version of `pycti` in `requirements.txt` to match the version of OpenCTI you are running.

Build the Docker image:

```bash
docker build -t opencti/connector-sekoia-intel:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-sekoia-intel:
    image: opencti/connector-sekoia-intel:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      #- CONNECTOR_NAME=Sekoia.io Intel Stream
      #- CONNECTOR_SCOPE=indicator
      #- CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe # ID of the live stream created in the OpenCTI UI
      #- CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true
      #- CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true
      - SEKOIA_INTEL_URL=ChangeMe
      - SEKOIA_INTEL_APIKEY=ChangeMe
      - SEKOIA_INTEL_IOC_COLLECTION_UUID=ChangeMe
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `src/config.yml` based on `src/config.yml.sample`, or set the same variables as in `docker-compose.yml` in the environment.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 main.py
```

## Usage

1. Create an IOC collection in Sekoia.io (the connector does not create collections)
2. Note the IOC collection UUID
3. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
4. Configure the stream with filters for your use case
5. Copy the Live Stream ID to the connector configuration
6. Start the connector

To force resynchronization, navigate to **Data Management -> Ingestion -> Connectors**, find the connector, and click refresh.

## Behavior

The connector listens to OpenCTI live stream events and synchronizes indicators to Sekoia.io IOC collections.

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

    subgraph Sekoia
        direction TB
        API[Sekoia.io API]
        IOC[IOC Collection]
    end

    Stream --> Indicators
    Indicators --> Listen
    Listen --> Convert
    Convert --> API
    API --> IOC
```

### Event Processing

| Event Type | Action                                               |
|------------|------------------------------------------------------|
| create     | Creates IOC in Sekoia.io collection                  |
| update     | Updates IOC in Sekoia.io collection                  |
| delete     | Revokes IOC in Sekoia.io collection (not deleted)    |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| Collection not found           | Create the collection in Sekoia.io first              |
| Authentication errors          | Verify Sekoia.io API key is correct                   |
| IOC not created                | Check indicator has valid STIX pattern                |

## Additional information

- **Collection Limit**: Maximum 500,000 indicators per collection
- **Architecture**: One connector = one stream = one collection
- **Delete Behavior**: Indicators are revoked, not permanently deleted
- **Collection Creation**: The connector does not create collections; create them in Sekoia.io first
- **Multiple Collections**: Create multiple connector instances for multiple collections
