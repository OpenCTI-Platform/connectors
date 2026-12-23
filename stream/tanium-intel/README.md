# OpenCTI Tanium Intel Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Tanium Intel connector streams OpenCTI threat intelligence to Tanium Threat Response for endpoint detection and hunting.

## Table of Contents

- [OpenCTI Tanium Intel Connector](#opencti-tanium-intel-connector)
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

This connector enables organizations to feed Tanium Intels with OpenCTI threat intelligence. It consumes the OpenCTI events stream in real time and creates detection and hunting intel in the Tanium platform.

Key features:
- Real-time streaming of indicators to Tanium
- Hash management in Reputation shared service
- Automatic quickscan triggering on intel insertion
- Intel deployment to specified computer groups
- Support for create, update, and delete operations

## Installation

### Requirements

- OpenCTI Platform >= 5.0.0
- Tanium Threat Response >= 3.x.x
- Tanium API token with appropriate permissions

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Before building the Docker container, ensure you have set the version of `pycti` in `requirements.txt` to match the version of OpenCTI you are running.

Build the Docker image:

```bash
docker build -t opencti/connector-tanium-intel:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
services:
  connector-tanium-intel:
    image: opencti/connector-tanium-intel:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe # ID of the live stream created in the OpenCTI UI
      # - CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true
      # - CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true
      # - "CONNECTOR_NAME=Tanium Threat Response Intel"
      # - CONNECTOR_SCOPE=tanium
      # - CONNECTOR_LOG_LEVEL=error
      - TANIUM_INTEL_URL=ChangeMe
      # - TANIUM_INTEL_URL_CONSOLE=ChangeMe
      # - TANIUM_INTEL_SSL_VERIFY=true
      - TANIUM_INTEL_TOKEN=ChangeMe
      # - TANIUM_INTEL_HASHES_IN_REPUTATION=true
      # - TANIUM_INTEL_NO_HASHES_IN_INTELS=true
      # - TANIUM_INTEL_AUTO_ONDEMAND_SCAN=true # trigger a quick scan when an intel document is imported
      # - TANIUM_INTEL_COMPUTER_GROUPS=1 # computer groups targeted by the auto on-demand scan (separated by ,)
      # - TANIUM_INTEL_DEPLOY_INTEL=true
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

1. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
2. Configure the stream to include indicators
3. Copy the Live Stream ID to the connector configuration
4. Start the connector

To force resynchronization, navigate to **Data Management -> Ingestion -> Connectors**, find the connector, and click refresh.

## Behavior

The connector listens to OpenCTI live stream events and creates intel in Tanium.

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
        Convert[Convert to Intel]
    end

    subgraph Tanium
        direction TB
        API[Tanium API]
        Intel[Threat Response Intel]
        Reputation[Reputation Service]
    end

    Stream --> Indicators
    Indicators --> Listen
    Listen --> Convert
    Convert --> API
    API --> Intel
    API --> Reputation
```

### Event Processing

| Event Type | Action                                       |
|------------|----------------------------------------------|
| create     | Creates intel and optionally triggers scan   |
| update     | Updates existing intel                       |
| delete     | Removes intel from Tanium                    |

### Hash Handling Options

| Setting                | Effect                                      |
|------------------------|---------------------------------------------|
| hashes_in_reputation=true | Hashes added to Reputation shared service |
| no_hashes_in_intels=true | Hashes not inserted in intel documents    |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| Authentication errors          | Verify Tanium API token is correct                    |
| SSL certificate errors         | Set `TANIUM_INTEL_SSL_VERIFY=false` for testing       |
| Quickscan not triggered        | Verify computer group IDs are correct                 |
| Intel not deployed             | Check `deploy_intel` setting is enabled               |

## Additional information

- **Reputation Service**: Use for hash-based detections
- **Intel Documents**: Use for complex indicator patterns
- **Quickscan**: Automatically triggered on intel insertion if enabled
- **Computer Groups**: Target specific groups for quickscan operations
