# OpenCTI VirusTotal Livehunt Stream Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The VirusTotal Livehunt connector creates and manages VirusTotal Livehunt rules from OpenCTI Yara indicators.

## Table of Contents

- [OpenCTI VirusTotal Livehunt Stream Connector](#opencti-virustotal-livehunt-stream-connector)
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

This connector allows organizations to create and manage VirusTotal Livehunts from OpenCTI. When enabling a Yara rule indicator in OpenCTI (setting detection to true), the connector automatically creates a new Livehunt in VirusTotal.

Key features:
- Automatic Livehunt creation from Yara indicators
- Email notification support when rules trigger
- Shared ownership management for team collaboration
- Support for create, update, and delete operations
- Detection flag-based activation

## Installation

### Requirements

- OpenCTI Platform >= 5.0.0
- VirusTotal Premium API key with Livehunt access

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-virustotal-livehunt-rules:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-virustotal-livehunt-rules:
    image: opencti/connector-virustotal-livehunt-rules:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe # ID of the live stream for ("Type=Indicator" AND "Indicator type=YARA")
      # - CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true # optional (default: true)
      # - CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true # optional (default: true)
      # - "CONNECTOR_NAME=VirusTotal LiveHunts" # optional (default: 'VirusTotal LiveHunts')
      # - CONNECTOR_SCOPE=yara # optional (default: 'yara')
      # - CONNECTOR_LOG_LEVEL=error # optional (default: 'error')
      - VIRUSTOTAL_LIVEHUNT_TOKEN=ChangeMe
      # - VIRUSTOTAL_LIVEHUNT_NOTIFICATION_EMAILS=[] # optional (default: '[]'). Example: ["user1@example.com", "user2@example.com"]
      # - VIRUSTOTAL_LIVEHUNT_SHARED_OWNERS=[] # optional (default: '[]'). Example: ["user1", "user2"]
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `src/config.yml` based on `src/config.yml.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 virustotal_livehunt.py
```

## Usage

1. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
2. Configure the stream to include Yara indicators
3. Copy the Live Stream ID to the connector configuration
4. Create Yara indicators in OpenCTI with `detection=true` to trigger Livehunt creation
5. Start the connector

## Behavior

The connector listens to OpenCTI live stream events for Yara indicators and manages corresponding Livehunt rules in VirusTotal.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI
        direction TB
        Stream[Live Stream]
        Yara[Yara Indicators]
    end

    subgraph Connector
        direction LR
        Listen[Event Listener]
        Process[Process Events]
    end

    subgraph VirusTotal
        direction TB
        API[VirusTotal API]
        Livehunt[Livehunt Rules]
        Notifications[Email Notifications]
    end

    Stream --> Yara
    Yara --> Listen
    Listen --> Process
    Process --> API
    API --> Livehunt
    Livehunt --> Notifications
```

### Event Processing

| Event Type | Condition                              | Action                                              |
|------------|----------------------------------------|-----------------------------------------------------|
| create     | Yara indicator with detection=true     | Creates new Livehunt rule in VirusTotal             |
| update     | detection changed to true              | Creates new Livehunt rule if not exists             |
| update     | detection changed to false             | Deletes existing Livehunt rule                      |
| update     | Rule content changed, detection=true   | Deletes and recreates Livehunt rule                 |
| delete     | Yara indicator deleted                 | Deletes corresponding Livehunt rule                 |

### Detection Flag Behavior

| Detection Value | Rule Exists | Action                                |
|-----------------|-------------|---------------------------------------|
| true            | No          | Create new Livehunt rule              |
| true            | Yes         | Delete and recreate rule              |
| false           | Yes         | Delete existing rule                  |
| false           | No          | No action                             |

### Shared Ownership

When `VIRUSTOTAL_LIVEHUNT_SHARED_OWNERS` is configured, the connector will:
1. Create the Livehunt rule
2. Add each specified user as a shared owner

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

### Common Issues

| Issue                          | Solution                                              |
|--------------------------------|-------------------------------------------------------|
| API authentication failed      | Verify VirusTotal API token is valid                  |
| Rule format error (400)        | Check Yara rule syntax in the indicator               |
| Livehunt not created           | Verify indicator has `detection=true`                 |
| Missing Live Stream ID         | Configure `CONNECTOR_LIVE_STREAM_ID`                  |
| Shared owners not added        | Verify user IDs exist in VirusTotal                   |

## Additional information

- **API Documentation**: See [VirusTotal API Key](https://www.virustotal.com/gui/user/YOURUSERNAME/apikey)
- **Livehunt Requirements**: VirusTotal Premium subscription required
- **Rule Naming**: Rules are named using the OpenCTI indicator name
- **Notifications**: Email notifications sent when rules match new samples
