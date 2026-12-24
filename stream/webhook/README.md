# OpenCTI Webhook Connector

| Status | Date | Comment |
|--------|------|---------|
| Partner Verified | -    | -       |

The Webhook connector streams OpenCTI events to external systems via HTTP POST requests, enabling real-time integration with SOAR platforms, ticketing systems, and other tools.

## Table of Contents

- [OpenCTI Webhook Connector](#opencti-webhook-connector)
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

The Webhook connector is a stream connector that consumes events from an OpenCTI live stream and forwards them to a configurable HTTP endpoint. This enables real-time integration with external systems such as:

- SOAR platforms (Splunk SOAR, Palo Alto XSOAR, etc.)
- Ticketing systems (ServiceNow, Jira, etc.)
- Custom automation workflows
- Event logging and analytics platforms

Key features:
- Multi-threaded consumer for high-throughput processing
- Token-based authentication support
- Prometheus metrics for monitoring
- JSON payload forwarding

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

> **Stream start point.** With `CONNECTOR_LIVE_STREAM_RECOVER=true` (default), the connector first receives the current matching data from the OpenCTI database (up to `CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE` if set) as an initial snapshot, then live events. With `false`, there is no database snapshot: without `CONNECTOR_LIVE_STREAM_START_TIMESTAMP` it reads from the oldest event still kept in the platform stream (limited by the platform's `redis:trimming` setting, about one month by default), so older data that did not change since is never sent. To start from a point in time, set `CONNECTOR_LIVE_STREAM_START_TIMESTAMP` to an epoch in milliseconds (13 digits). These settings only apply on the first run, when the connector has no state yet.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-webhook:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-webhook:
    image: opencti/connector-webhook:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_CONSUMER_COUNT=10
      - WEBHOOK_TYPE=URL
      - WEBHOOK_URL=https://your-endpoint.com/webhook
      - WEBHOOK_AUTH_TYPE=TOKEN
      - WEBHOOK_HEADER=X-API-Key
      - WEBHOOK_TOKEN=your-api-token
      - METRICS_ENABLE=false
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create a `.env` file based on `.env.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 webhook.py
```

## Usage

The connector automatically forwards OpenCTI events to the configured webhook endpoint:

1. Create a Live Stream in OpenCTI (Data Management → Data Sharing → Live Streams)
2. Configure the stream with desired filters (entity types, markings, etc.)
3. Copy the Live Stream ID to the connector configuration
4. Ensure your receiving endpoint is ready to accept POST requests
5. Start the connector

## Behavior

The connector listens to OpenCTI live stream events and forwards them as HTTP POST requests.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI
        direction TB
        Stream[Live Stream]
        Events[Events]
    end

    subgraph Connector
        direction LR
        Queue[Message Queue]
        Consumers[Consumer Threads]
    end

    subgraph External
        Webhook[Webhook Endpoint]
    end

    Stream --> Events
    Events --> Queue
    Queue --> Consumers
    Consumers --> Webhook
```

### Event Processing

| Event Type | Action                                |
|------------|---------------------------------------|
| create     | POST new entity data to webhook       |
| update     | POST updated entity data to webhook   |
| delete     | POST delete event to webhook          |

### Request Format

The connector sends HTTP POST requests with:

**Headers:**
```
Content-Type: application/json
Accept: application/json
<Custom-Header>: <Token>  (if AUTH_TYPE=TOKEN)
```

**Body:**
The raw event data from OpenCTI in JSON format, containing the STIX entity and metadata.

### Authentication Options

| Auth Type | Description                                              |
|-----------|----------------------------------------------------------|
| NONE      | No authentication headers sent                           |
| TOKEN     | Custom header with token value (e.g., `X-API-Key: abc123`) |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- Message processing status
- Consumer thread activity
- Webhook delivery status

### Prometheus Metrics

When enabled, the following metrics are available:

| Metric               | Type    | Description                           |
|----------------------|---------|---------------------------------------|
| processed_messages   | Counter | Number of processed messages by action |
| current_state        | Gauge   | Current connector state (timestamp)   |

### Common Issues

| Issue                    | Solution                                              |
|--------------------------|-------------------------------------------------------|
| Connection refused       | Verify webhook URL is accessible from connector       |
| Authentication failed    | Check token and header configuration                  |
| High latency             | Increase `CONSUMER_COUNT` for more parallelism        |
| Missing Live Stream ID   | Configure `CONNECTOR_LIVE_STREAM_ID` in environment   |

## Additional information

- **Payload Format**: Events are forwarded as-is from OpenCTI's live stream
- **Retry Logic**: No built-in retry; implement retry in your receiving endpoint
- **Rate Limiting**: Adjust `CONSUMER_COUNT` to control throughput
- **SOAR Integration**: Commonly used with Splunk SOAR, XSOAR, TheHive
- **Custom Processing**: Implement endpoint logic to parse and transform events
- **Monitoring**: Enable Prometheus metrics for production deployments
