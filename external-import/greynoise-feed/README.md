# OpenCTI GreyNoise Feed Connector

| Status | Date | Comment |
|--------|------|---------|
| Partner Verified | -    | -       |

The GreyNoise Feed connector imports internet scanner IP addresses from GreyNoise Intelligence into OpenCTI as indicators and observables.

**NOTE** This connector only imports the base indicator and observable, and flags the indicator with a classification.  For the full enrichment details available from GreyNoise, use this connector along with the GreyNoise IP Enrichment connector.  It is recommended that the enrichment connector be set to auto-enrich so that the full enrichment is added to each indicator while the feed ingests it.  Indicators that are pulled by the feed connector prior to having the enrichment connector in place will need to be enriched manually or via workflow.

## Table of Contents

- [OpenCTI GreyNoise Feed Connector](#opencti-greynoise-feed-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenCTI environment variables](#opencti-environment-variables)
    - [Base connector environment variables](#base-connector-environment-variables)
    - [Connector extra parameters environment variables](#connector-extra-parameters-environment-variables)
    - [Feed Type Options](#feed-type-options)
    - [Feed Scope Options](#feed-scope-options)
    - [Callback Feed](#callback-feed)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [Data Flow](#data-flow)
    - [Entity Mapping](#entity-mapping)
    - [Processing Details](#processing-details)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

GreyNoise provides intelligence on internet-wide scanners, botnets, and other sources of internet background noise. This connector downloads a pre-built GreyNoise GNQL feed file (`opencti@1` profile, CSV) and imports the IP addresses observed scanning the internet, including classification, actor, and business-service trust context.

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- GreyNoise subscription with Feed access
- GreyNoise API key

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

### OpenCTI environment variables

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
|---------------|------------|-----------------------------|-----------|------------------------------------------------------|
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

| Parameter         | config.yml      | Docker environment variable   | Default        | Mandatory | Description                                                                 |
|-------------------|-----------------|-------------------------------|----------------|-----------|-----------------------------------------------------------------------------|
| Connector ID      | id              | `CONNECTOR_ID`                |                | Yes       | A unique `UUIDv4` identifier for this connector instance.                   |
| Connector Name    | name            | `CONNECTOR_NAME`              | GreyNoise Feed | No        | Name of the connector.                                                      |
| Connector Scope   | scope           | `CONNECTOR_SCOPE`             | greynoisefeed  | No        | The scope or type of data the connector is importing.                       |
| Log Level         | log_level       | `CONNECTOR_LOG_LEVEL`         | info           | No        | Determines the verbosity of the logs: `debug`, `info`, `warn`, or `error`.  |
| Duration Period   | duration_period | `CONNECTOR_DURATION_PERIOD`   | PT6H           | No        | Time interval between connector runs in ISO 8601 format.                    |

### Connector extra parameters environment variables

| Parameter        | config.yml                                | Docker environment variable                 | Default | Mandatory | Description                                              |
|------------------|-------------------------------------------|---------------------------------------------|---------|-----------|----------------------------------------------------------|
| API Key          | greynoise_feed.api_key                    | `GREYNOISE_FEED_API_KEY`                    |         | Yes       | GreyNoise API key.                                       |
| Feed Type        | greynoise_feed.feed_type                  | `GREYNOISE_FEED_FEED_TYPE`                  | malicious | No        | Type of GreyNoise feed to import.                        |
| Feed Scope       | greynoise_feed.feed_scope                 | `GREYNOISE_FEED_FEED_SCOPE`                 | greynoise | No        | Datasets to include: `greynoise`, `community`, `personal`, or a `+` combination. |
| Callback Feed    | greynoise_feed.callback_enabled           | `GREYNOISE_FEED_CALLBACK_ENABLED`           | false     | No        | Also import the callback IP file as indicators.          |
| Callback Days    | greynoise_feed.callback_days              | `GREYNOISE_FEED_CALLBACK_DAYS`              | 7         | No        | Replaces the `1d` in the callback query (`last_seen:<days>d`), from 1 to 7. |
| Limit            | greynoise_feed.limit                      | `GREYNOISE_FEED_LIMIT`                      | 10,000  | No        | The max number of indicators to import. GreyNoise returns the newest `last_seen` rows up to this limit. |
| Malicious Score  | greynoise_feed.indicator_score_malicious  | `GREYNOISE_FEED_INDICATOR_SCORE_MALICIOUS`  | 75      | No        | The indicator score for GreyNoise Malicious Indicators.  |
| Suspicious Score | greynoise_feed.indicator_score_suspicious | `GREYNOISE_FEED_INDICATOR_SCORE_SUSPICIOUS` | 50      | No        | The indicator score for GreyNoise Suspicious Indicators. |
| Benign Score     | greynoise_feed.indicator_score_benign     | `GREYNOISE_FEED_INDICATOR_SCORE_BENIGN`     | 20      | No        | The indicator score for GreyNoise Benign Indicators.     |

### Feed Type Options

The connector ingests indicators based on the "feed type" defined in the configuration. The following are the supported feed types and the indicators they ingest:
- `benign`: imports all indicators observed by GreyNoise in the previous day, which exhibited benign scanning behavior
- `malicious`: imports all indicators observed by GreyNoise in the previous day, which exhibited malicious scanning behavior
- `suspicious`: imports all indicators observed by GreyNoise in the previous day, which exhibited suspicious scanning behavior
- `benign+malicious`: imports all indicators observed by GreyNoise in the previous day, which exhibited benign OR malicious scanning behavior
- `malicious+suspicious`: imports all indicators observed by GreyNoise in the previous day, which exhibited suspicious OR malicious scanning behavior
- `benign+suspicious+malicious`: imports all indicators observed by GreyNoise in the previous day, which exhibited benign OR malicious OR suspicious scanning behavior
- `all`: imports all indicators observed by GreyNoise in the previous day

### Feed Scope Options

`feed_scope` selects which GreyNoise datasets the query covers. The default, `greynoise`, leaves the feed query unchanged. Any other value adds a `workspace_label` filter:

- `community`: `(<feed query> AND (workspace_label:community))`
- `personal`: `(<feed query> AND (workspace_label:personal))`
- combinations, in any order: `greynoise+community`, `greynoise+personal`, `community+personal`, and `greynoise+community+personal`

A combined scope uses the same form. `greynoise+community` with the `all` feed becomes `(last_seen:24h AND (workspace_label:greynoise OR workspace_label:community))`.

### Callback Feed

When `callback_enabled` is `true`, each run also downloads the GreyNoise callback IP file (`opencti-callback@3` profile, queried as `last_seen:<callback_days>d` on the callback source) and imports it after the scanner feed. It needs an Advanced or Elite license with the Callback Detection module. The scanner feed checkpoint is not affected if the callback download fails.

The callback feed has its own checkpoint, `callback_most_recent_last_seen`, stored in the connector state next to the scanner feed's. The `last_seen` column uses the same `YYYY-MM-DD HH:MM:SS` format as the scanner feed, so rows with a `last_seen` at or before the checkpoint are skipped, and the checkpoint moves to the newest `last_seen` that was imported. It only advances after a successful import. The first run, or a run after the state is cleared, starts from `callback_days` ago.

Each IP becomes an Indicator, an IPv4 observable and a `based-on` relationship, the same objects as the scanner feed, so a callback IP and a scanner IP share one indicator.

| Callback column | STIX | Notes |
|-----------------|------|-------|
| `is_stage2`, `is_stage1` | Label | `gn-callback-stage: stage 2` (C2 suspected), `stage 1` (file downloaded) or `unconfirmed` |
| `trust_level` | Label | Existing `gn-trust-level` labels for values `1`, `2` and `3` |
| `bsi.name` | Label | `gn-provider`, only when a trust level is also present (same rule as the scanner feed) |
| `first_seen` | `created` | |
| `last_seen` | Checkpoint | Rows not newer than the callback checkpoint are skipped |
| `scanner_count`, `file_count`, `country_code` | Description | |

Scores are only set for an IP that has no indicator in OpenCTI yet: `indicator_score_malicious` for stage 2, `indicator_score_suspicious` for stage 1 and unconfirmed. For an IP that already has an indicator, including one imported by the scanner feed in the same run, the connector only adds the labels and leaves the existing score and description untouched. The lookup is a batched query on the indicator pattern. If it fails, no callback score is set for that run.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-greynoise-feed:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-greynoise-feed:
    image: opencti/connector-greynoise-feed:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=GreyNoise Feed
      - CONNECTOR_SCOPE=greynoisefeed
      - CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_DURATION_PERIOD=PT6H
      - GREYNOISE_FEED_API_KEY=ChangeMe
      - GREYNOISE_FEED_FEED_TYPE=malicious
      - GREYNOISE_FEED_FEED_SCOPE=greynoise
      - GREYNOISE_FEED_CALLBACK_ENABLED=false
      - GREYNOISE_FEED_CALLBACK_DAYS=7
      - GREYNOISE_FEED_LIMIT=10000
      - GREYNOISE_FEED_INDICATOR_SCORE_MALICIOUS=75
      - GREYNOISE_FEED_INDICATOR_SCORE_SUSPICIOUS=50
      - GREYNOISE_FEED_INDICATOR_SCORE_BENIGN=20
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

3. Start the connector:

```bash
python3 main.py
```

## Usage

The connector runs automatically at the interval defined by `CONNECTOR_DURATION_PERIOD`. To force an immediate run:

**Data Management → Ingestion → Connectors**

Find the connector and click the refresh button to reset the state and trigger a new sync.

## Behavior

The connector asks the GreyNoise GNQL file API whether the pre-built `opencti@1` CSV for the configured feed query is ready, downloads it, and imports each IP newer than the stored checkpoint as an indicator and an observable. Rows whose `last_seen` is not newer than the checkpoint are skipped. The CSV is read as a stream and sent in bundles of about 10,000 STIX objects.

When `callback_enabled` is `true`, the same run then downloads the callback file (`opencti-callback@3`) and imports its newer rows using a separate checkpoint. See [Callback Feed](#callback-feed).

The first request for a feed query subscribes to that file. Until GreyNoise finishes building it, the run stops without moving the checkpoint and tries again on the next schedule.

### Data Flow

```mermaid
graph LR
    subgraph GreyNoise API
        direction TB
        Metadata[GNQL file metadata]
        File[GNQL file CSV]
        CallbackFile[Callback file CSV]
    end

    subgraph OpenCTI
        direction LR
        Identity[Identity - GreyNoise]
        IP[IPv4-Addr Observable]
        Indicator[Indicator]
    end

    Metadata --> File
    File --> Identity
    File --> IP
    File --> Indicator
    CallbackFile --> Identity
    CallbackFile --> IP
    CallbackFile --> Indicator
    Indicator -- based-on --> IP
```

### Entity Mapping

| GreyNoise column | OpenCTI field | Description |
|------------------|---------------|-------------|
| `ip` | IPv4-Addr and Indicator | Observable value and STIX pattern `[ipv4-addr:value = '...']` |
| `classification` | Label and score | `gn-classification` label; score from the malicious, suspicious, or benign setting |
| `actor` | Label | `gn-benign-actor`, when the classification is benign and an actor is present |
| `bsi.trust_level` | Label | `1` reasonably ignore, `2` commonly seen, `3` context only |
| `bsi.name` | Label | `gn-provider`, when a trust level and provider name are present |
| `first_seen` | Indicator created | Falls back to `last_seen` when empty |
| `last_seen` | Connector state | Checkpoint (`most_recent_last_seen`); only newer rows are imported |

The callback feed has its own columns and checkpoint. See [Callback Feed](#callback-feed).

### Processing Details

For each row in the GreyNoise feed file that is newer than the checkpoint:

1. **Observable**: IPv4-Addr with GreyNoise context
2. **Indicator**: Created with STIX pattern
3. **Relationship**: Indicator → `based-on` → IPv4 Observable

The callback feed follows the same steps for its own rows. Its scores are set only for IPs that have no indicator yet. See [Callback Feed](#callback-feed).

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

Ensure the GreyNoise API is reachable from your OpenCTI system. For API issues, contact [support@greynoise.io](mailto:support@greynoise.io).

## Additional information

- **Subscription Required**: GreyNoise Feed access requires an Advanced or Elite license platform license
- **Callback Feed**: Requires the Callback (C2) Detection module
- **IMPORTANT NOTE** This connector only imports the base indicator and observable, and flags the indicator with a classification.  For the full enrichment details available from GreyNoise, use this connector along with the GreyNoise IP Enrichment connector.  It is recommended that the enrichment connector be set to auto-enrich so that the full enrichment is added to each indicator while the feed ingests it.  Indicators that are pulled by the feed connector prior to having the enrichment connector in place will need to be enriched manually or via workflow.
- **Enrichment**: Use with GreyNoise enrichment connector for detailed IP context
- **Classifications**: IPs are classified as benign, malicious, suspicious, or unknown
- **Reference**: [GreyNoise](https://www.greynoise.io/)
