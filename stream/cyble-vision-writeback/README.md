# OpenCTI Cyble Vision Writeback Connector

Table of Contents

- [OpenCTI Cyble Vision Writeback Connector](#opencti-cyble-vision-writeback-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [OpenCTI catalog](#opencti-catalog)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

This stream connector is the companion of the [Cyble Vision](../../external-import/cyble-vision) import connector.
That connector brings Cyble Vision alerts into OpenCTI as Incidents. This one sends analyst triage done on those
Incidents in OpenCTI back to Cyble Vision, so both platforms show the same severity and review status.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- The [Cyble Vision](../../external-import/cyble-vision) import connector, deployed and importing alerts
- A Cyble Vision API token allowed to update alerts

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other
connector. For more information regarding variables, please refer to
[OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

Two settings deserve attention:

- `CONNECTOR_ID` must be different from the import connector's ID.
- `CONNECTOR_LIVE_STREAM_ID` (required) is the ID of the live stream to listen to, created beforehand in
  **Data sharing → Live streams** (see [Usage](#usage)).
- `CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS` (required) must contain the ID of the OpenCTI user the import connector
  runs as. Only Incidents created by that user are written back, and that user's own updates are never echoed back.

## Deployment

### OpenCTI catalog

On a platform running the OpenCTI connector manager, deploy the connector from **Integrations → Catalog → Cyble
Vision Writeback**, after creating the live stream described in [Usage](#usage). The deployment form is generated from
[`__metadata__/connector_config_schema.json`](__metadata__/connector_config_schema.json) and requires
`CONNECTOR_LIVE_STREAM_ID`, `CYBLE_VISION_WRITEBACK_API_TOKEN` and `CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS`.

### Docker Deployment

The image is published on Docker Hub as `opencti/connector-cyble-vision-writeback`. To build it yourself instead, use
the provided `Dockerfile`:

```shell
docker build . -t opencti/connector-cyble-vision-writeback:latest
```

Set the variables in `docker-compose.yml` (at least `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_LIVE_STREAM_ID`,
`CYBLE_VISION_WRITEBACK_API_TOKEN` and `CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS`), add the service to the OpenCTI `docker-compose.yml` and start it:

```shell
docker compose up -d
```

### Manual Deployment

Copy `config.yml.sample` to `src/config.yml` and fill in the values, then install the dependencies and run the
connector:

```shell
pip3 install -r src/requirements.txt
cd src
python3 main.py
```

## Usage

The connector listens to the live stream set in `CONNECTOR_LIVE_STREAM_ID`. Create one in
**Data sharing → Live streams** filtered on entity type `Incident` and label `cyble`, and use its ID. `live`, the
global stream, also works but sends the connector every change made on the platform.

Stream history is not replayed on first start (`CONNECTOR_LIVE_STREAM_RECOVER=false`): only changes made after the
connector starts are written back. Enabling recovery replays past Incident edits and writes each of them to Vision.

Run the import connector under its own OpenCTI user (not the admin account analysts use) and set
`CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS` to that user's ID, found in the URL of the user page under
**Settings → Security → Users**.

## Behavior

For every `update` event on an Incident, the connector:

1. Ignores the event if the change was made by one of `CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS` (matched against
   the event's `origin.user_id` and `origin.applicant_id`).
2. Reads the event's change set (`context.patch`) and ignores it unless severity or workflow status changed. Edits to
   labels, description, markings and so on are never written back.
3. Reloads the Incident from OpenCTI, because stream update events can be partial, and ignores it unless it was
   created by one of `CYBLE_VISION_WRITEBACK_IMPORT_USER_IDS`. The creator is recorded by OpenCTI and cannot be edited,
   so an Incident created by hand with a forged `Cyble Vision` reference and `cyble:` label is never written back.
4. Reads the Vision alert ID from the `Cyble Vision` external reference and the Vision service from the
   `cyble:<service>` label set by the import connector. Incidents without both are skipped.
5. Sends `PUT /y/alerts` to Cyble Vision with only the field(s) that changed, using the values from the event itself
   rather than the reloaded Incident, which may already carry a later change. An HTTP error or a response with
   `success: false` is logged and that change is skipped, so one alert Vision rejects never blocks the stream:

| OpenCTI | Cyble Vision |
|---|---|
| Severity `low` / `medium` / `high` / `critical` | `user_severity` `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` |
| Workflow status `New` / `Open` | `status` `UNREVIEWED` |
| Workflow status `In progress` | `status` `UNDER_REVIEW` |
| Workflow status `Closed` / `Resolved` / `Done` | `status` `RESOLVED` |

Create and delete events are ignored. Nothing is ever deleted in Cyble Vision.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` to log every skipped event with the reason. Each write-back is logged at `info`
level with the Vision alert ID, service and the values sent.

## Additional information

- Contact: [support@cyble.com](mailto:support@cyble.com)
- Product: [Cyble Vision](https://cyble.com)
