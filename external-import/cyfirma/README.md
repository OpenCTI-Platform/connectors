# OpenCTI External Ingestion CYFIRMA Connector

Table of Contents

- [OpenCTI External Ingestion CYFIRMA Connector](#opencti-external-ingestion-cyfirma-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [OpenCTI environment variables](#opencti-environment-variables)
    - [Base connector environment variables](#base-connector-environment-variables)
    - [Connector extra parameters environment variables](#connector-extra-parameters-environment-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

The CYFIRMA connector allows OpenCTI to import threat intelligence indicators and observables directly from the CYFIRMA API.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.13
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or
in `config.yml` (for manual deployment).

### OpenCTI environment variables

Below are the parameters you'll need to set for OpenCTI:

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
| ------------- | ---------- | --------------------------- | --------- | ---------------------------------------------------- |
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

Below are the parameters you'll need to set for running the connector properly:

| Parameter       | config.yml      | Docker environment variable | Default                                | Mandatory | Description                                                                              |
| --------------- | --------------- | --------------------------- | -------------------------------------- | --------- | ---------------------------------------------------------------------------------------- |
| Connector ID    | id              | `CONNECTOR_ID`              | `9e53b238-260c-48d8-86af-d745bf4b1a52` | No        | A unique `UUIDv4` identifier for this connector instance.                                |
| Connector Name  | name            | `CONNECTOR_NAME`            | CYFIRMA                                | No        | Name of the connector.                                                                   |
| Connector Scope | scope           | `CONNECTOR_SCOPE`           | cyfirma                                | No        | The scope or type of data the connector is importing, either a MIME type or Stix Object. |
| Log Level       | log_level       | `CONNECTOR_LOG_LEVEL`       | error                                  | No        | Determines the verbosity of the logs. Options are `debug`, `info`, `warn`, or `error`.   |
| Duration Period | duration_period | `CONNECTOR_DURATION_PERIOD` | PT1H                                   | No        | ISO 8601 duration to wait between two runs of the connector.                             |

The full list of configuration options is available in [`__metadata__/CONNECTOR_CONFIG_DOC.md`](__metadata__/CONNECTOR_CONFIG_DOC.md).

### Connector extra parameters environment variables

Below are the parameters you'll need to set for the connector:

| Parameter    | config.yml | Docker environment variable | Default | Mandatory | Description |
| ------------ | ---------- | --------------------------- | ------- | --------- | ----------- |
| API base URL | cyfirma.api_base_url | `CYFIRMA_API_BASE_URL` | / | Yes | CYFIRMA API base URL. |
| API key | cyfirma.api_key | `CYFIRMA_API_KEY` | / | Yes | CYFIRMA API key for authentication. |
| TLP level | cyfirma.tlp_level | `CYFIRMA_TLP_LEVEL` | clear | No | Default TLP marking level for imported objects. |
| Tailored IOCs | cyfirma.tailored_iocs | `CYFIRMA_TAILORED_IOCS` | true | No | Whether to fetch tailored IOCs. |
| Look back days | cyfirma.look_back_days | `CYFIRMA_LOOK_BACK_DAYS` | 7 | No | Number of days to look back for fetching IOCs. |
| Tailored vulnerabilities | cyfirma.tailored_vulnerabilities | `CYFIRMA_TAILORED_VULNERABILITIES` | true | No | Whether to fetch tailored vulnerabilities. |

## Deployment

### Docker Deployment

Before building the Docker container, you need to set the version of pycti in `requirements.txt` equal to whatever
version of OpenCTI you're running. Example, `pycti==5.12.20`. If you don't, it will take the latest version, but
sometimes the OpenCTI SDK fails to initialize.

Build a Docker Image using the provided `Dockerfile`.

Example:

```shell
# Replace the IMAGE NAME with the appropriate value
docker build . -t [IMAGE NAME]:latest
```

Make sure to replace the environment variables in `docker-compose.yml` with the appropriate configurations for your
environment. Then, start the docker container with the provided docker-compose.yml

```shell
docker compose up -d
# -d for detached
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`.

Replace the configuration variables (especially the "**ChangeMe**" variables) with the appropriate configurations for
you environment.

Install the required python dependencies (preferably in a virtual environment):

```shell
pip3 install -r src/requirements.txt
```

Then, start the connector from `src` directory:

```shell
python3 main.py
```

## Usage

After Installation, the connector should require minimal interaction to use, and should update automatically at a regular interval specified in your `docker-compose.yml` or `config.yml` in `duration_period`.

However, if you would like to force an immediate download of a new batch of entities, navigate to:

`Data management` -> `Ingestion` -> `Connectors` in the OpenCTI platform.

Find the connector, and click on the refresh button to reset the connector's state and force a new
download of data by re-running the connector.


## Behavior

The connector periodically pulls data from the CYFIRMA API and imports it into OpenCTI as STIX 2.1 objects.

### Data ingested

| CYFIRMA feed | OpenCTI entities |
|--------------|------------------|
| Indicators | Indicator, plus related observables and relationships |
| Vulnerabilities | Vulnerability, plus related objects such as software or identities  |

- Each feed is paginated. The connector requests pages until the API returns no further results.
- Related STIX objects returned with a feed item are imported alongside it and linked with relationships.
- All created objects carry the TLP marking set in `CYFIRMA_TLP_LEVEL`.

### CVSS handling

CYFIRMA CVSS data is translated into OpenCTI's Vulnerability CVSS fields. CVSS v2 and v3 scores are mapped to their own version-specific attributes, so a v2 score does not populate v3 fields, and vice versa.
Missing scores are left unset rather than defaulted to 0.

### State and scheduling

- The connector runs every `CONNECTOR_DURATION_PERIOD`  and stores the time of the last successful run in the connector state.
- The next run fetches data from that point onward. If a run fails, the state is not advanced, so the same window is retried next time.

### Limitations and considerations

- The first run may import a large volume of data depending on the configured start date , so allow extra time.
- Requests that fail after retries mark the run as failed instead of ending with partial data.
- Objects are upserted by STIX ID, so re-importing the same data updates existing entities rather than duplicating them.
- Confidence and scoring values come from CYFIRMA. Check whether they're overridden by a connector setting.

## Debugging

The connector can be debugged by setting the appropiate log level.
Note that logging messages can be added using `self.helper.connector_logger,{LOG_LEVEL}("Sample message")`, i.
e., `self.helper.connector_logger.error("An error message")`.

<!-- Any additional information to help future users debug and report detailed issues concerning this connector -->

## Additional information

<!--
Any additional information about this connector
* What information is ingested/updated/changed
* What should the user take into account when using this connector
* ...
-->
