# OpenCTI External Ingestion Template Connector

<!--
General description of the connector
* What it does
* How it works
* Special requirements
* Use case description
* ...
-->

Table of Contents

- [OpenCTI External Ingestion Template Connector](#opencti-external-ingestion-connector-template)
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

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.13
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version

## Configuration variables


Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)


_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._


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
pip3 install -r requirements.txt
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

<!--
Describe how the connector functions:
* What data is ingested, updated, or modified
* Important considerations for users when utilizing this connector
* Additional relevant details
-->

## How to adapt this template

To turn this template into your own external-import connector:

1. **Settings** (`src/connector/settings.py`): rename `TemplateConfig`/`ExternalImportConnectorConfig`
   fields to match your source. Replace `id`/`name`/`scope` defaults, and adjust the
   `Auth`/`Incremental import`/`Feature flags` field groups for your API.
2. **Client** (`src/template_client/`): implement `session_headers` for your API's auth
   scheme, and one fetch method per endpoint (`api_client.py`). Add one Pydantic model
   per raw entity type (`models.py`) so payloads are validated as soon as they're fetched.
3. **State** (`src/connector/state.py`): add one checkpoint field per processor that
   needs to resume (timestamp, page number, cursor, etc.).
4. **Processors** (`src/connector/data_processors/`): one processor per data type/feature
   flag. Implement `collect()` (fetch + resume params), `transform()` (map + skip invalid
   items + update checkpoint), and a private `_convert_*()` mapping method per entity.
5. **Connector** (`src/connector/connector.py`): keep the subclass of `ExternalImportConnector`
   whose `callback()` is decorated with `report_connector_errors`. It reports to OpenCTI every
   `ConnectorError` created during a run, including the ones the connector handles (the
   linter check VC328 requires new connectors to report their run errors, see below). Do not
   call `ErrorStore` yourself.
6. **Entry point** (`src/main.py`): register your processors behind their feature flags.
7. Regenerate `__metadata__/connector_config_schema.json` and `CONNECTOR_CONFIG_DOC.md`
   from the settings model — never edit these generated files by hand.

## Error reporting

In a processor, raise the standardized errors of `connectors-sdk` (`ProviderApi*Error` when
the source fails, `DataConversionError` when one item cannot be converted) with
`raise ... from err`. A `ConnectorError` records itself when it is created, and
`report_connector_errors` raises all the errors of a run at its end so that pycti sends them to
OpenCTI. A top-level `except Exception` in a decorated callback must log and re-raise. See
`connectors-sdk/docs/HOW_TO_Handle_errors_in_connectors.md`.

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
