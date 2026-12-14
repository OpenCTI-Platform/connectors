# OpenCTI RST Threat Library Connector

Imports intrusion sets, malware, tools and campaigns from the **RST Cloud Threat Library** into OpenCTI.

Table of Contents

- [OpenCTI RST Threat Library Connector](#opencti-rst-threat-library-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Behavior](#behavior)
  - [Debugging](#debugging)

## Introduction

The connector reads `GET /threat-objects/<type>` of the RST Cloud API for each configured object type
(`intrusion-sets`, `malware`, `tools`, `campaigns`) and sends the objects to OpenCTI.
It only imports data. It never reads or changes data in OpenCTI.

An RST Cloud Threat Library API key is required. See the [RST Cloud website](https://www.rstcloud.com/rst-threat-library/).

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 7.261210.0
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

## Deployment

### Docker Deployment

Build a Docker image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-rst-threat-library:latest
```

Replace the environment variables in `docker-compose.yml` with the values of your environment, then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample` and replace the `ChangeMe` values.

Install the dependencies, preferably in a virtual environment:

```shell
pip3 install -r src/requirements.txt
```

Then start the connector from the `src` directory:

```shell
python3 main.py
```

## Behavior

For each object type, the connector sends the objects in bundles of at most `page_size` objects.
Each bundle contains the author (`RST Cloud`), the TLP marking set in `CONNECTOR_TLP_LEVEL` and the objects.

- **Deterministic ids.** The STIX ids are built from the object name. The ids of RST Cloud are not used.
  Running the connector again updates the same objects. It does not create duplicates.
- **First run.** Only the objects modified in the last 30 days are imported (`import_since`, default `P30D`).
  To import the whole catalogue, set `import_since` to an early date, for example `2000-01-01`,
  or to `null` in `config.yml`.
- **Next runs.** The connector remembers the newest `modified` date of each object type.
  It asks RST Cloud only for the objects modified since this date.
- **Failures.** If the API fails, the run fails and nothing is saved. The next run starts again from the last
  successful checkpoint, so nothing is lost. If one object cannot be converted, it is skipped with a warning,
  and the checkpoint of its type is not moved. The next run tries it again.
- **Edits made in OpenCTI.** The connector does not set any confidence on the objects.
  OpenCTI decides if an update replaces the existing data, from the confidence level of the connector user.
- **Unset dates.** RST Cloud sends `1970-01-01` or `5138-11-16` when `first_seen` or `last_seen` is not set.
  These dates are not imported.

## Debugging

Set `CONNECTOR_LOG_LEVEL` to `debug` to see more details in the logs.
