# OpenCTI Harfanglab Incidents External Import Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Harfanglab Incidents connector imports security alerts and threats from Harfanglab EDR into OpenCTI as incidents, case incidents, indicators, and observables.

## Table of Contents

- [OpenCTI External Ingestion Harfanglab Incidents Connector](#opencti-external-ingestion-harfanglab-incidents)
    - [Introduction](#introduction)
    - [Installation](#installation)
        - [Requirements](#requirements)
    - [Configuration variables](#configuration-variables)
    - [Deployment](#deployment)
        - [Docker Deployment](#docker-deployment)
        - [Manual Deployment](#manual-deployment)
    - [Usage](#usage)
    - [Debugging](#debugging)
    - [Additional information](#additional-information)

## Introduction

This connector allows organizations to feed OpenCTI using **Harfanglab EDR** knowledge.

The graph below describes all the different entities that can be created and/or updated by the connector in OpenCTI from
Harfanglab's alert and threats.

```mermaid
graph LR
    subgraph Harfanglab
        direction TB
        HarfanglabThreat[Threat]
        HarfanglabAlert[Alert]
    end

    subgraph OpenCTI
        direction TB
        subgraph Events
            direction TB
            OpenCTIIncident[Incident]
            OpenCTISighting[Sighting]
        end
        subgraph Observations
            direction TB
            OpenCTIIndicator[Indicator]
            OpenCTIObservable[Observable]
        end
        subgraph Cases
            direction TB
            OpenCTICaseIncident[CaseIncident]
        end
        subgraph Analyses
            direction TB
            OpenCTINote[Note]
        end
        subgraph Techniques
            direction TB
            OpenCTIAttackPattern[AttackPattern]
        end
    end

%% Threat includes Alert
    HarfanglabThreat -.->|has many| HarfanglabAlert
%% Threat generates Case Incident and Note
    HarfanglabThreat ==> OpenCTICaseIncident & OpenCTINote
%% Alert generates Incident and Observables
    HarfanglabAlert ==>|looping over found IOCs| OpenCTISighting & OpenCTIIncident
%% Relationships between Incident and Observable
    OpenCTIIncident -.->|related to| OpenCTIObservable
%% Relationships between Indicator and Observable
    OpenCTIIndicator <-.-|based on| OpenCTIObservable
%% Relationships between Incident and AttackPattern
    OpenCTIIncident -.->|uses| OpenCTIAttackPattern
%% References
    OpenCTINote -.->|references| OpenCTICaseIncident
    OpenCTICaseIncident -.->|references| OpenCTIIncident
    OpenCTISighting -.->|references| OpenCTIIndicator
```

This connector leverages OpenCTI connector *scheduler*, so it imports Harfanglab alerts and/or threats and create
corresponding entities
in OpenCTI at a defined periodicity.

```mermaid
flowchart LR
    A[Harfanglab] -->|get data periodically| B(Connector)
    B --> C{Process STIX bundle}
    C -->|dispatch| D1[worker]
    C -->|dispatch| D2[worker]
    C -->|dispatch| D3[worker]
    D1 & D2 & D3 -->|ingest| E(OpenCTI)
```

## Installation

### Requirements

- OpenCTI Platform >= 6.4
- HarfangLab Threat Response >= 2.X.X
- pycti >= 6.4.X

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or
in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Before building the Docker container, you need to set the version of pycti in `requirements.txt` equal to whatever
version of OpenCTI you're running. Example, `pycti==7.260227.0`. If you don't, it will take the latest version, but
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

Then, start the connector from harfanglab-incidents/src:

```shell
python3 main.py
```

## Usage

After Installation, the connector should require minimal interaction to use, and should update automatically at a
regular interval specified in your `docker-compose.yml` or `config.yml` in `duration_period`.

However, if you would like to force an immediate download of a new batch of entities, navigate to:

`Data management` -> `Ingestion` -> `Connectors` in the OpenCTI platform.

Find the connector, and click on the refresh button to reset the connector's state and force a new
download of data by re-running the connector.

## Debugging

The connector can be debugged by setting the appropiate log level.
Note that logging messages can be added using `self.helper.connector_logger,{LOG_LEVEL}("Sample message")`, i.
e., `self.helper.connector_logger.error("An error message")`.
