# OpenCTI Flashpoint Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

This connector integrates Flashpoint with the OpenCTI platform.
It pulls various threat intelligence data from Flashpoint and imports it into OpenCTI, providing enhanced visibility into security threats.

See [Flashpoint API Documentation](https://flashpoint.io/resources/datasheets/ignite-platform-datasheet/) for more details.

## Table of Contents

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

The Flashpoint Connector for OpenCTI imports threat intelligence data from Flashpoint and maps it to relevant entities in the OpenCTI ecosystem.
This includes alerts, indicators, malware reports, vulnerabilities, and other intelligence, enhancing threat detection and response capabilities.  
Indicators are imported from Flashpoint Technical Intelligence API v2 (`/technical-intelligence/v2/indicators`).
See [Behavior](#behavior) for more details.

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- Flashpoint API access (API key required)

## Configuration variables

Configuration parameters can be provided in either **`config.yml`** file, **`.env`** file or directly as **environment variables** (e.g. from **`docker-compose.yml`** for Docker deployments).

Priority: **environment > YAML or .env > defaults**. Environment variables override the values of `config.yml` or `.env`.

### Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__)

⚠️ `FLASHPOINT_INTERVAL` (in minutes) is deprecated: use `CONNECTOR_DURATION_PERIOD` instead. When both are set, `CONNECTOR_DURATION_PERIOD` is used.

### Indicator filters

These settings reduce the volume of indicators imported from the Technical Intelligence API. Their values and defaults are described in the [configuration reference](./__metadata__/CONNECTOR_CONFIG_DOC.md); this section only adds how they behave. No filter is active by default.

- Filters are applied by the connector, before the conversion to STIX, and only to indicators fetched after they are set: indicators already imported are not removed.
- Values are case-insensitive. An invalid value, such as an unknown indicator type, prevents the connector from starting.
- The number of skipped indicators per filter is logged at the end of each run, and added to the message of the run's work in OpenCTI (Data > Ingestion > Connectors), e.g. `indicators skipped by filters: excluded_type=120, no_verdict=4`. A run where every fetched indicator is skipped still creates a work, to show these counts.
- The import cursor keeps advancing over skipped indicators, so a page where every indicator is skipped is not fetched again.
- `FLASHPOINT_INDICATOR_EXCLUDE_TYPES` also skips the related IoCs of the imported indicators. These related IoCs are not counted in the skipped indicators.
- When `FLASHPOINT_INDICATOR_IMPORT_RELATED_IOCS` is `false`, no indicator, observable or `related-to` relationship is created for related IoCs.
- `FLASHPOINT_INDICATOR_MIN_VERDICT`: an unknown verdict counts as no verdict. `extracted_config` indicators are never skipped for their verdict, because Flashpoint gives them all `informational`: use `FLASHPOINT_INDICATOR_EXCLUDE_TYPES` to skip them.
- `FLASHPOINT_INDICATOR_MAX_AGE` must be a positive duration. The age is computed at the time of the run.
- `FLASHPOINT_INDICATOR_REQUIRE_ATTRIBUTION`: a tag without a name (`malware:` or `actor:` alone) does not count.

## Deployment

### Docker Deployment

Before building the Docker container, ensure you have set the version of `pycti` in `requirements.txt` to match the version of OpenCTI you are running. For example, `pycti==6.3.8`. Failing to do so may result in initialization issues.

Build a Docker Image using the provided `Dockerfile`.

Example:

```shell
# Replace the IMAGE NAME with the appropriate value
docker build . -t [IMAGE NAME]:latest
```

Make sure to replace the environment variables in docker-compose.yml with the appropriate configurations for your environment. Then, start the docker container with the provided docker-compose.yml.

```shell
docker compose up -d
```

### Manual Deployment

At the connector root, create a _config.yml_ file based on the provided _config.yml.sample_, **or** a _.env_ file based on _.env.sample_.

Replace the configuration variables (especially the "ChangeMe" variables) with the appropriate configurations for your environment.

Install the required Python dependencies from the `src` directory (preferably in a virtual environment):

```shell
pip install -r requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python main.py
```

## Usage

After installation, the connector requires minimal interaction and should update automatically at a regular interval specified in your _docker-compose.yml_ or _config.yml/.env_ under `CONNECTOR_DURATION_PERIOD` (`connector.duration_period` in _config.yml_).

To force an immediate download of a new batch of entities, navigate to:

Data management -> Ingestion -> Connectors in the OpenCTI platform.

Find the connector and click on the refresh button to reset the connector's state and force a new download of data by re-running the connector.

## Behavior

This connector supports importing different categories of data from Flashpoint, each of which can be enabled and configured independently.

### Alert

Flashpoint Alerts encompass a wide range of security notifications delivered by Flashpoint, covering potential threats, vulnerabilities, and notable activity throughout various sources in threat intelligence.
These may include emerging malware campaigns, exploitation of specific CVEs, targeted attacks, or other critical issues relevant to your organization.

The import of Flashpoint Alerts can be individually enabled or disabled. You can fetch alerts from a specific start date and apply filters such as alert type, severity, or other properties according to your needs.

#### Mapping to OpenCTI entities:

```mermaid
graph LR
    subgraph Flashpoint
        direction TB
        FlashpointAlert[Alerts]
    end

    subgraph OpenCTI
        direction LR
        OpenCTIIncident[STIX Incident]
        OpenCTIChannel[Custom  Channel]
        OpenCTIMediaContent[Custom Media Content]
        OpenCTIExternalReference[STIX External Reference]
    end

    %% Relationships
    FlashpointAlert --> OpenCTIIncident --> OpenCTIExternalReference

    %% Relationships to incidents
    OpenCTIIncident -- uses --> OpenCTIChannel
    OpenCTIChannel -- publishes --> OpenCTIMediaContent
    OpenCTIMediaContent -- related-to --> OpenCTIIncident
```

#### Relevant documentation:

- https://docs.flashpoint.io/flashpoint/docs/setting-notifications
- https://docs.flashpoint.io/flashpoint/reference/alert-management-notifications-api-documentation

### Report

Flashpoint Reports provide in-depth intelligence analyses written by Flashpoint analysts.
These reports may cover threat actor profiles, malware deep-dives, sector-specific risks, investigations, or strategic overviews.

The connector allows you to selectively enable report import. You can retrieve reports from a specific date onward, and filter by topics, tags, target industries, or classification level where supported.

#### Mapping to OpenCTI entities:

```mermaid
graph LR
  subgraph Flashpoint
    direction TB
    FlashpointReport[Reports]

  end

  subgraph OpenCTI
    direction LR
    OpenCTIReport[STIX Report]
    OpenCTIThreatActor[STIX Threat Actor]
    OpenCTIIntrusionSet[STIX Intrusion Set]
    OpenCTIMalware[STIX Malware]
    OpenCTIAttackPattern[STIX Attack Pattern]
    OpenCTICountry[STIX Country]
    OpenCTIRegion[STIX Region]
    OpenCTISector[STIX Sector]
    OpenCTITool[STIX Tool]
    OpenCTIExternalReference[STIX External Reference]
  end

%% Relationships
  FlashpointReport --> OpenCTIReport --> OpenCTIExternalReference

%% Relationships to reports
  OpenCTIReport -- references --> OpenCTIAttackPattern
  OpenCTIAttackPattern -- uses --> OpenCTIIntrusionSet & OpenCTIThreatActor & OpenCTIMalware
  OpenCTIIntrusionSet & OpenCTIThreatActor -- uses --> OpenCTIMalware
  OpenCTIIntrusionSet & OpenCTIThreatActor -- uses --> OpenCTITool
  OpenCTIIntrusionSet & OpenCTIThreatActor & OpenCTIMalware -- targets --> OpenCTICountry & OpenCTIRegion & OpenCTISector

```

#### Relevant documentation:

- https://docs.flashpoint.io/flashpoint/docs/intelligence-reports
- https://docs.flashpoint.io/flashpoint/reference/fireapireportssearch

### Communities

Flashpoint Communities Intelligence provides access to intelligence collected from a wide range of closed sources, including illicit communities, forums, chat services, and other underground platforms.
This module offers valuable insights into threat actor discussions, cybercriminal activities, and emerging trends within these communities.

The import of Communities Intelligence data can be enabled or disabled independently.
Data can be retrieved from a specific start date, and you can apply filters such as keyword, threat actor, or community type to tailor the collected intelligence to your organization’s needs.

#### Mapping to OpenCTI entities:

```mermaid
graph LR
    subgraph Flashpoint
        direction TB
        FlashpointCommunity[Communities]
    end

    subgraph OpenCTI
        direction LR
        OpenCTIChannel[Custom Channel]
        OpenCTIMediaContent[Custom Media Content]
        OpenCTIExternalReference[STIX External Reference]
    end

    %% Relationships
    FlashpointCommunity --> OpenCTIChannel --> OpenCTIExternalReference

    %% Relationships to communities
    OpenCTIChannel -- publishes --> OpenCTIMediaContent
```

#### Relevant documentation:

- https://docs.flashpoint.io/flashpoint/reference/context_view_handler_v1_communities__id__context_get

### Indicators

Indicators are collected from Flashpoint Technical Intelligence API v2 endpoint `/technical-intelligence/v2/indicators`.
The connector performs incremental ingestion using `modified_at` and maps each compatible IoC to STIX Indicators and observables in OpenCTI.

Only the `type:` tags of the sightings (`type:backdoor`, `type:trojan`, ...) are imported as labels of the Indicators and observables, plus a `dga` label on the network observables that an extracted malware configuration lists under a DGA key. The other tags (`port:`, `mutex:`, `certificate:`, ...) are not sent as labels; `actor:` and `malware:` tags become Intrusion Sets and Malware instead.

> **Note — Labels created by earlier versions:**
> Earlier versions sent every sighting tag as a label. OpenCTI never removes a label when an object is updated, so these labels stay on the objects already imported. To clean them up, delete them in *Settings > Taxonomies > Labels*.

> **Note — Migration from MISP-based ingestion:**  
> Previous versions of this connector used a MISP-feed approach to ingest indicators, storing state under `misp_last_run` / `misp_last_event` keys.
> The connector now automatically migrates: on first run after upgrade, if no `indicators_last_modified` state exists, it falls back to the legacy `misp_last_run` value to avoid re-importing all indicators from `import_start_date`.
> Legacy state keys are cleaned up after the first successful run.

#### Indicators Score Mapping

Flashpoint Indicators are ingested into OpenCTI with the following score mapping applied to the `x_opencti_score` field:

| Flashpoint Score | OpenCTI Score |
|------------------|---------------|
| Informational    | `60`          |
| Suspicious       | `80`          |
| Malicious        | `100`         |

#### Extracted malware configurations

Indicators of type `extracted_config` carry the configuration extracted from a malware sample (a JSON object whose keys vary from one family to another).
They are not imported as STIX Indicators, since the raw JSON is not a usable detection pattern. Instead the connector creates:

- the **Malware** families found in the `malware:` tags of the sightings;
- **observables** for the network endpoints of the config (`Hosts`, `Domains`, `Server`, `host`, `ip`, `gateway`, `c2`, `c2s`, `dga_c2s`, `urls`, ...), linked to the Malware with a `communicates-with` relationship. A URL made only of a scheme and a host (no path or query) is imported as a Domain-Name or an IP address. Endpoints listed under `dga_c2s` are labeled `dga`: such domains are short-lived by nature;
- a **Note** attached to the Malware and the observables, listing the other parameters of the config (ports, mutex, keys, certificate, ...).

> **Warning — false positives:**  
> IP addresses are always imported, but Domain-Name and URL observables are only created when `FLASHPOINT_IMPORT_EXTRACTED_CONFIG_DOMAINS_URLS` is set to `true` (default: `false`).
> The endpoint lists of some families mix real C2 servers with legitimate domains (for example, the C2 list of Berbew contains `kaspersky.ru`).
> When enabled, review the resulting `communicates-with` relationships before using them for detection or blocking.

#### MITRE ATT&CK techniques

When an indicator carries `mitre_attack_ids`, the connector creates the matching **Attack Patterns** and links them to the Malware family (or, when there is none, to the Intrusion Set) tagged on the indicator, with a `uses` relationship. They are not linked to the Indicator itself.

> **Warning — ambiguous ownership:**  
> The techniques in the payload are the profile of only one of the tagged families or actors, and the payload does not say which one.
> Techniques are therefore only imported when the indicator has exactly one owner (a single Malware family, or no Malware and a single Intrusion Set).
> With several families or actors, no Attack Pattern is created for that indicator, rather than attributing techniques to the wrong entity.

#### Relevant documentation:

- https://docs.flashpoint.io/flashpoint/reference/list_indicators_technical_intelligence_v2_indicators_get

### CCM Alerts

Flashpoint CCM is a specific module provided by Flashpoint that detect some employees credentials leakage.
For each credentials identified in dark web marketplaces or coming from information stealer, an alert is raised.

The import of CCM alerts can be enabled/disabled, retrieved from a specific date and filtered by "freshness".

#### Mapping to OpenCTI entities:

```mermaid
graph LR
    subgraph Flashpoint
        FlashpointCCMAlert[CCMAlerts]
    end

    subgraph OpenCTI
        OpenCTIEMail[STIX Email]
        OpenCTIDomain[STIX Domain Name]
        OpenCTIUrl[STIX URL]
        OpenCTIUserAccount[STIX User Account]
        OpenCTIMalware[STIX Malware]
        OpenCTIIncident[STIX Incident]
    end

    %% Relationships
    FlashpointCCMAlert --> OpenCTIIncident

    %% Relationships to incidents
    OpenCTIEMail -- related-to --> OpenCTIIncident
    OpenCTIDomain -- related-to --> OpenCTIIncident
    OpenCTIUrl -- related-to --> OpenCTIIncident
    OpenCTIUserAccount -- related-to --> OpenCTIIncident
    OpenCTIMalware -- related-to --> OpenCTIIncident
```

#### Relevant documentation:

- https://docs.flashpoint.io/flashpoint/docs/configure-enterprise-credentials-alerts
- https://docs.flashpoint.io/flashpoint/docs/analyzing-compromised-credentials
- https://docs.flashpoint.io/flashpoint/reference/common-use-cases-2#retrieve-compromised-credential-breaches-from-the-last-week

## Troubleshooting

- ### No Compromised Credential Monitoring Alerts ingested
  If the connector does not import any CCM Alerts (aka Compromised Credential Sightings),
  please double-check that `FLASHPOINT_IMPORT_CCM_ALERTS` is set to `true` (default is `false`).  
  If the import of the CCM Alerts is enabled, please try to get a fresh API token on [Flashpoint](https://app.flashpoint.io/tokens).
  Indeed, if the current API token has been created before the subscription to CCM Alerts has been activated,
  this token _might_ not authorize you to get any Compromised Credential Sightings from Flashpoint.

## Debugging

The connector can be debugged by setting the appropriate log level.
Note that logging messages can be added using `self.helper.connector_logger,{LOG_LEVEL}("Sample message")`, i.e., `self.helper.connector_logger.error("An error message")`.
