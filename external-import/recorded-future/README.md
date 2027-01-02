# OpenCTI Recorded Future Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Recorded Future connector imports threat intelligence from Recorded Future's Intelligence Cloud into OpenCTI.

## Table of Contents

- [OpenCTI Recorded Future Connector](#opencti-recorded-future-connector)
  - [Table of Contents](#table-of-contents)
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

Recorded Future provides real-time threat intelligence powered by machine learning. This connector imports analyst notes, risk lists, threat maps, signatures, and alerts from Recorded Future into OpenCTI, enabling correlation with your internal threat data.

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- Recorded Future account with API access
- Recorded Future API token

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

### OpenCTI environment variables

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
|---------------|------------|-----------------------------|-----------|------------------------------------------------------|
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

| Parameter         | config.yml      | Docker environment variable   | Default           | Mandatory | Description                                                                 |
|-------------------|-----------------|-------------------------------|-------------------|-----------|-----------------------------------------------------------------------------|
| Connector ID      | id              | `CONNECTOR_ID`                |                   | Yes       | A unique `UUIDv4` identifier for this connector instance.                   |
| Connector Name    | name            | `CONNECTOR_NAME`              | Recorded Future   | No        | Name of the connector.                                                      |
| Connector Scope   | scope           | `CONNECTOR_SCOPE`             |                   | Yes       | Comma-separated observable types to import.                                 |
| Log Level         | log_level       | `CONNECTOR_LOG_LEVEL`         | error             | No        | Determines the verbosity of the logs: `debug`, `info`, `warn`, or `error`.  |
| Duration Period   | duration_period | `CONNECTOR_DURATION_PERIOD`   | PT24H             | No        | Time interval between connector runs in ISO 8601 format.                    |

### Connector extra parameters environment variables

| Parameter                               | config.yml                                     | Docker environment variable                               | Default             | Mandatory | Description                                                                 |
|-----------------------------------------|------------------------------------------------|-----------------------------------------------------------|---------------------|-----------|-----------------------------------------------------------------------------|
| Token                                   | recorded_future.token                          | `RECORDED_FUTURE_TOKEN`                                   |                     | Yes       | Recorded Future API token.                                                  |
| Initial Lookback                        | recorded_future.initial_lookback               | `RECORDED_FUTURE_INITIAL_LOOKBACK`                        | 240                 | Yes       | Hours to look back on initial run (alerts and analyst notes).               |
| TLP                                     | recorded_future.tlp                            | `RECORDED_FUTURE_TLP`                                     | amber+strict        | Yes       | TLP marking for imported data.                                              |
| Pull Analyst Notes                      | recorded_future.pull_analyst_notes             | `RECORDED_FUTURE_PULL_ANALYST_NOTES`                      | true                | No        | Import analyst notes.                                                       |
| Last Published Notes                    | recorded_future.last_published_notes           | `RECORDED_FUTURE_LAST_PUBLISHED_NOTES`                    | 24                  | No        | Deprecated, ignored: see Analyst notes checkpoint below.                    |
| Topic                                   | recorded_future.topic                          | `RECORDED_FUTURE_TOPIC`                                   |                     | No        | Filter notes by topic.                                                      |
| Insikt Only                             | recorded_future.insikt_only                    | `RECORDED_FUTURE_INSIKT_ONLY`                             | true                | No        | Only import Insikt Group notes.                                             |
| Pull Signatures                         | recorded_future.pull_signatures                | `RECORDED_FUTURE_PULL_SIGNATURES`                         | false               | No        | Import detection signatures.                                                |
| Person to Threat Actor                  | recorded_future.person_to_ta                   | `RECORDED_FUTURE_PERSON_TO_TA`                            | false               | No        | Convert person entities to threat actors.                                   |
| Threat Actor to Intrusion Set           | recorded_future.ta_to_intrusion_set            | `RECORDED_FUTURE_TA_TO_INTRUSION_SET`                     | false               | No        | When true, maps all Threat Actor entities to Intrusion Sets.               |
| Risk as Score                           | recorded_future.risk_as_score                  | `RECORDED_FUTURE_RISK_AS_SCORE`                           | true                | No        | Use RF risk score as OpenCTI score.                                         |
| Risk Threshold                          | recorded_future.risk_threshold                 | `RECORDED_FUTURE_RISK_THRESHOLD`                          | 60                  | No        | Minimum risk score (0-100) of the Analyst Notes indicators (IP, domain, URL, hash). Lower or unscored indicators are skipped. `0` disables the filtering. |
| Analyst Notes Guess Relationships       | recorded_future.analyst_notes_guess_relationships | `RECORDED_FUTURE_ANALYST_NOTES_GUESS_RELATIONSHIPS`    | false               | No        | Infer relationships from notes.                                             |
| Analyst Notes Include Context Entities  | recorded_future.analyst_notes_include_context_entities | `RECORDED_FUTURE_ANALYST_NOTES_INCLUDE_CONTEXT_ENTITIES` | false     | No        | Also import entities referenced only in a note's context (can be noisy).    |
| Pull Risk List                          | recorded_future.pull_risk_list                 | `RECORDED_FUTURE_PULL_RISK_LIST`                          | false               | No        | Import risk list data.                                                      |
| Risk Rules as Label                     | recorded_future.riskrules_as_label             | `RECORDED_FUTURE_RISKRULES_AS_LABEL`                      | false               | No        | Convert risk rules to labels.                                               |
| Risk List Threshold                     | recorded_future.risk_list_threshold            | `RECORDED_FUTURE_RISK_LIST_THRESHOLD`                     | 70                  | No        | Minimum risk score (0-100) for risk list import, for every list without a threshold of its own. `0` imports all entities. |
| Risk List Threshold IP                  | recorded_future.risk_list_threshold_ip         | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_IP`                  |                     | No        | Minimum risk score for the IP address risk list. Overrides `risk_list_threshold` when set. |
| Risk List Threshold Domain              | recorded_future.risk_list_threshold_domain     | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_DOMAIN`              |                     | No        | Minimum risk score for the domain risk list. Overrides `risk_list_threshold` when set. |
| Risk List Threshold URL                 | recorded_future.risk_list_threshold_url        | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_URL`                 |                     | No        | Minimum risk score for the URL risk list. Overrides `risk_list_threshold` when set. |
| Risk List Threshold Hash                | recorded_future.risk_list_threshold_hash       | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_HASH`                |                     | No        | Minimum risk score for the hash risk list. Overrides `risk_list_threshold` when set. |
| Risk List Threshold Vulnerability       | recorded_future.risk_list_threshold_vulnerability | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_VULNERABILITY`       |                     | No        | Minimum risk score for the vulnerability risk list. Overrides `risk_list_threshold` when set. |
| Risk List Related Entities              | recorded_future.risklist_related_entities      | `RECORDED_FUTURE_RISKLIST_RELATED_ENTITIES`               |                     | Cond.     | Entity types for relationships (required if pull_risk_list is true).        |
| Pull Threat Maps                        | recorded_future.pull_threat_maps               | `RECORDED_FUTURE_PULL_THREAT_MAPS`                        | false               | No        | Import threat maps.                                                         |
| Threat Maps Links Sources               | recorded_future.threat_maps_links_sources      | `RECORDED_FUTURE_THREAT_MAPS_LINKS_SOURCES`               | insikt              | No        | Limits the search based on the source type: technical links, links from Insikt notes or both. Leave an empty string or add 'technical,insikt' to fetch all. Allowed: technical or insikt. |
| **Alerts Configuration**                |                                                |                                                           |                     |           |                                                                             |
| Alert Enable                            | alert.enable                                   | `ALERT_ENABLE`                                            | false               | Yes       | Enable alert import.                                                        |
| Alert Default Severity                  | alert.default_opencti_severity                 | `ALERT_DEFAULT_OPENCTI_SEVERITY`                          | low                 | No        | Default severity for alerts.                                                |
| Alert Priority Only                     | alert.priority_alerts_only                     | `ALERT_PRIORITY_ALERTS_ONLY`                              | false               | No        | Only import priority alerts.                                                |
| **Playbook Alerts Configuration**       |                                                |                                                           |                     |           |                                                                             |
| Playbook Alert Enable                   | playbook_alert.enable                          | `PLAYBOOK_ALERT_ENABLE`                                   | false               | Yes       | Enable playbook alert import.                                               |
| Domain Abuse Threshold                  | playbook_alert.domain_abuse_threshold          | `PLAYBOOK_ALERT_SEVERITY_THRESHOLD_DOMAIN_ABUSE`          | Informational       | No        | Severity threshold for domain abuse.                                        |
| Identity Novel Exposures Threshold      | playbook_alert.identity_threshold              | `PLAYBOOK_ALERT_SEVERITY_THRESHOLD_IDENTITY_NOVEL_EXPOSURES` | Informational    | No        | Severity threshold for identity exposures.                                  |
| Code Repo Leakage Threshold             | playbook_alert.code_repo_threshold             | `PLAYBOOK_ALERT_SEVERITY_THRESHOLD_CODE_REPO_LEAKAGE`     | Informational       | No        | Severity threshold for code repo leakage.                                   |
| Third-Party Risk Threshold              | playbook_alert.severity_threshold_third_party_risk | `PLAYBOOK_ALERT_SEVERITY_THRESHOLD_THIRD_PARTY_RISK` | Informational | No        | Severity threshold for third-party risk.                                    |
| Playbook Alert Debug                    | playbook_alert.debug                           | `PLAYBOOK_ALERT_DEBUG`                                    | false               | No        | Enable debug mode for playbook alerts.                                      |

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-recorded-future:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-recorded-future:
    image: opencti/connector-recorded-future:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=Recorded Future
      - CONNECTOR_SCOPE=ipv4-addr,ipv6-addr,vulnerability,domain,url,StixFile
      - CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_DURATION_PERIOD=PT24H
      - RECORDED_FUTURE_TOKEN=ChangeMe
      - RECORDED_FUTURE_INITIAL_LOOKBACK=240
      - RECORDED_FUTURE_TLP=amber+strict
      - RECORDED_FUTURE_PULL_ANALYST_NOTES=True
      - RECORDED_FUTURE_LAST_PUBLISHED_NOTES=24
      - RECORDED_FUTURE_INSIKT_ONLY=True
      - RECORDED_FUTURE_RISK_AS_SCORE=True
      - RECORDED_FUTURE_RISK_THRESHOLD=60
      - ALERT_ENABLE=False
      - PLAYBOOK_ALERT_ENABLE=False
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

The connector fetches threat intelligence from Recorded Future's API and imports it as STIX 2.1 objects.

### Data Flow

```mermaid
graph LR
    subgraph Recorded Future
        direction TB
        AnalystNotes[Analyst Notes]
        RiskLists[Risk Lists]
        ThreatMaps[Threat Maps]
        Signatures[Signatures]
        Alerts[Alerts]
    end

    subgraph OpenCTI
        direction LR
        Report[Report]
        Indicator[Indicator]
        Observable[Observable]
        Incident[Incident]
        ThreatActor[Threat Actor]
    end

    AnalystNotes --> Report
    RiskLists --> Indicator
    RiskLists --> Observable
    ThreatMaps --> ThreatActor
    Signatures --> Indicator
    Alerts --> Incident
```

### Analyst notes

Analyst Notes are notes which include analysis and insights from Insikt Group research or the organization's notes.

#### Initial population

For the first run of the connector, the connector will import Analyst Notes from Recorded Future's [Insikt Group research](https://www.recordedfuture.com/research).

#### Analyst notes checkpoint

The first run fetches the notes published in the last `initial_lookback` hours. The connector
then stores the most recent `published` date of the notes it processed (`last_analyst_notes_published`
in the connector state), and each following run fetches the notes published since that date
minus one hour, whatever the time elapsed between runs. The hour of overlap catches a note that
Recorded Future makes available after its `published` date; the notes of that hour are processed
again, and report IDs are deterministic, so this creates no duplicate.

A note published after the checkpoint but before the previous run started, which that run did
not return, was made available late: it is logged at `warning` level ("Note indexed after its
published date"). A note made available more than one hour late, with a `published` date before
the checkpoint, is not fetched. Adding a topic or disabling `insikt_only` also logs this warning
for the notes of the new scope published in that interval, which are imported normally.

- A run that fails (Recorded Future API error, bundle not sent) does not move the checkpoint:
  the next run fetches the same notes again.
- A note that fails to convert to STIX, or has no valid `published` date, is skipped, logged at
  `warning` level and not fetched again once the checkpoint has moved past it.
- A note whose lookup, PDF or detection rule returns a client error (4xx other than 408 or 429)
  is imported without its events, its PDF or its rule, with a `warning` log. A server error, a
  timeout or a rate limit, there or on a risk score request, fails the run, which is retried.
- A first run that fails keeps its start date, so the retry covers the same range.
- A note modified after its publication keeps its `published` date and is not fetched again.
- The checkpoint is shared by all topics: a topic added to `topic` later only gets the notes
  published after the checkpoint.
- A deployment upgraded from a version without this checkpoint starts from its last analyst
  notes run.

Example of connector logs:

_TLP: green_

_pull_signatures: True_

_insikt_only: True_

![RF logs](./__docs__/media/rf-logs.png)

Each Analyst Note is converted into a STIX2 report. The report contains STIX2 SDOs that are converted as per below

- Note Title and Content -> STIX2 report content
- Topic -> STIX2 report labels
- Validation URLs -> STIX2 report external references
- Note Entities -> Indicator, Observables, Threat Actors or other corresponding SDOs
- Detection Rules -> Indicators

For Note entities, the following Recorded Future Entity types are supported:

- IpAddress
- InternetDomainName
- URL
- Hash
- MitreAttackIdentifier
- Company
- Person
- Organization
- Malware
- Vulnerability
- Software
- Location: Country, City, Administrative-Area
- Sector
- Campaign
- Threat Actor

> **Note — Primary vs Related entities.**
>
> In the Recorded Future portal, an Analyst Note separates its entities into two categories:
>
> - Primary Entities: "Entities directly involved or targeted in the reported activity".
> - Related Entities: "Associated, but not directly involved in the reported activity".
>
> This connector **only imports the Primary Entities**. The Related entities are intentionally
> not ingested, because entities that are merely *associated* — not directly involved —
> carry a high risk of false positives.
>
> As a result, a Report created in OpenCTI may contain fewer entities than the same note shows
> in the Recorded Future portal — this is expected behavior, not a bug.

> **Note — Risk threshold filtering.**
>
> The `risk_threshold` parameter (`RECORDED_FUTURE_RISK_THRESHOLD`) applies to the indicators
> of Analyst Notes only (IP address, domain, URL and hash). Risk lists use `risk_list_threshold`.
>
> - It is active by default, with a value of `60`: when the parameter is not set, indicators are filtered.
> - An indicator whose risk score is below the threshold, or which has no risk score in Recorded
>   Future (unknown to the risk API), is not imported. As a result, a Report created in OpenCTI
>   may contain fewer indicators than the same note shows in the Recorded Future portal.
> - The risk score is read when the note is processed, which happens once (see the analyst notes
>   checkpoint below). After that the note is not processed again, so a later change of the score is not picked up:
>   an indicator skipped at that time is not imported afterwards from that note (see the
>   Recorded Future
>   [Risk History API](https://support.recordedfuture.com/hc/en-us/articles/37383892573459-Risk-History-API)
>   for the history of a risk score).
> - Each skipped indicator is logged at `info` level, with the note id, the indicator, its type,
>   its risk score and the threshold. Set `CONNECTOR_LOG_LEVEL` to `info` or `debug` to see these logs.
> - Set the threshold to `0` to disable the filtering and import all indicators, including those
>   with a risk score of 0 or without any risk score. In that case, the risk score is only
>   requested from Recorded Future when `risk_as_score` is `true`.
> - An empty `RECORDED_FUTURE_RISK_THRESHOLD` environment variable is ignored and keeps the default
>   `60`, whereas a `risk_threshold:` key left without a value, or set to `null`, in `config.yml`
>   disables the filtering, like `0` (a quoted empty string `''` is not `null` and fails validation).
>
> **Warning — risk score of 0.** A Recorded Future risk score of 0 is sent as an OpenCTI score of 0
> (previously no score was sent and the platform defaulted to 50). With indicator decay enabled,
> such indicators are revoked at creation, since 0 is at or below the decay revoke score. This
> applies to Analyst Notes indicators with `risk_as_score` enabled and a threshold of `0` or `null`,
> and to risk lists with a `null` `risk_list_threshold`. An empty or non-numeric `Risk` value in a
> risk list sends no score. A later import of the same indicator without a score (`risk_as_score`
> turned off, or a score the risk API no longer returns) resets its score to the platform default
> of 50 and un-revokes it.

The connector creates the following relationships between imported entities:

![mapping relationships](./__docs__/media/mapping-relationships.png)

Example of result in the OpenCTI platform Report knowledge graph:

![Knowledge graph](./__docs__/media/analystnote-graph.png)

Give a value for the `interval` (config.yml for local deployment) or `RECORDED_FUTURE_INTERVAL` (docker-compose.yml file for deployment with Docker containers) allows you to pull Analyst Notes at regular intervals and retrieve notes from the last published date.

#### Verification

To verify that Analyst Notes have downloaded, navigate to the `Analyses` -> `Reports` tab in the OpenCTI Platform. You should see new reports authored by the Identity Recorded Future. Click on those reports to see the details and on `Knowledge` to see the context for that Note.

Example of result in the OpenCTI platform `Analyses` -> `Reports` and selecting one report:

![Example of report](./__docs__/media/rf-reports.png)

### Risk Lists

Recorded Future comes equipped with five Recorded Future Risk Lists, which serve to correlate and enhance event data. These lists include:

- IP addresses
- Domain names
- URLs
- File hashes
- Vulnerabilities (primarily CVEs)

Subscribers who have API access can retrieve lists of entities that have been assigned risk scores by Recorded Future by utilizing the Connect API calls.

Every item in a Risk List, whether it's an IP address, domain, or another element, comes with a risk score and the details that influenced that score. Additionally, having Fusion access enables the customization of Risk Lists.

The vulnerability risk list is only imported when the subscription includes the Recorded Future vulnerability module.

#### Initial population

The connector allows you to pull STIX formatted risk lists selected by risk score and indicators with risk score >= 65 are included in the list.

#### Risk score thresholds

`risk_list_threshold` (`RECORDED_FUTURE_RISK_LIST_THRESHOLD`, default `70`) is the minimum risk score
of the entities imported from the risk lists. Each risk list can have its own threshold, which
overrides `risk_list_threshold` for that list only:

| Risk list     | Parameter                           | Environment variable                                |
|---------------|-------------------------------------|-----------------------------------------------------|
| IP addresses  | `risk_list_threshold_ip`            | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_IP`            |
| Domains       | `risk_list_threshold_domain`        | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_DOMAIN`        |
| URLs          | `risk_list_threshold_url`           | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_URL`           |
| File hashes   | `risk_list_threshold_hash`          | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_HASH`          |
| Vulnerabilities | `risk_list_threshold_vulnerability` | `RECORDED_FUTURE_RISK_LIST_THRESHOLD_VULNERABILITY` |

For example, to keep a strict threshold on indicators but import every vulnerability of the list:

```yaml
recorded_future:
  risk_list_threshold: 70
  risk_list_threshold_vulnerability: 0
```

- A list without a threshold of its own uses `risk_list_threshold`. A `null` `risk_list_threshold`
  disables the filtering for those lists.
- `0` imports every entity of the list, including those with an empty or non-numeric risk score.
- Risk lists are imported incrementally: a run only imports the entities whose `LastSeen` is
  after the previous run. Lowering a threshold therefore does not import the entities excluded
  before, unless the connector state is reset (see [Usage](#usage)), which re-imports everything.
- The thresholds only filter the content of the files provided by Recorded Future, which are
  already limited by Recorded Future: about 100,000 entities per list, and only entities with a
  risk score of 65 or more in the vulnerability list. A threshold of `0` cannot import
  vulnerabilities below that score.
- Each skipped entity is logged at `info` level with its risk list, its risk score and the threshold.

The following fields are included with each Risk List:

- `Name` as the value for OpenCTI IoC
- `Risk` as the score of IoC
- `RiskRules` and `RuleCriticality` will be added ***in description*** of IoC, they define the rule triggered by the IoC and the severity of the criticality score
- `FirstSeen` as the date when the IoC was first seen
- `LastSeen` as the date when the IoC was last seen
- `Links` as related entities to the IoC

One notable aspect of `RiskRules` and `RuleCriticality` is that while rule severity ranges from 1 to 4, the connector specifically includes in its descriptions only those rules rated as 3-Malicious and 4-Very Malicious. It is possible to add `RiskRules` as labels using the `riskrules_as_label: True` parameter, allowing you to filter based on them.

Example of the result in the description for an Indicator:

*pull_risk_list: True*

![IOC description](./__docs__/media/rf-ioc-description.png)

If `pull_risk_list` is `True`, the `risk_list_interval` is **REQUIRED** and the `risk_list_related_entities` is **REQUIRED** (at least one value must be set). This configuration allows you to choose the context that you would like to import related to the targeting IP, Domain, Hash file or URL between: "Malware", "Hash", "URL", "Threat Actor", "MitreAttackIdentifier".

For example, if you want to perform an investigation on an indicator:

![RF IOC related entities](./__docs__/media/rf-risklist-related-entities.png)

Risk Lists and Analyst Notes can be retrieved simultaneously by the connector.

Setting `risk_list_interval` (config.yml for local deployment) or `RECORDED_FUTURE_RISK_LIST_INTERVAL` (docker-compose.yml for deployment with Docker containers) allows you to pull Risk Lists at regular intervals. NB: Risk Lists are updated every 12 hours by Recorded Future, so there is no benefit in fetching them more frequently than that.

#### Verification

To verify that Risk Lists have been imported, navigate to the `Observations` -> `Indicators` tab in the OpenCTI Platform. You should see new indicators authored by the Identity Recorded Future. Click on those indicators to see the details, and on `Knowledge` to see the relationships with the related entities configured.

An example of the expected result:

![RF IOC knowledge](./__docs__/media/rf-risklist-knowledge.png)

### Threat Maps

Threat Maps provides a structured, repeatable method of identifying and prioritizing Threat Actors or Malware relevant to your enterprise and plotting them based on their values for potential intent and estimated opportunity.

These Threat Maps are based on your configured watchlist for example for the Industry Watch List check industry entities associated with the organization per Recorded Future ontologies.

The connector will import all `Threat Actors` and all `Malware` from the related threat maps.

#### Initial population

Pulling threat maps is Optional. If `pull_threat_maps` is `True`, the `threat_maps_interval` is **REQUIRED**.

Give a value for the `threat_maps_interval` (config.yml for local deployment) or `RECORDED_FUTURE_THREAT_MAPS_INTERVAL` (docker-compose.yml file for deployment with Docker containers) allows you to pull Threat Maps at regular intervals.

The connector will import all Malware and Threat Actors with their context.

Threat Actors will be registered as `Intrusion Set` entities.
Persons flagged as threat actors in the links of a malware are registered as `Threat Actor Individual` entities.

Example of result for an Intrusion Set:

![RF Threat Maps Intrusion Set](./__docs__/media/rf-threatmaps-is.png)

Example of result if you want to perform an investigation on an intrusion set and see the context:

![RF Threat Maps relationships](./__docs__/media/rf-threatmaps-relationship.png)

#### Verification

To verify that Risk Lists have been imported, navigate to the `Threats` -> `Intrusion Set` tab in the OpenCTI Platform. You should see new intrusion sets authored by the Identity Recorded Future. Click on those intrusion sets to see the details, and on `Knowledge` to see the relationships with the related entities configured.

#### Threat Maps known issues

You may find the following error:

```{"timestamp": "2025-03-15T09:05:10.734479Z", "level": "ERROR", "name": "Recorded Future", "message": "[API] Error while fetching data from https://api.recordedfuture.com/links/search: 400 Client Error: Bad Request for url: https://api.recordedfuture.com/links/search", "exc_info": "Traceback (most recent call last):\n  File \"C:\\Users\\helen\\IdeaProjects\\connectors\\external-import\\recorded-future\\src\\rflib\\rf_client.py\", line 203, in get_entities_links\n    res.raise_for_status()\n  File \"C:\\Users\\helen\\IdeaProjects\\opencti\\venv312\\Lib\\site-packages\\requests\\models.py\", line 1024, in raise_for_status\n    raise HTTPError(http_error_msg, response=self)\nrequests.exceptions.HTTPError: 400 Client Error: Bad Request for url: https://api.recordedfuture.com/links/search", "taskName": null, "attributes": {"error_response": "Number of input entities is limited to 100"}}```

The Links API doesn't allow more than 100 links between entities.

The connector will retrieve only the 100 first links.


### Alerts

Also known as Classic Alerts (or "Basic" Alerts), these are essentially saved searches that run periodically on the Recorded Future database. For example, a classic alert could search for all typosquats of a specific domain, run on a schedule (e.g., every hour), and return all detected typosquats along with some associated raw data from that timeframe.

- They are highly flexible and can be customized to search for virtually anything in the Recorded Future database.
- Many prebuilt classic alerts are available, but their functionality is limited to simple searches and raw data retrieval.

#### Prerequisites

To use Classic Alerts, you need to have a Recorded Future account with the appropriate permissions.

Then, you need to configure your watchlist in the Recorded Future platform.

![rf watchlist](./__docs__/media/rf-watchlist.png)

Check your Alerting Rules activation

![rf alerting rules](./__docs__/media/rf-alerting-rules.png)

And if you want to have priority alerts, you need to check the box

![priority alerts](./__docs__/media/rf-priority-alerts.png)

#### Initial population

Pulling Alerts is Optional. If pulling alerts is enabled, you can choose whether if you want priority alerts only or not.

Pulling Alerts from Recorded Future will create an Incident.

Example of result for an Incident:
![incident view](./__docs__/media/rf-alert-1.png)

Here the result for related entities:
![incident entities](./__docs__/media/rf-alert-2.png)

And notes will be added as well:
![incident notes](./__docs__/media/rf-alert-3.png)

### Playbook Alerts

Playbook Alerts are more advanced and tailored to specific use cases. They provide enriched data and deeper context to streamline incident triage. For instance, in the case of a "Domain Abuse" Playbook Alert (focused on typosquatting), the output would include:

- DNS Records: Detailed DNS information for the domain.
- Screenshots: A screenshot of the detected domain.
- AI Analysis: An automated analysis that identifies elements like company logos, login pages, and other key indicators on the screenshot.
- Tags and Severity Levels: Automatically generated based on the enriched data and criteria.

The key advantage of Playbook Alerts is that they consolidate all necessary information in one place, enabling quicker and more efficient triage of incidents compared to Classic Alerts.

The connector will import all Playbook Alerts from the following alerting rules list:
- Domain Abuse (domain_abuse)
- Identity Exposure (identity_novel_exposures)
- Data Leakage on Code Repository (code_repo_leakage)
- Cyber Vulnerability (cyber_vulnerability)
- Third-Party Risk (third_party_risk), opt-in: it requires the Third-Party Intelligence module, is not in the default categories and is not loaded when the categories option is blank

#### Third-Party Risk

Each Third-Party Risk alert becomes one Incident named `[Third-Party Risk] <supplier>` that targets the supplier Organization. The Organization gets no TLP marking, so a supplier already in OpenCTI keeps its own markings. It is kept up to date as Recorded Future updates the alert:

- the Incident severity follows the alert priority (High, Moderate, Informational to high, medium, low) and its description lists the current evidence, the company risk score and the alert status;
- one Note per history entry records the evidence added or removed and the priority changes. Recorded Future returns only the last 20 history entries, so the first import of an older alert does not get its earlier history;
- a dismissed alert only updates an Incident that was already imported, and the description then shows the Dismissed status;
- the supplier must be in the Third-Parties watch list of the Recorded Future account. Recorded Future only raises an alert when a risk rule triggers on a monitored supplier.

To keep these Incidents out of your own incident dashboards, filter out `incident_type` = `third-party-risk`.

#### Prerequisites

Same as for Alerts, you need to have a Recorded Future account with the appropriate permissions and configure alerting rules and watchlist.

#### Initial population

Pulling Playbook Alerts is Optional.
Pulling Alerts from Recorded Future will create Incident entities with related context.


You can choose alert categories to pull
```sh
  categories: 'domain_abuse,identity_novel_exposures,code_repo_leakage,cyber_vulnerability'
```

```sh
  severity_threshold_domain_abuse: 'High'
  severity_threshold_identity_novel_exposures: 'High'
  severity_threshold_code_repo_leakage: 'High'
  severity_threshold_cyber_vulnerability: 'High'
```

### Entity Mapping

| Recorded Future Data | OpenCTI Entity      | Description                                      |
|----------------------|---------------------|--------------------------------------------------|
| Analyst Note         | Report              | Insikt Group research reports                    |
| IP Address (Risk)    | IPv4-Addr/IPv6-Addr | IP observables with risk scores                  |
| Domain (Risk)        | Domain-Name         | Domain observables with risk scores              |
| URL (Risk)           | URL                 | URL observables with risk scores                 |
| Hash (Risk)          | File                | File hash observables                            |
| Vulnerability        | Vulnerability       | CVE data with RF enrichment                      |
| Threat Actor         | Threat-Actor        | Threat actor profiles                            |
| Malware              | Malware             | Malware families                                 |
| YARA Rule            | Indicator           | YARA detection rules                             |
| Alert                | Incident            | Security alerts                                  |

### Data Sources

| Source          | Description                                                                                  |
|-----------------|----------------------------------------------------------------------------------------------|
| Analyst Notes   | Curated research from Insikt Group                                                           |
| Risk Lists      | Scored IOCs (IPs, domains, URLs, hashes) and vulnerabilities (if subscription to the module) |
| Threat Maps     | Threat actor relationships and TTPs                                                          |
| Signatures      | YARA and Snort rules                                                                         |
| Alerts          | Real-time security alerts                                                                    |
| Playbook Alerts | Automated playbook-generated alerts                                                          |

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

## Additional information

- **Risk Scoring**: Recorded Future's risk scores (0-100) can be mapped to OpenCTI scores
- **Entity Types**: Configure `RISKLIST_RELATED_ENTITIES` to control relationship creation
- **TLP Levels**: Supports `white`, `green`, `amber`, `amber+strict`, `red`
- **Reference**: [Recorded Future API Documentation](https://api.recordedfuture.com/)
