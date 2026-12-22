# OpenCTI Kaspersky Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Kaspersky connector imports threat intelligence from Kaspersky Threat Intelligence Portal into OpenCTI, including reports, IoCs, and YARA rules.

## Introduction

The OpenCTI Kaspersky connector imports threat intelligence from the Kaspersky Threat Intelligence Portal API. This includes publications (threat reports with associated IoCs), Master IoC files (consolidated indicator lists), and Master YARA files (detection rules).

### Key Features

- **Publication Import**: Threat reports with PDF attachments and extracted IoCs
- **Master IoC Import**: Consolidated indicator files updated periodically
- **Master YARA Import**: YARA detection rules for malware families
- **Flexible Scopes**: Enable/disable specific data streams independently
- **Configurable Filtering**: Exclude specific IoC types or report prefixes

**Note**: A Kaspersky Threat Intelligence Portal license is required to use this connector.

---

## Installation

### Requirements

| Requirement            | Description                                      |
|------------------------|--------------------------------------------------|
| OpenCTI Platform       | Version 6.x or higher                           |
| Kaspersky TIP License  | Active subscription to Kaspersky TIP            |
| Client Certificate     | Certificate file provided by Kaspersky          |
| Network Access         | Access to Kaspersky TIP API endpoint            |

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

**Note**: It is not recommended to use the default value `0` for `publication_start_timestamp` due to large data volumes.

---

## Deployment

### Docker Deployment

Build a Docker image using the provided Dockerfile:

```bash
docker build -t opencti/connector-kaspersky:latest .
```

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-kaspersky:
    image: opencti/connector-kaspersky:latest
    environment:
      - OPENCTI_URL=http://localhost:8080
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=Kaspersky
      - CONNECTOR_SCOPE=kaspersky
      - CONNECTOR_LOG_LEVEL=info
      - CONNECTOR_DURATION_PERIOD=PT12H
      - KASPERSKY_BASE_URL=https://tip.kaspersky.com
      - KASPERSKY_USER=ChangeMe
      - KASPERSKY_PASSWORD=ChangeMe
      - KASPERSKY_CERTIFICATE_PATH=/path/to/certificate.pem
      - KASPERSKY_TLP=Amber
      - KASPERSKY_CREATE_OBSERVABLES=true
      - KASPERSKY_CREATE_INDICATORS=true
      - KASPERSKY_SCOPES=publication,master_ioc,master_yara
      - KASPERSKY_PUBLICATION_START_TIMESTAMP=1704067200
    volumes:
      - /path/to/certificate.pem:/path/to/certificate.pem:ro
    restart: always
```

### Manual Deployment

1. Clone the connector repository
2. Navigate to the connector directory:

```bash
cd external-import/kaspersky
```

3. Create a virtual environment and install dependencies:

```bash
python3 -m venv venv
source venv/bin/activate
pip3 install -r src/requirements.txt
```

4. Create `src/config.yml` from `src/config.yml.sample` and configure variables
5. Run the connector:

```bash
python3 src/main.py
```

---

## Usage

After installation, the connector runs automatically at the configured interval. To force an immediate sync:

1. Navigate to **Data management → Ingestion → Connectors** in OpenCTI
2. Find the **Kaspersky** connector
3. Click the refresh button to reset state and trigger a new poll

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    subgraph Kaspersky TIP
        PUB[Publications API]
        MIOC[Master IoC API]
        MYARA[Master YARA API]
    end
    
    subgraph Connector
        PI[Publication Importer]
        MI[Master IoC Importer]
        YI[Master YARA Importer]
    end
    
    subgraph OpenCTI
        RPT[Report]
        IND[Indicator]
        OBS[Observable]
        YARA[YARA Indicator]
    end
    
    PUB --> PI --> RPT
    PI --> IND
    PI --> OBS
    
    MIOC --> MI --> IND
    MI --> OBS
    MI --> RPT
    
    MYARA --> YI --> YARA
    YI --> RPT
```

### Entity Mapping

| Kaspersky Data             | OpenCTI Entity Type | Notes                                            |
|----------------------------|--------------------|-------------------------------------------------|
| Publication                | Report             | Threat reports with PDF attachments             |
| Publication IoC            | Indicator          | Indicators extracted from publications          |
| Publication IoC            | Observable         | Observables (IP, Domain, File, URL)            |
| Master IoC Entry           | Indicator          | Consolidated indicator list                     |
| Master IoC Entry           | Observable         | Observable with metadata                        |
| Master IoC Publication     | Report             | Associated publication reference                |
| Master YARA Rule           | Indicator (YARA)   | YARA detection pattern                          |
| Master YARA Publication    | Report             | Associated report (if enabled)                  |

### Import Scopes

| Scope          | API Endpoint      | Description                                                     |
|----------------|------------------|-----------------------------------------------------------------|
| `publication`  | Publications API | Threat reports with IoCs, updated incrementally                |
| `master_ioc`   | Master IoC API   | Consolidated IoC file, fetched on configured weekday           |
| `master_yara`  | Master YARA API  | YARA rules file, fetched on configured weekday                 |

### Processing Details

#### Publication Import

1. Fetches publications updated since `publication_start_timestamp`
2. Filters out reports matching `publication_report_ignore_prefixes`
3. Creates Report SDO with PDF attachment as external reference
4. Extracts IoCs and creates Indicators/Observables
5. Excludes IoC types listed in `publication_excluded_ioc_indicator_types`

#### Master IoC Import

1. Downloads Master IoC file (on specified weekday or every run)
2. Parses OpenIOC format
3. Creates Indicators and Observables
4. Links to associated publications as Reports
5. Excludes indicator types listed in `master_ioc_excluded_ioc_indicator_types`

See [Master Report identity](#master-report-identity) for how the Report of each publication is identified.

#### Master YARA Import

1. Downloads Master YARA file (on specified weekday or every run)
2. Parses YARA rules
3. Creates YARA pattern Indicators
4. Optionally includes related publication Reports

See [Master Report identity](#master-report-identity) for how the Report of each report name is identified.

#### Master Report identity

OpenCTI identifies a Report by its name and its `published` date. To keep a single Report per Kaspersky publication, the Master IoC and Master YARA importers give their Reports the identity of the publication they belong to:

1. When the publication name in the Master file matches a Kaspersky publication, the Report takes the exact name and `published` date of that publication. It is the same Report as the one created by the `publication` scope, and the Master IoCs and YARA rules are added to it. The names are compared ignoring case, repeated spaces and the dash or apostrophe variants (`-`, `--`, `–`, `—`, `'`, `’`). When several publications share a name, the oldest one is used.
2. Otherwise, the Report keeps the date it was first created with: the earliest detection date (Master IoC) or `last_modified` date (Master YARA) in the file on that first run, or the run date when no rule of the report has a usable `last_modified`. The date is stored in the connector state (`master_report_published`), shared by both scopes, so dropped rows or updated rules do not create a new Report. The name is matched with the same normalization as above, so a different spelling of the same name reuses the pinned date. If a run fails after sending some Reports, the connector still stores their pinned dates (but no import checkpoint) and marks the work in error.

To match the names, the Master IoC and Master YARA importers each list every Kaspersky publication once per run, and only when they have a Report to send. The publication list endpoint returns at most 1000 publications per call, so the connector splits the period since 2010 into smaller windows: about 5 calls and 15 seconds for 1800 publications.

> **Note:** Master IoC and Master YARA Reports duplicated by earlier versions of the connector are not merged automatically. Merge them in OpenCTI. After the upgrade, the IoCs and rules of a publication that matches are added to the `publication` Report, and the older Master Reports stop receiving new objects.

### Relationships Created

| Source Entity     | Relationship Type | Target Entity    | Description                        |
|-------------------|------------------|------------------|------------------------------------|
| Indicator         | based-on         | Observable       | Indicator based on observable      |
| Report            | object           | Indicator        | Report contains indicator          |
| Report            | object           | Observable       | Report contains observable         |

### State Management

The connector maintains state for incremental imports:

| State Key                | Description                           |
|--------------------------|---------------------------------------|
| `latest_run_timestamp`   | Last successful run timestamp         |
| Publication timestamps   | Per-publication state for incremental |
| `master_report_published` | `published` date of each Master IoC and Master YARA Report that matches no publication |

---

## Debugging

### Common Issues

| Issue                     | Solution                                                    |
|---------------------------|-------------------------------------------------------------|
| Certificate error         | Verify `KASPERSKY_CERTIFICATE_PATH` and file permissions   |
| Authentication failed     | Check username and password credentials                     |
| No data imported          | Verify `KASPERSKY_SCOPES` configuration                    |
| Too much data             | Increase `publication_start_timestamp` to recent date      |

### Logging

Enable detailed logging by setting `CONNECTOR_LOG_LEVEL=debug`.

---

## Additional Information

### Resources

- [Kaspersky Threat Intelligence Portal](https://tip.kaspersky.com/)
- [OpenCTI Documentation](https://filigran.io/docs/opencti/)

### License

A valid Kaspersky Threat Intelligence Portal subscription is required to use this connector.
