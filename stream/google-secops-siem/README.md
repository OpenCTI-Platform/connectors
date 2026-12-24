# OpenCTI Google SecOps SIEM Connector

The Google SecOps SIEM connector streams OpenCTI STIX indicators to Google SecOps SIEM as UDM entities for threat detection and correlation.

## Table of Contents

- [OpenCTI Google SecOps SIEM Connector](#opencti-google-secops-siem-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
    - [Google Cloud Service Account Setup](#google-cloud-service-account-setup)
    - [Application Default Credentials / Workload Identity Setup](#application-default-credentials--workload-identity-setup)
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

This connector enables the dissemination of OpenCTI STIX indicators into Google SecOps SIEM. The connector consumes indicators from an OpenCTI stream, converts them to [UDM entities](https://cloud.google.com/chronicle/docs/reference/udm-field-list#securityresult), and pushes them into Google SecOps SIEM using the [entities.import](https://cloud.google.com/chronicle/docs/reference/rest/v1alpha/projects.locations.instances.entities/import) API.

Key features:
- Real-time synchronization of STIX indicators to Google SecOps SIEM
- Conversion to Unified Data Model (UDM) format
- Support for multiple observable types (IP, Domain, URL, File)
- Includes dashboard template for visualization

## Installation

### Requirements

- Python 3.11.x (not compatible with 3.12 and above)
- OpenCTI Platform >= 6.4.x
- pycti >= 6.4.x
- Google Cloud service account with SecOps SIEM API access

### Google Cloud Service Account Setup

Follow these steps to create and configure a service account for the connector:

1. **Enable the Chronicle API**
   In the Google Cloud project linked to your SecOps instance, enable the Chronicle API (`chronicle.googleapis.com`).
   Navigate to **APIs & Services > Library**, search for "Chronicle API", and click **Enable**.

2. **Create a service account**
   Go to **IAM & Admin > Service Accounts** and click **Create Service Account**.
   Give it a descriptive name (e.g. `opencti-secops-connector`) and proceed to the next step.

3. **Grant the Chronicle API Editor role**
   On the "Grant this service account access to project" step, assign the role **Chronicle API Editor** (`roles/chronicle.editor`).
   This role grants the permissions required to create, update, and delete UDM entities via the Chronicle API.

4. **Create and download a JSON key**
   Once the service account is created, go to its **Keys** tab, click **Add Key > Create new key**, select **JSON**, and download the file.
   This JSON file contains all the fields required by the connector configuration (`private_key_id`, `private_key`, `client_email`, `client_id`, etc.).

5. **Configure the connector**
   Use the values from the downloaded JSON key file to populate the connector environment variables:
   - `SECOPS_SIEM_PROJECT_REGION` : Your SecOps instance region (e.g. `us`, `europe`).
   - `SECOPS_SIEM_PROJECT_ID` : The Google Cloud project ID linked to your SecOps instance.
   - `SECOPS_SIEM_PROJECT_INSTANCE` :  Your SecOps customer ID (found under **Settings > SIEM Settings > Profile** in the SecOps UI).
   - All other `SECOPS_SIEM_*` variables map directly to fields in the service account JSON key.

### Application Default Credentials / Workload Identity Setup

If you deploy the connector inside Google Cloud (or with Workload Identity Federation), you can avoid exporting a
service account key by setting `SECOPS_SIEM_AUTH_METHOD=adc`. The connector then authenticates through
[Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials)
using `google.auth.default()`, and the `SECOPS_SIEM_PRIVATE_KEY*`/`SECOPS_SIEM_CLIENT_*` fields are not required.

This covers two deployment models:

- **GKE Workload Identity**: bind the pod's Kubernetes service account to a Google service account that has the
  **Chronicle API Editor** (`roles/chronicle.editor`) role. Credentials are fetched from the GKE metadata server; no
  key file is mounted.
- **Workload Identity Federation**: provide an `external_account` credential configuration file and point
  `GOOGLE_APPLICATION_CREDENTIALS` at it. The federated identity must be able to impersonate a Google service account
  with the **Chronicle API Editor** role.

`SECOPS_SIEM_PROJECT_ID`, `SECOPS_SIEM_PROJECT_INSTANCE`, and `SECOPS_SIEM_PROJECT_REGION` are still required in both
cases, since they build the `entities.import` API URL independently of authentication.

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

### OpenCTI environment variables

| Parameter     | config.yml | Docker environment variable | Mandatory | Description                                          |
|---------------|------------|-----------------------------|-----------|------------------------------------------------------|
| OpenCTI URL   | url        | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.                     |
| OpenCTI Token | token      | `OPENCTI_TOKEN`             | Yes       | The default admin token set in the OpenCTI platform. |

### Base connector environment variables

| Parameter                   | config.yml                  | Docker environment variable             | Default | Mandatory | Description                                                                |
|-----------------------------|-----------------------------|-----------------------------------------|---------|-----------|----------------------------------------------------------------------------|
| Connector ID                | id                          | `CONNECTOR_ID`                          |         | Yes       | A unique `UUIDv4` identifier for this connector instance.                  |
| Connector Type              | type                        | `CONNECTOR_TYPE`                        | STREAM  | Yes       | Should always be set to `STREAM` for this connector.                       |
| Connector Name              | name                        | `CONNECTOR_NAME`                        |         | Yes       | Name of the connector.                                                     |
| Live Stream ID              | live_stream_id              | `CONNECTOR_LIVE_STREAM_ID`              |         | Yes       | The Live Stream ID of the stream created in the OpenCTI interface.         |
| Live Stream Listen Delete   | live_stream_listen_delete   | `CONNECTOR_LIVE_STREAM_LISTEN_DELETE`   | true    | Yes       | Listen to delete events for the entity.                                    |
| Live Stream No Dependencies | live_stream_no_dependencies | `CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES` | true    | Yes       | Set to `true` unless synchronizing between OpenCTI platforms.              |
| Log Level                   | log_level                   | `CONNECTOR_LOG_LEVEL`                   | info    | No        | Determines the verbosity of the logs: `debug`, `info`, `warn`, or `error`. |

### Connector extra parameters environment variables

| Parameter                 | config.yml                     | Docker environment variable      | Default | Mandatory | Description                                          |
|---------------------------|--------------------------------|----------------------------------|---------|-----------|------------------------------------------------------|
| Google Project Region     | secops_siem.project_region     | `SECOPS_SIEM_PROJECT_REGION`     |         | Yes       | Region where the Google SecOps instance is located.  |
| Google Project ID         | secops_siem.project_id         | `SECOPS_SIEM_PROJECT_ID`         |         | Yes       | GCP Project ID.                                      |
| Google Project Instance   | secops_siem.project_instance   | `SECOPS_SIEM_PROJECT_INSTANCE`   |         | Yes       | Google SecOps customer ID.                           |
| Auth Method               | secops_siem.auth_method        | `SECOPS_SIEM_AUTH_METHOD`        | service_account | No | Authentication method: `service_account` (JSON key fields below) or `adc` (Application Default Credentials / Workload Identity). |
| Google Private Key ID     | secops_siem.private_key_id     | `SECOPS_SIEM_PRIVATE_KEY_ID`     |         | Conditional | Service account `private_key_id` value. Required when `auth_method=service_account`. |
| Google Private Key        | secops_siem.private_key        | `SECOPS_SIEM_PRIVATE_KEY`        |         | Conditional | Service account `private_key` value. Required when `auth_method=service_account`. |
| Google Client Email       | secops_siem.client_email       | `SECOPS_SIEM_CLIENT_EMAIL`       |         | Conditional | Service account `client_email` value. Required when `auth_method=service_account`. |
| Google Client ID          | secops_siem.client_id          | `SECOPS_SIEM_CLIENT_ID`          |         | Conditional | Service account `client_id` value. Required when `auth_method=service_account`. |
| Google Auth URI           | secops_siem.auth_uri           | `SECOPS_SIEM_AUTH_URI`           |         | Yes       | Service account `auth_uri` value.                    |
| Google Token URI          | secops_siem.token_uri          | `SECOPS_SIEM_TOKEN_URI`          |         | Yes       | Service account `token_uri` value.                   |
| Google Auth Provider Cert | secops_siem.auth_provider_cert | `SECOPS_SIEM_AUTH_PROVIDER_CERT` |         | Yes       | Service account `auth_provider_x509_cert_url` value. |
| Google Client Cert URL    | secops_siem.client_cert_url    | `SECOPS_SIEM_CLIENT_CERT_URL`    |         | Conditional | Service account `client_x509_cert_url` value. Required when `auth_method=service_account`. |

For `secops_siem.private_key` in `config.yml`, prefer YAML multiline format to preserve PEM newlines:

```yaml
secops_siem:
  private_key: |-
    -----BEGIN PRIVATE KEY-----
    ...
    -----END PRIVATE KEY-----
```

The connector also normalizes escaped newlines (`\\n`) if the key is provided through environment variables or single-line values.

## Deployment

### Docker Deployment

Before building the Docker container, ensure you have set the version of `pycti` in `requirements.txt` to match the version of OpenCTI you are running.

Build the Docker image:

```bash
docker build -t opencti/connector-google-secops-siem:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-google-secops-siem:
    image: opencti/connector-google-secops-siem:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=Google SecOps SIEM
      - CONNECTOR_LOG_LEVEL=info
      - CONNECTOR_LIVE_STREAM_ID=ChangeMe
      - CONNECTOR_LIVE_STREAM_LISTEN_DELETE=true
      - CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES=true
      - SECOPS_SIEM_PROJECT_REGION=us
      - SECOPS_SIEM_PROJECT_ID=ChangeMe
      - SECOPS_SIEM_PROJECT_INSTANCE=ChangeMe
      - SECOPS_SIEM_PRIVATE_KEY_ID=ChangeMe
      - SECOPS_SIEM_PRIVATE_KEY=ChangeMe
      - SECOPS_SIEM_CLIENT_EMAIL=ChangeMe
      - SECOPS_SIEM_CLIENT_ID=ChangeMe
      - SECOPS_SIEM_AUTH_URI=ChangeMe
      - SECOPS_SIEM_TOKEN_URI=ChangeMe
      - SECOPS_SIEM_AUTH_PROVIDER_CERT=ChangeMe
      - SECOPS_SIEM_CLIENT_CERT_URL=ChangeMe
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

3. Start the connector from the `src` directory:

```bash
python3 main.py
```

## Usage

The connector only supports the ingestion of Indicator entities with a STIX pattern into Google SecOps SIEM. Configure the OpenCTI stream to only expose indicators with a STIX pattern:

1. Create a Live Stream in OpenCTI (Data Management -> Data Sharing -> Live Streams)
2. Configure the stream with filters:
   - Entity type = `Indicator`
   - Pattern type = `stix`
3. Copy the Live Stream ID to the connector configuration
4. Start the connector

## Behavior

The connector listens to OpenCTI live stream events and converts indicators to UDM entities for Google SecOps SIEM.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI
        direction TB
        Stream[Live Stream]
        Indicators[Indicator Events]
    end

    subgraph Connector
        direction LR
        Listen[Event Listener]
        Convert[Convert to UDM]
    end

    subgraph SecOps
        direction TB
        API[entities.import API]
        SIEM[Google SecOps SIEM]
    end

    Stream --> Indicators
    Indicators --> Listen
    Listen --> Convert
    Convert --> API
    API --> SIEM
```

### Event Processing

| Event Type | Action                                                        |
|------------|---------------------------------------------------------------|
| create     | Creates UDM entity in Google SecOps SIEM                      |
| update     | Updates UDM entity in Google SecOps SIEM                      |
| delete     | Ignored: the UDM entity stays in Google SecOps SIEM           |

### Entity Mapping

| OpenCTI Observable Type | Google SecOps UDM Entity Type |
|-------------------------|-------------------------------|
| IPv4-Addr               | IP_ADDRESS                    |
| IPv6-Addr               | IP_ADDRESS                    |
| Domain-Name             | DOMAIN_NAME                   |
| Hostname                | DOMAIN_NAME                   |
| URL                     | URL                           |
| File                    | FILE                          |

### UDM Field Mapping

| Google SecOps UDM Field             | OpenCTI Source                                                  |
|-------------------------------------|-----------------------------------------------------------------|
| metadata.vendor_name                | `FILIGRAN`                                                      |
| metadata.product_name               | `OPENCTI`                                                       |
| metadata.collected_timestamp        | UTC timestamp when indicator is submitted                       |
| metadata.product_entity_id          | Indicator `identifier` value                                    |
| metadata.description                | Indicator `description` value                                   |
| metadata.source_type                | `ENTITY_CONTEXT`                                                |
| metadata.interval.start_time        | Indicator `valid_from` value                                    |
| metadata.interval.end_time          | Indicator `valid_until` value (`9999-12-31T23:59:59Z` if unset) |
| metadata.entity_type                | Mapped from observable type                                     |
| metadata.threat.threat_name         | Indicator `name` value                                          |
| metadata.threat.threat_feed_name    | `OpenCTI`                                                       |
| metadata.threat.confidence          | Band of the indicator `confidence` (see below)                  |
| metadata.threat.severity            | Band of the indicator `score` (see below)                       |
| metadata.threat.confidence_details  | Indicator `confidence` value                                    |
| metadata.threat.confidence_score    | Indicator `confidence` value                                    |
| metadata.threat.risk_score          | Indicator `score` value                                         |
| metadata.threat.category_details    | Indicator associated labels                                     |
| metadata.threat.url_back_to_product | OpenCTI URL link to the indicator                               |

| Score  | Severity        |
|--------|-----------------|
| 0-19   | `INFORMATIONAL` |
| 20-39  | `LOW`           |
| 40-59  | `MEDIUM`        |
| 60-79  | `HIGH`          |
| 80-100 | `CRITICAL`      |

| Confidence | UDM confidence      |
|------------|---------------------|
| 1-29       | `LOW_CONFIDENCE`    |
| 30-69      | `MEDIUM_CONFIDENCE` |
| 70-100     | `HIGH_CONFIDENCE`   |

A field is omitted when the indicator has no score or no confidence.

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- Event processing status
- UDM entity conversion details
- API request/response information

### Common Issues

| Issue                      | Solution                                                   |
|----------------------------|------------------------------------------------------------|
| Rate limiting (429 errors) | Implement backoff mechanism; check quota limits            |
| OAuth token expiry         | Tokens expire after 1 hour; refresh automatically          |
| Update latency             | Changes reflect in 2-3 hours on dashboard, 5 min on search |
| Authentication errors      | Verify service account credentials                         |
| Stream stopped on an API error | Authentication, configuration (HTTP 400, 401, 403, 404), rate limit after retries (429), server (5xx) and network errors stop the stream; after a restart it resumes no later than the failed message (the stream position is saved with the connector ping, so the messages of the last ~40 seconds may be sent again). Fix the cause shown in the logs, or in OpenCTI with a pycti version that reports stream errors |
| Message skipped            | A message that cannot be parsed or converted, or whose entities SecOps rejects (HTTP 413, 422), is logged as a warning and skipped; the stream goes on |
| Indicator ingested but no match | After 24 hours, check that the stored entity has `source_type`, `threat` and `interval.end_time` as in the UDM Field Mapping, then contact support |
| Deleted indicator still matching | The connector does not remove entities: remove the entity in Google SecOps |

## Additional information

- **Dashboard**: A dashboard template is included in the `dashboard/` folder for visualizing ingested indicators
- **Quota Limits**: Refer to [service limits documentation](https://cloud.google.com/chronicle/docs/reference/service-limits)
- **Rate Limiting**: See [burst limits FAQ](https://cloud.google.com/chronicle/docs/ingestion/burst-limits#frequently_asked_questions)
- **Token Management**: OAuth tokens expire after 1 hour by default; use `serviceAccounts.generateAccessToken` for custom lifetimes up to 12 hours
- **Update Latency**: IOC updates appear in custom dashboards within 2-3 hours, direct search within 5 minutes
- **Supported Observables**: Domain, Hostname, IPv4, IPv6, URL, File
