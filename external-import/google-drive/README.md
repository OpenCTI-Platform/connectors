# OpenCTI Google Drive Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

The Google Drive connector imports documents from a Google Drive folder and creates reports in OpenCTI.

## Table of Contents

- [OpenCTI Google Drive Connector](#opencti-google-drive-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
    - [Google Service Account Setup](#google-service-account-setup)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

This connector monitors a Google Drive folder and imports documents as reports into OpenCTI. It uses a Google Service Account for authentication and can process PDF and DOCX files by default.

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- Google Cloud project with Drive API enabled
- Google Service Account with access to the target folder

### Google Service Account Setup

1. Create a new project in the [Google Cloud Console](https://console.cloud.google.com/)
2. Enable the Google Drive API for the project
3. Create Service Account credentials:
   - Go to **APIs & Services → Credentials**
   - Click **Create Credentials → Service Account**
   - Grant Editor access to the service account
4. Create and download JSON keys:
   - Select the service account
   - Go to **Keys → Add Key → Create new key**
   - Select JSON format and download
5. Share the Google Drive folder:
   - In Google Drive, right-click the target folder
   - Click **Share** and add the service account email address

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `src/config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-google-drive:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-google-drive:
    image: opencti/connector-google-drive:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - GOOGLE_DRIVE_PRIVATE_KEY=ChangeMe
      - GOOGLE_DRIVE_CLIENT_EMAIL=ChangeMe
      - GOOGLE_DRIVE_FOLDER_NAME=ChangeMe
      - GOOGLE_DRIVE_REPORT_AUTHOR=ChangeMe
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `config.yml` based on the provided sample.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 google-drive.py
```

## Usage

The connector runs automatically at the interval defined by `CONNECTOR_DURATION_PERIOD`. To force an immediate run:

**Data Management → Ingestion → Connectors**

Find the connector and click the refresh button to reset the state and trigger a new sync.

## Behavior

The connector monitors a Google Drive folder and imports new documents as reports.

### Data Flow

```mermaid
graph LR
    subgraph Google Drive
        direction TB
        Folder[Shared Folder]
        Documents[Documents]
    end

    subgraph OpenCTI
        direction LR
        Report[Report]
        File[Attached File]
    end

    Folder --> Documents
    Documents --> Report
    Documents --> File
```

### Entity Mapping

| Google Drive Data  | OpenCTI Entity      | Description                                      |
|--------------------|---------------------|--------------------------------------------------|
| Document           | Report              | Report with document metadata                    |
| File Content       | Attached File       | Original file attached to report                 |

### Processing Details

1. **Folder Monitoring**: Scans the specified Google Drive folder for new files
2. **Document Import**: Downloads and imports documents as OpenCTI reports
3. **Incremental Sync**: Only processes new or modified files since last run

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

## Additional information

- **Folder**: `GOOGLE_DRIVE_FOLDER_NAME` is the exact name of the folder, not its ID. If several folders share this name, the first one returned by Google Drive is used
- **Service Account**: Provide the fields of the service account JSON key as separate variables (`GOOGLE_DRIVE_PRIVATE_KEY`, `GOOGLE_DRIVE_CLIENT_EMAIL`, ...). `PROJECT_ID`, `PRIVATE_KEY_ID`, `CLIENT_ID` and `CLIENT_X509_CERT_URL` are optional
- **Private key**: In the OpenCTI catalog, paste the `private_key` value of the JSON key without its surrounding quotes, keeping its escaped `\n` sequences (the password field strips real line breaks); they are converted back to line breaks. With a real multi-line value (for example from a file), nothing is converted
- **Marking**: `GOOGLE_DRIVE_REPORT_MARKING` accepts `TLP:CLEAR`, `TLP:WHITE`, `TLP:GREEN`, `TLP:AMBER` or `TLP:RED` (case-insensitive); any other value is rejected at startup
- **Permissions**: Service account needs at least Viewer access to the folder
- **Supported Formats**: PDF and DOCX by default; set `GOOGLE_DRIVE_TYPES` (comma-separated MIME types) to change it
- **Reference**: [Google Drive API](https://developers.google.com/drive/api)
