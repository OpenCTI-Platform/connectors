# OpenCTI Intezer Sandbox Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration](#configuration)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Data Flow](#data-flow)
  - [Enrichment Mapping](#enrichment-mapping)
  - [Verdict Scoring](#verdict-scoring)
  - [Generated Objects](#generated-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

Intezer Sandbox provides genetic malware analysis that identifies the origins of malware by analyzing its code. This connector submits file artifacts to Intezer for analysis and enriches OpenCTI with the results.

Key features:
- Malware family identification through genetic analysis
- Verdict classification (malicious, suspicious, trusted, unknown)
- Code reuse detection
- Threat intelligence enrichment

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- Intezer API key
- Network access to Intezer API

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

> **Note**: `INTEZER_SANDBOX_MAX_TLP` is deprecated. Use `CONNECTOR_MAX_TLP` instead (default: `TLP:AMBER`).

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Configure the connector in `docker-compose.yml` (see [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)), then run:

```shell
docker compose up -d
```

### Manual Deployment

1. Clone the repository
2. Copy `src/config.yml.sample` to `src/config.yml` and configure it
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run from the `src` directory: `python main.py`

---

## Usage

The connector enriches Artifact observables by:
1. Downloading the file from OpenCTI
2. Submitting the file to Intezer for analysis
3. Waiting for analysis completion
4. Importing the results (family, verdict, external reference)

Trigger enrichment:
- Manually via the OpenCTI UI on Artifact entities
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Artifact Observable] --> B[Intezer Connector]
    B --> C[Download File]
    C --> D[Submit to Intezer]
    D --> E[Wait for Analysis]
    E --> F[Process Results]
    F --> G[External Reference]
    F --> H[Family Label]
    F --> I[Verdict Label]
```

### Enrichment Mapping

| Intezer Field | OpenCTI Entity | Description |
|---------------|----------------|-------------|
| `analysis_url` | External Reference | Link to Intezer analysis |
| `family_name` | Label | Identified malware family |
| `verdict` | Label | Analysis verdict with color coding |

### Verdict Scoring

| Verdict | Color | Description |
|---------|-------|-------------|
| Malicious | Red (#d90e18) | Confirmed malware |
| Suspicious | Orange (#f79e00) | Potentially malicious |
| Unknown | Yellow (#ffff00) | Unable to determine |
| Trusted | Green (#06c93a) | Confirmed legitimate |

### Generated Objects

| Object Type | Description |
|-------------|-------------|
| External Reference | Link to Intezer analysis results |
| Label (Family) | Malware family name |
| Label (Verdict) | Analysis verdict with appropriate color |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- File submission details
- Analysis status polling
- Result processing

Common issues:
- **No files found**: Ensure the artifact has an attached file
- **Analysis failed**: Check if the file type is supported
- **API errors**: Verify your Intezer API key

---

## Additional Information

- [Intezer Analyze](https://analyze.intezer.com/)
- [Get Intezer API Key](https://analyze.intezer.com/account-details)
- [Intezer Documentation](https://docs.intezer.com/)
