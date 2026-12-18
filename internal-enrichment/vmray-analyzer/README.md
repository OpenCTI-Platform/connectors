# OpenCTI VMRay Analyzer Connector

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
  - [Analysis Reports](#analysis-reports)
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

[VMRay Analyzer](https://www.vmray.com/) is an advanced malware analysis and detection platform that provides deep analysis of suspicious files. This connector submits file artifacts to VMRay for analysis and enriches OpenCTI with comprehensive threat intelligence.

Key features:
- Multi-platform malware analysis
- Network indicator extraction
- Malware configuration extraction
- Threat classification
- MITRE ATT&CK mapping
- Comprehensive report generation

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- VMRay Analyzer API key
- Network access to VMRay Analyzer API

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

Only `OPENCTI_URL`, `OPENCTI_TOKEN` and `VMRAY_ANALYZER_API_KEY` are required, every other variable has a default value.
`CONNECTOR_MAX_TLP` (default: `TLP:AMBER`) sets the highest TLP of the artifacts the connector is allowed to submit to VMRay.
The former `VMRAY_ANALYZER_MAX_TLP` variable is deprecated: it is still read, with a warning, and moved to `CONNECTOR_MAX_TLP`.

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-vmray-analyzer:
    image: opencti/connector-vmray-analyzer:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - VMRAY_ANALYZER_API_KEY=ChangeMe
      - VMRAY_ANALYZER_SERVER=https://us.cloud.vmray.com
      - CONNECTOR_MAX_TLP=TLP:AMBER
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `config.yml.sample` (at the root of the connector) to `config.yml` and configure it, or `.env.sample` to `.env`
3. Install dependencies: `pip3 install -r src/requirements.txt`
4. Run the connector: `python3 src/main.py`

---

## Usage

The connector enriches Artifact observables by:
1. Submitting files to VMRay for analysis
2. Waiting for analysis completion
3. Downloading analysis reports and artifacts
4. Creating relationships and enrichment data

Trigger enrichment:
- Manually via the OpenCTI UI on Artifact entities
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Artifact] --> B[VMRay Connector]
    B --> C[Submit to VMRay]
    C --> D[Wait for Analysis]
    D --> E[Fetch Results]
    E --> F[Network IOCs]
    E --> G[Malware Configs]
    E --> H[Classifications]
    E --> I[Reports]
    F --> J[Domain/IP/URL]
    G --> K[Notes]
    H --> L[Labels]
    I --> M[External References]
```

### Analysis Reports

The connector imports various analysis artifacts:

| Report Type | Description |
|-------------|-------------|
| Memory dumps | Process memory dumps |
| Logs | Analysis logs |
| Report PDF | Full analysis report |
| Behaviors | Behavioral analysis |
| Malware Configurations | Extracted configs |
| STIX JSON | Threat intelligence in STIX format |

### Generated STIX Objects

| Object Type | Description |
|-------------|-------------|
| IPv4-Addr | Contacted IP addresses |
| Domain-Name | Contacted domains |
| URL | Contacted URLs |
| Labels | Threat and classification names |
| Note | Malware configuration data |
| External Reference | Analysis reports and files |
| Relationship | Links between artifact and IOCs |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- Sample submission status
- Analysis progress
- Report download details

Common issues:
- **Analysis timeout**: Complex samples may take longer
- **API errors**: Verify your VMRay API key and server URL
- **File size limits**: Check VMRay's file size restrictions

---

## Additional Information

- [VMRay](https://www.vmray.com/)
- [VMRay Cloud](https://cloud.vmray.com/)
- [VMRay API Documentation](https://docs.vmray.com/)

### Server URLs

- **US Cloud**: `https://us.cloud.vmray.com`
- **EU Cloud**: `https://eu.cloud.vmray.com`
- **On-Premise**: Use your VMRay server URL
