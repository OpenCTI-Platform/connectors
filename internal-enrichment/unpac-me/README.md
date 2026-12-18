# OpenCTI UnpacMe Connector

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
  - [Generated STIX Objects](#generated-stix-objects)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

[UnpacMe](https://www.unpac.me/) is an automated malware unpacking service that extracts and analyzes packed malware samples. This connector submits file artifacts to UnpacMe for unpacking and analysis, then imports the results including unpacked samples and malware family identifications.

Key features:
- Automated malware unpacking
- Malware family identification
- Unpacked sample extraction
- YARA rule matching
- Relationship creation between samples

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- UnpacMe API key ([Get one here](https://www.unpac.me/account))
- Network access to UnpacMe API

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

`UNPAC_ME_API_KEY` is required. `CONNECTOR_MAX_TLP` replaces the deprecated `UNPAC_ME_MAX_TLP`.

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Use the provided [`docker-compose.yml`](./docker-compose.yml) as an example.

### Manual Deployment

1. Clone the repository
2. Copy `config.yml.sample` to `config.yml` and configure
3. Install dependencies: `pip install -r src/requirements.txt`
4. Run: `python src/main.py`

---

## Usage

The connector enriches Artifact observables by:
1. Submitting packed samples to UnpacMe
2. Waiting for unpacking to complete
3. Downloading unpacked samples
4. Creating relationships between original and unpacked artifacts

Trigger enrichment:
- Manually via the OpenCTI UI on Artifact entities
- Automatically if `CONNECTOR_AUTO=true`
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Artifact - Packed Sample] --> B[UnpacMe Connector]
    B --> C[Submit to UnpacMe]
    C --> D[Wait for Unpacking]
    D --> E[Fetch Results]
    E --> F[Malware Family]
    E --> G[Unpacked Samples]
    E --> H[Tags]
    F --> I[Family Label]
    G --> J[New Artifacts]
    H --> K[Tag Labels]
    I --> L[OpenCTI]
    J --> L
    K --> L
```

### Enrichment Mapping

| UnpacMe Data | OpenCTI Entity | Description |
|--------------|----------------|-------------|
| Malware family | Label | Identified malware family |
| Tags | Labels | Analysis tags |
| Unpacked samples | Artifact | Extracted unpacked files |
| Analysis link | External Reference | Link to UnpacMe analysis |

### Generated STIX Objects

| Object Type | Description |
|-------------|-------------|
| Artifact | Unpacked samples uploaded to OpenCTI |
| Labels | Malware family and tag labels |
| External Reference | Link to UnpacMe analysis |
| Relationship | Links between packed and unpacked samples |

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- Sample submission status
- Unpacking progress
- Result processing details

Common issues:
- **No file attached**: Ensure artifact has an attached file
- **API errors**: Verify your UnpacMe API key
- **Rate limiting**: UnpacMe may limit submission frequency

---

## Additional Information

- [UnpacMe](https://www.unpac.me/)
- [Get API Key](https://www.unpac.me/account)
- [UnpacMe Documentation](https://www.unpac.me/docs)

### Less Noise Mode

When `UNPAC_ME_LESS_NOISE=true`, the connector will only upload unpacked samples if they matched a malware family, reducing noise from generic unpacking results.
