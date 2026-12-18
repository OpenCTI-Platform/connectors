# OpenCTI Attribution Tools Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The Attribution Tools connector developed by WithSecure provides ML-based incident attribution capability for OpenCTI, automatically identifying the most probable intrusion sets responsible for an incident.

## Table of Contents

- [OpenCTI Attribution Tools Connector](#opencti-attribution-tools-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

The Attribution Tools connector is an ML-powered enrichment tool that analyzes OpenCTI Incidents and predicts which Intrusion Sets are most likely responsible. The tool is trained from Intrusion Set data already present in your OpenCTI instance and uses machine learning to match incident characteristics against known threat actor profiles.

When triggered on an Incident, the connector:
- Analyzes all related objects (indicators, observables, attack patterns, etc.)
- Applies ML prediction to identify matching intrusion sets
- Creates a Note with ranked attribution predictions and probabilities
- Optionally creates `attributed-to` relationships automatically

This connector was developed as part of the [CC-Driver project](https://www.ccdriver-h2020.com/), funded by the European Union's Horizon 2020 Research and Innovation Programme under Grant Agreement No. 883543.

For more details on the attribution methodology: https://www.preprints.org/manuscript/202308.1936/v1

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- Sufficient Intrusion Set data in OpenCTI for model training
- Persistent storage volume for model persistence

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

Only `OPENCTI_URL` and `OPENCTI_TOKEN` are required, every other variable has a default value.
`CONNECTOR_MAX_TLP` (default: `TLP:RED`) sets the highest TLP of the incidents the connector is allowed to enrich.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-attribution-tools:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-attribution-tools:
    image: opencti/connector-attribution-tools:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_LOG_LEVEL=info
      - ATTRIBUTIONTOOLS_AUTOMATIC_RELATION_CREATION=false
    volumes:
      - attribution_tools_data:/opt/opencti-connector-attribution-tools/data/training_data
    restart: always

volumes:
  attribution_tools_data:
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Copy and configure `config.yml` from the provided `config.yml.sample` (at the root of the connector).

2. Install dependencies:

```bash
pip3 install -r src/requirements.txt
```

3. Start the connector:

```bash
python3 src/main.py
```

## Usage

The connector enriches Incident entities by predicting attribution to known Intrusion Sets.

**Analyses → Incidents**

Select an Incident, then click the enrichment button and choose Attribution Tools.

The connector will analyze all related objects within the incident and produce attribution predictions.

## Behavior

The connector uses machine learning to attribute incidents to intrusion sets based on related indicators, observables, attack patterns, and other contextual data.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI Input
        Incident[Incident Entity]
        Related[Related Objects]
    end

    subgraph Attribution Tools
        Model[ML Model]
        Training[Training Data]
    end

    subgraph OpenCTI Output
        Note[Attribution Note]
        Relationship[attributed-to Relationship]
    end

    Incident --> Model
    Related --> Model
    Training --> Model
    Model --> Note
    Model --> Relationship
```

### Entity Mapping

| Attribution Tools Output | OpenCTI Entity       | Description                                                |
|--------------------------|----------------------|------------------------------------------------------------|
| Prediction Results       | Note                 | Ranked list of predicted intrusion sets with probabilities |
| Attribution              | Relationship         | `attributed-to` linking Incident to Intrusion Set          |

### Processing Details

1. **Incident Analysis**: Exports the incident and all first-neighbor related objects
2. **Feature Extraction**: Parses incident data into model-consumable format
3. **Prediction**: ML model ranks intrusion sets by probability
4. **Note Creation**: Creates a Note attached to the incident containing:
   - Model version
   - Timestamp
   - Ranked table of predictions with:
     - Rank
     - Intrusion Set name
     - Probability score
     - STIX standard_id
     - Link to intrusion set in OpenCTI
5. **Relationship Creation** (optional): If enabled and probability exceeds threshold:
   - Creates `attributed-to` relationship from Incident to Intrusion Set
   - Sets configured confidence level
   - Includes prediction probability in description

### Model Training

The connector trains its ML model from Intrusion Set data in your OpenCTI instance:

| Aspect               | Description                                                              |
|----------------------|--------------------------------------------------------------------------|
| Training Source      | All Intrusion Set entities and their related objects                     |
| Schedule             | Configurable via cron expression (default: daily at midnight UTC)        |
| Persistence          | Training data saved to `/opt/opencti-connector-attribution-tools/data/training_data` |
| Model Versions       | Keeps 3 most recent models, deletes older ones                           |
| Startup Behavior     | Loads existing model if available, otherwise initiates training          |

### Generated STIX Objects

| STIX Object Type | Condition                          | Description                                      |
|------------------|------------------------------------|--------------------------------------------------|
| Note             | Always                             | Attribution predictions with ranked results      |
| Relationship     | When automatic creation enabled    | `attributed-to` from Incident to Intrusion Set   |

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- Model training progress and F1 scores
- Training data fetch status
- Prediction results
- Relationship creation details

## Additional information

- **Model Persistence**: Mount a persistent volume to `/opt/opencti-connector-attribution-tools/data/training_data` to preserve models across container restarts
- **Data Requirements**: The model quality depends on having sufficient Intrusion Set data with related objects in your OpenCTI instance
- **Threshold Tuning**: Adjust `RELATION_CREATION_PROBABILITY_TRESHOLD` based on your confidence requirements (higher = fewer but more confident attributions)
- **Manual vs Automatic**: Consider starting with `AUTOMATIC_RELATION_CREATION=false` to review predictions before enabling automatic attribution
- **Training Schedule**: Default schedule trains daily; adjust based on how frequently your Intrusion Set data changes
- **WithSecure Development**: This connector was developed by WithSecure as part of the CC-Driver EU Horizon 2020 project
