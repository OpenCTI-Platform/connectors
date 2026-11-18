# OpenCTI Sekoia Connector

## Status Filigran

| Status            | Date | Comment |
|-------------------|------|---------|
| Filigran Verified | -    | -       |

## Objective

Collect Sekoia.io CTI data in an existing OpenCTI instance for any operational purpose (such as CTI aggregation,
dissemination, hunting...).

## Prerequisites

- An operational OpenCTI on-prem instance with administrator privileges or an OpenCTI Saas version
- An active Sekoia CTI subscription (Sekoia Intelligence) : https://www.sekoia.io/en/product/cti/. If you want to test
  Sekoia CTI please contact : contact@sekoia.io
- [Creating a Sekoia.io API KEY](https://docs.sekoia.io/getting_started/manage_api_keys/) with the "View intelligence"
  premission (at least)

## Requirements

- pycti==6.9.14
- pydantic>=2.10, <3
- python-dateutil==2.9.0.post0
- connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git@6.9.14#subdirectory=connectors-sdk

## Configuration variables environment

Find all the configuration variables available (default/required) here: [Connector Configurations](./__metadata__)

## OpenCTI on-prem version configuration

1. Add the following code to the end of docker-compose.yml file in the OpenCTI docker repository

```
connector-sekoia:
    image: opencti/connector-sekoia:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - CONNECTOR_NAME=SEKOIA.IO
      - CONNECTOR_SCOPE=identity,attack-pattern,course-of-action,intrusion-set,malware,tool,report,location,vulnerability,indicator,campaign,infrastructure,relationship
      - CONNECTOR_LOG_LEVEL=error
      - CONNECTOR_DURATION_PERIOD=ChangeMe # by default PT60S
      - SEKOIA_BASE_URL=ChangeMe # by default 'https://api.sekoia.io'
      - SEKOIA_API_KEY=<Replace_by_Sekoia_API_key>
      - SEKOIA_COLLECTION=d6092c37-d8d7-45c3-8aff-c4dc26030608
      - SEKOIA_START_DATE=P90D          # Optional, the date to start consuming data from (first run only, when no state exists). ISO 8601 datetime or duration, e.g. 2023-05-01, 2023-05-01T00:00:00 or P90D - Default: P90D (90 days ago)
      - SEKOIA_LIMIT=100                # Optional, the number of elements to fetch in each request. Defaults to 200, maximum 2000
      - SEKOIA_CREATE_OBSERVABLES=true  # Create observables from indicators
      - SEKOIA_IMPORT_SOURCE_LIST=false # Create the list of sources observed by Sekoia as label
      - SEKOIA_IMPORT_IOC_RELATIONSHIPS=true # Optional, Import IOCs relationships and related objects - Default: true
      - SEKOIA_SEND_CONFIDENCE=true # Optional, include Sekoia's native STIX confidence on bundle objects - Default: true
      - SEKOIA_MAX_EXTERNAL_REFERENCES=50 # Optional, maximum number of external references kept on each object - Default: no limit
```

2. Replace the following parameters:

- CONNECTOR_ID = Replace_by_email or an UUID4
- CONNECTOR_SCOPE =
  identity,attack-pattern,course-of-action,intrusion-set,malware,tool,report,location,vulnerability,indicator,campaign,infrastructure,relationship =>
  Sekoia Intelligence elements set to be exported in OpenCTI that can be chosen from this list
- SEKOIA_API_KEY = Sekoia API key with CTI_Permissions
- SEKOIA_START_DATE = e.g. 2023-05-01 or a duration such as P30D. Default: P90D (90 days ago). Only used on the first run: once the connector has a state, the last cursor takes precedence. Other formats, including an empty or null value, are rejected and stop the connector at startup.

3. Build and launch Sekoia connector

- Build `docker-compose pull connector-sekoia`
- Run `docker-compose up -d connector-sekoia`

Note:Sekoia connector should be named **connector-sekoia** as described in the previous section. To check all connectors
available and set in the server, type `docker-compose ps`.

4. Check if Sekoia connector is running

`docker-compose ps connector-sekoia`

## OpenCTI SaaS version configuration

Contact the Filigran support (support@filigran.com) to configure the Sekoia CTI connector.

## Sekoia Intelligence in OpenCTI

1. First of all, check if the connector is running and up to date. Go to Sekoia connector Data > Ingestion >
   Connectors > Sekoia.io
   On this page, you can find the following information:

- Update date: Last update date of the connector in OpenCTI
- Status: Status of the connector in OpenCTI
- Perimeter: Sekoia Intelligence feed set for import in docker-compose.yml file under CONNECTOR_SCOPE
- Last cursor: on the first run, the date computed from SEKOIA_START_DATE (default: 90 days ago), in base64 format
  ![image](https://github.com/OpenCTI-Platform/connectors/assets/104078945/6b01a85d-464e-4e6c-a2f5-86bd6d9d6cda)

2. Navigate the Sekoia Intelligence Feed
   Here are the elements of the Sekoia feed that can be found on OpenCTI after export:

| **OpenCTI**   | **Sekoia.io**  |
|---------------|----------------|
| Reports       | Threat-reports |
| Observables   | Sightings      |
| Malwares      | Malwares       |
| Intrusion Set | Intrusion-sets |
| Indicators    | Indicators     |

## Known behavior

The configuration option `SEKOIA_IMPORT_IOC_RELATIONSHIPS` is setting to `true` by default to obtain in OpenCTI the same
richness of information as offered through your portal BUT please note that as we ingest more data, the process of
ingesting an IOC may take longer.

To enhance ingestion performance, deploy two specialized connectors:

- Primary Connector: Rapidly ingests IOCs without related objects for immediate processing

- Secondary Connector: Asynchronously enriches IOCs with related objects during off-peak periods

This parallel approach decouples initial ingestion from relationship processing, significantly reducing latency while
maintaining data completeness. The separation of concerns allows:

- Near-real-time IOC availability

- Reduced load during peak ingestion windows

- Gradual relationship mapping without blocking core ingestion

### Revoked indicators

When Sekoia.io revokes an indicator, the connector sends it with `revoked: true`, a `valid_until` set to the
revocation date and a score of `0`, whatever `SEKOIA_CONFIDENCE_SCORE` is. Since OpenCTI 6.8.9, the platform ignores a
revocation sent with an unchanged score, so the score of `0` is what lets the revocation through
([#8616](https://github.com/OpenCTI-Platform/connectors/issues/8616)).

Indicators revoked before this version of the connector stay active in OpenCTI. To revoke them, reset the connector
state and set `SEKOIA_START_DATE` far enough in the past to import them again.

### Indicators with thousands of external references

Some indicators of the Sekoia.io feed have thousands of external references, almost all of them links to sandbox
reports (Triage). OpenCTI creates each external reference as a separate entity, so these indicators take minutes to
import and can block the other messages in the queue. Sekoia.io also updates them after each new sandbox analysis, so
they are imported again on later runs.

To avoid this, set `SEKOIA_MAX_EXTERNAL_REFERENCES` (50 is a good value). The connector then keeps at most this number of
external references on each object it sends, in this order:

1. The Sekoia.io reference, which is always kept and counts toward the limit.
2. The references from other sources.
3. The sandbox references (Triage Sandbox, Hatching Triage).

By default, there is no limit. The limit does not remove the external references already imported in OpenCTI.

## Troubleshoot

| Issue	                   | Action	                   | Linux command     |
|--------------------------|---------------------------|-------------------|
| Space disk full	         | check the logs	           | docker logs       |
| Conflict with containers | list containers on server | docker-compose ps |

## Other resources

- [OpenCTI documentation - Connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)
- [Sekoia.io API documentation](https://docs.sekoia.io/developer/api/)
