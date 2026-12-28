# OpenCTI AssemblyLine Connector

| Status   | Date | Comment |
|----------|------|---------|
| Community | -    | -       |

This internal-enrichment connector submits OpenCTI `StixFile` /
`Artifact` observables to an [AssemblyLine](https://cybercentrecanada.github.io/assemblyline4_docs/)
instance for sandbox analysis and ingests the results back into
OpenCTI: malware-analysis verdict, malicious IOCs (domains, IPs,
URLs) and malware-family attributions, MITRE ATT&CK techniques
observed at runtime, and the AssemblyLine submission link as an
external reference on the enriched observable.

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
- [Additional Information](#additional-information)

## Introduction

[AssemblyLine](https://cybercentrecanada.github.io/assemblyline4_docs/)
is a malware-analysis platform developed by the Canadian Centre for
Cyber Security. It can run files through a configurable pipeline of
static + dynamic analysers and reports back maliciousness scores,
extracted IOCs, ATT&CK technique observations, and submission
metadata.

This connector wires AssemblyLine into OpenCTI as an
**internal-enrichment** connector: whenever an analyst (or a
playbook) asks OpenCTI to enrich a `StixFile` or `Artifact` whose
content is available through OpenCTI's storage, the connector
downloads the file, submits it to AssemblyLine, polls until the
analysis completes (within a configurable timeout), and pushes
back:

- A `Malware-Analysis` SDO that records the AssemblyLine submission
  id, profile, verdict and score in the *Malware Analysis* section
  of the enriched observable.
- A `Note` summarising the verdict, the number of indicators
  created, and the AssemblyLine portal link.
- Optionally: STIX `Indicator` objects for every malicious IOC
  AssemblyLine extracted (domains, IPs, URLs) and `Malware` SDOs
  for every malware family attributed to the sample.
- Optionally: matching `Observable` objects linked to the
  indicators via `based-on` relationships
  (`ASSEMBLYLINE_CREATE_OBSERVABLES=true`).
- Optionally: `Attack-Pattern` objects for every MITRE ATT&CK
  technique observed at runtime, linked to the generated
  indicators with `related-to` relationships.
- An `External-Reference` on the enriched observable pointing back
  to the AssemblyLine submission.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- A reachable AssemblyLine 4 deployment with API credentials
  (`user` + `apikey`) authorised to submit files and read analysis
  results.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

They can be set through the `config.yml` file (manual deployment), a `.env` file or
environment variables in `docker-compose.yml` (Docker deployment). Environment
variables take precedence.

> **Note:** `ASSEMBLYLINE_MAX_TLP` is deprecated. Use the standard
> `CONNECTOR_MAX_TLP` instead (default `TLP:AMBER`): observables marked above
> this TLP are skipped, so their file content is never sent to the external
> AssemblyLine deployment.

## Deployment

### Docker Deployment

Configure `internal-enrichment/assemblyline/docker-compose.yml` and
start the connector:

```bash
docker compose up -d
```

### Manual Deployment

```bash
cp config.yml.sample config.yml
# edit config.yml and fill in opencti.token, assemblyline.url,
# assemblyline.user, assemblyline.apikey, ...
pip3 install -r src/requirements.txt
python3 src/main.py
```

## Usage

Once the connector is registered with OpenCTI, enrichment is
triggered either automatically (if `CONNECTOR_AUTO=true`) on every
in-scope observable, or manually from the OpenCTI UI on a `StixFile`
or `Artifact` observable.

## Behavior

1. The connector downloads the observable's file content from OpenCTI's storage API through `pycti`'s `helper.api.fetch_opencti_file`, inheriting the platform's session timeouts, retries, custom CA bundles and proxy / SSL settings.
2. The file is submitted to AssemblyLine via a multipart `POST` to `/api/v4/submit/` with the configured submission profile. The submission classification mirrors the source observable's TLP marking — `TLP:CLEAR` → `TLP:C`, `TLP:GREEN` → `TLP:G`, `TLP:AMBER` → `TLP:A`, `TLP:RED` → `TLP:R` — so AssemblyLine never receives a classification lower than the source carries in OpenCTI. Operators with a customised AssemblyLine classification engine can still pin a fallback default via `ASSEMBLYLINE_CLASSIFICATION` (used when the source observable has no recognisable TLP marking). The `assemblyline-client` Python SDK is used for polling, summary retrieval and the SHA-256 deduplication lookup.
3. The connector polls until the submission reaches a terminal state, or until `ASSEMBLYLINE_TIMEOUT` seconds have elapsed. Terminal AssemblyLine states (`failed` / `error` / `cancelled`) are surfaced immediately as an `AssemblyLineTerminalError` rather than waiting for the global timeout.
4. AssemblyLine results are converted into OpenCTI STIX objects:
   - `Malware-Analysis` SDO for the *Malware Analysis* section.
   - `Indicator` SDOs for every malicious IOC (domains, IPs, URLs), labelled `malicious` with `x_opencti_score=80`. When `ASSEMBLYLINE_INCLUDE_SUSPICIOUS=true`, suspicious-only IOCs are also emitted as separate `Indicator` SDOs labelled `suspicious` with `x_opencti_score=50`, so the OpenCTI UI keeps the two classifications distinct.
   - Matching `Observable` objects linked via `based-on` when `ASSEMBLYLINE_CREATE_OBSERVABLES=true` (one per indicator, sharing its label and score).
   - `Malware` SDOs for every malware family attributed by AssemblyLine.
   - `Attack-Pattern` SDOs for every MITRE ATT&CK technique observed, linked to the generated indicators with `related-to` relationships.
   - A `Note` summarising the verdict + counts.
   - An `External-Reference` attached to the enriched observable pointing back to the AssemblyLine submission.

All derived analysis SCOs and Indicators inherit the source observable's `object_marking_refs` — a `TLP:AMBER` source produces `TLP:AMBER` analysis objects, never silently downgraded to `TLP:CLEAR`.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` to get verbose tracing of:

- The AssemblyLine submission URL and id.
- Per-step polling state and elapsed time.
- The raw tag / IOC counts extracted from the AssemblyLine result.

## Additional Information

- [AssemblyLine 4 documentation](https://cybercentrecanada.github.io/assemblyline4_docs/)
- [`assemblyline-client` PyPI](https://pypi.org/project/assemblyline-client/)
