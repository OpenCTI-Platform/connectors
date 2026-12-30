# OpenCTI BreachSpider Connector

Table of Contents

- [OpenCTI BreachSpider Connector](#opencti-breachspider-connector)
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

[BreachSpider](https://breachspider.com) matches industrial (ICS/OT) and IT products to the CVEs that affect their
**exact version**. It reads vendor CSAF advisories, CISA ICS advisories and NVD, uses the vendor's own statement where
sources disagree, and returns each finding with its affected version range, its source and the vendor's fix or
mitigation.

This connector enriches **Software** observables. It sends the observable's `vendor`, `name` and `version` (nothing
else) to the BreachSpider API and links the CVEs confirmed for that version to the Software. A BreachSpider API key is
required; a free 14-day trial key is available at https://breachspider.com/developers.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- A BreachSpider API key

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

## Deployment

### Docker Deployment

Before building the Docker container, you need to set the version of pycti in `requirements.txt` equal to whatever
version of OpenCTI you're running. Example, `pycti==6.8.12`. If you don't, it will take the latest version, but
sometimes the OpenCTI SDK fails to initialize.

Build a Docker Image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-breachspider:latest
```

Set the environment variables in `docker-compose.yml` (at least `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and
`BREACHSPIDER_API_KEY`), then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample` and replace the "**ChangeMe**" values.

Install the required python dependencies (preferably in a virtual environment):

```shell
pip3 install -r requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

The connector enriches Software observables:

- automatically, when a Software is created or updated, if `CONNECTOR_AUTO` is `true`;
- manually, from the "Enrichment" button of a Software in the OpenCTI platform;
- from a playbook, with the "Enrich through connector" step.

Give the Software its `vendor` and `version` as your inventory writes them (for example vendor `Siemens`, name
`SIMATIC S7-1500 CPU 1516-3 PN/DP`, version `2.9.4`). Order numbers also work as the name.

## Behavior

For each Software observable in scope (and at or below `CONNECTOR_MAX_TLP`):

1. Without a `version`, nothing is sent: BreachSpider compares exact versions.
2. The connector calls `POST /api/v1/assets/correlate-cves` with the vendor, name and version and a neutral asset id.
3. For every CVE **confirmed** for that version it creates:
   - a **Vulnerability** (CVE id, description, CVSS v3 or v4 vector and score, EPSS score and percentile, CWE ids,
     CISA KEV flag, links to NVD and BreachSpider);
   - a **`has` relationship** from the Software to the Vulnerability. Its description gives the affected range, the
     fix (vendor-stated or derived, with the advisory id) and the catalog product matched; vendor advisories are
     attached as external references.
4. CVEs BreachSpider lists for the product but could not confirm for the exact version are skipped, unless
   `BREACHSPIDER_INCLUDE_UNCONFIRMED=true`; their relationship then says they are not confirmed.
5. When BreachSpider cannot resolve the product, or marks the result as needing review (for example, only the product
   family matched), the connector adds a **Note** to the Software saying so (`BREACHSPIDER_CREATE_REVIEW_NOTE`). An
   unresolved or partial check is never presented as "no vulnerabilities".

The created objects carry the `BreachSpider` author and a TLP:CLEAR marking; the enriched Software itself is not
modified.

## Debugging

To see more logs, set `CONNECTOR_LOG_LEVEL` to `debug`. API errors (invalid key, rate limit) are logged with the HTTP
status, and the enrichment work is put in error.

## Additional information

- Data sent to BreachSpider: the Software's vendor, name and version only. No host names, addresses or other
  observables are sent.
- A trial key checks up to 750 devices over 14 days. For production volumes see https://breachspider.com/developers.
- API documentation: https://breachspider.com/docs/api/correlate/ · OpenAPI: https://breachspider.com/openapi.json
