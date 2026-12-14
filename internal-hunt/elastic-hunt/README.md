# OpenCTI Elastic Hunt connector

Searches Elasticsearch for the values of the threat hunts analysts launch in
OpenCTI, and reports what it found.

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | - | - |

## Introduction

A hunt asks "has my environment seen these IP addresses, domains, URLs or file
hashes over the last N days?". This connector answers for one Elasticsearch
cluster. It is an `INTERNAL_HUNT` connector: OpenCTI sends it the values and the
period on its queue, the connector searches, then reports to OpenCTI:

- which values were searched, unsupported or failed, kept apart on purpose: a
  search that failed is not a negative result;
- for each value seen, the number of events, the hosts, the first and last time
  it was seen, and a few events as evidence;
- the KQL query of each value and a link to Kibana Discover, so analysts can
  check a result by hand;
- how many days of events the cluster keeps, so a hunt over a longer period is
  flagged.

The Elasticsearch credentials stay in the connector. Nothing is written to the
knowledge base: analysts decide whether to record sightings or open a case.

## Installation

### Requirements

- OpenCTI Platform with the `THREAT_HUNTING` feature enabled
- An Elasticsearch cluster with ECS-shaped events, and a key allowed to search
  the hunted indices (`read` on the indices is enough)

## Configuration

| Parameter | config.yml | Docker environment variable | Default | Mandatory | Description |
|---|---|---|---|---|---|
| OpenCTI URL | `opencti.url` | `OPENCTI_URL` | | Yes | |
| OpenCTI token | `opencti.token` | `OPENCTI_TOKEN` | | Yes | |
| Connector ID | `connector.id` | `CONNECTOR_ID` | | Yes | A unique UUIDv4 |
| Connector name | `connector.name` | `CONNECTOR_NAME` | `Elastic` | No | The source name analysts see |
| Connector scope | `connector.scope` | `CONNECTOR_SCOPE` | `ipv4,ipv6,domain,url,md5,sha1,sha256` | No | Kinds of value searched |
| Elasticsearch URL | `elastic_hunt.url` | `ELASTIC_HUNT_URL` | | Yes | |
| Index pattern | `elastic_hunt.index` | `ELASTIC_HUNT_INDEX` | `logs-*` | No | |
| API key | `elastic_hunt.api_key` | `ELASTIC_HUNT_API_KEY` | | No | Or username and password |
| Retention | `elastic_hunt.retention_days` | `ELASTIC_HUNT_RETENTION_DAYS` | | No | Days of events the indices keep |
| Kibana URL | `elastic_hunt.kibana_url` | `ELASTIC_HUNT_KIBANA_URL` | | No | Links analysts to Discover |
| Fields per kind | `elastic_hunt.<kind>_fields` | `ELASTIC_HUNT_<KIND>_FIELDS` | ECS fields | No | e.g. `ELASTIC_HUNT_IPV4_FIELDS=source.ip,destination.ip` |

## Behavior

Values are searched in batches of 50 with `_msearch`, one search per value, so a
failure affects that value only. Each search is a `term` query on the fields of
the value's kind, filtered on the hunted period.
