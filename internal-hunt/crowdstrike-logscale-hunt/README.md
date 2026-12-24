# OpenCTI CrowdStrike LogScale Hunt connector

Searches CrowdStrike Falcon Next-Gen SIEM, or a LogScale cluster, for the threat
hunts analysts launch in OpenCTI, and reports what it found.

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | - | - |

## Introduction

A hunt asks "has my environment seen this over the last N days?". This connector
answers for one repository. It searches:

- **values**: IP addresses, domains, file hashes, and URLs if you collect them;
- **Sigma rules**, translated to LogScale with [pySigma](https://github.com/SigmaHQ/pySigma);
- **LogScale queries**, run as they were written.

Rules never run without approval: OpenCTI first asks the connector for the exact
query, an analyst reads it, and the connector then runs that text unchanged.

For each value and rule it reports how many events matched, on which hosts, the
first and last dates, and a few events. A search that failed or did not read
everything is reported as such, never as "not seen".

## Installation

### Requirements

- OpenCTI Platform with the `THREAT_HUNTING` feature enabled.
- **Falcon Next-Gen SIEM**: an API client with the **NGSIEM** scope, Read and
  Write. Create it in **Support and resources > API clients and keys**. Write is
  needed to start a search. The connector changes no data: it only creates and
  deletes its own searches.
- **or a LogScale cluster**: an API token allowed to search the repository.

## Configuration

Every option is described in [CONNECTOR_CONFIG_DOC.md](./__metadata__/CONNECTOR_CONFIG_DOC.md).
These are the ones to look at:

| Parameter | Docker environment variable | Default | Mandatory | Description |
|---|---|---|---|---|
| OpenCTI URL | `OPENCTI_URL` | | Yes | |
| OpenCTI token | `OPENCTI_TOKEN` | | Yes | |
| Connector ID | `CONNECTOR_ID` | | Yes | A unique UUIDv4 |
| Connector scope | `CONNECTOR_SCOPE` | `ipv4,ipv6,domain,md5,sha256,sigma,logscale` | No | What is searched |
| Deployment | `CROWDSTRIKE_LOGSCALE_HUNT_DEPLOYMENT` | `falcon` | No | `falcon` or `logscale` |
| URL | `CROWDSTRIKE_LOGSCALE_HUNT_BASE_URL` | | Yes | API of your Falcon cloud, e.g. `https://api.us-2.crowdstrike.com`, or LogScale URL |
| Client ID and secret | `CROWDSTRIKE_LOGSCALE_HUNT_CLIENT_ID`, `CROWDSTRIKE_LOGSCALE_HUNT_CLIENT_SECRET` | | With `falcon` | |
| API token | `CROWDSTRIKE_LOGSCALE_HUNT_API_TOKEN` | | With `logscale` | |
| Retention | `CROWDSTRIKE_LOGSCALE_HUNT_RETENTION_DAYS` | | Yes | How many days of events you keep: the shortest retention of the data searched |
| Repository | `CROWDSTRIKE_LOGSCALE_HUNT_REPOSITORY` | `search-all` | No | Repository or view |
| Sigma mapping | `CROWDSTRIKE_LOGSCALE_HUNT_SIGMA_MAPPING` | | No | Path of your own pySigma pipeline |
| Fields per kind | `CROWDSTRIKE_LOGSCALE_HUNT_<KIND>_FIELDS` | Falcon, then CrowdStrike Parsing Standard | No | e.g. `CROWDSTRIKE_LOGSCALE_HUNT_IPV4_FIELDS=RemoteAddressIP4,source.ip` |

**Set the retention with care.** A hunt over a longer period is reported as
incomplete. Too high a number would let OpenCTI say "not seen" about events that
no longer exist.

**URLs and SHA-1 are off by default.** The Falcon sensor does not record them, so
they would always be "not seen". Add `url` and `sha1` to the scope if you ingest
logs that hold them.

### Sigma mapping

If your logs do not use the field names of Falcon, map them with a
[pySigma pipeline](https://sigmahq-pysigma.readthedocs.io/en/latest/Processing_Pipelines.html).
It is applied after the default one. An invalid file stops the connector at startup.

```yaml
name: my mapping
priority: 100
transformations:
  - id: proxy_fields
    type: field_name_mapping
    mapping:
      c-uri: url.original
```

## Behavior

- A value matches a field that holds exactly this value, whatever the letter case
  (except for URLs). A hunt for `example.com` does not match `www.example.com`.
- IPv6 addresses match in their short and long forms.
- Values are searched 50 at a time. When LogScale returns as many rows as allowed,
  the search is split until every value has its answer.
- A LogScale query that ends with an aggregate, such as `groupBy()`, is seen when
  it returns a row that is not only zeros. Its rows are counted, not its events,
  and it has no first or last date.
- One hunt runs at a time. Cancelling it in OpenCTI stops the current search
  within about 15 seconds.

### Limits

- One indicator must hold one Sigma rule. Correlations are not supported.
- Sigma rules that combine IP ranges with `or`, compare two fields or use
  `exists` are refused by pySigma for LogScale. OpenCTI shows the error.
- A Sigma field with no mapping is kept as it is written in the rule: the query
  runs, and matches nothing. Check the field names before approving.
- Hunts on Falcon have no link to the Falcon console. Copy the query to
  **Advanced event search** instead.

## Tested on

- Falcon Next-Gen SIEM (us-2), December 2026: values, Sigma rules and native queries.
- LogScale cluster: with simulated answers only, not on a real cluster.
