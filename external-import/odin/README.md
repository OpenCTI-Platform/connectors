# OpenCTI 0DIN Threat Feed Connector

The 0DIN Threat Feed connector imports GenAI vulnerability intelligence from
[0DIN by Mozilla](https://0din.ai/marketing/threat_intel?utm_source=opencti&utm_medium=connector&utm_campaign=threatfeed&utm_content=readme_intro)
into OpenCTI.

## Get your own 0DIN Threat Feed key

The public disclosures feed works without an API key. The licensed Threat
Feed, including sample exploit prompts, requires a 0DIN Threat Feed key:
[Get your own 0DIN Threat Feed key](https://0din.ai/contact?intent=intel-access&utm_source=opencti&utm_medium=connector&utm_campaign=threatfeed&utm_content=readme_cta).

## Introduction

The connector supports two feeds:

- **Public disclosures (default, no API key):** imports the unauthenticated
  STIX 2.1 bundle at `GET /api/v1/disclosures.stix`. It contains 0DIN
  disclosures as Reports, Vulnerabilities (with severity, security boundary,
  taxonomy, affected models and test results in the property extension),
  affected Software, and `related-to` relationships. Prompt content is not
  present in the public feed.
- **Gated threat feed (optional, requires an API key):** imports the JSON
  feed at `GET /api/v1/threatfeed/` with `Authorization: <api_key>`. In
  addition to the report metadata, reports carry sample `messages` with
  exploit prompts. The connector maps these to AI-Prompt observables,
  deterministic STIX Indicators, and `based-on` relationships.

The connector follows the source API's 25 requests/minute limit, honours
`Retry-After` on HTTP 429 (falling back to a one hour backoff), and bounds
pagination with `ODIN_MAX_PAGES`.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8
- A 0DIN Team or Enterprise API key only if you want the gated JSON threat
  feed

### Configuration

Find all configuration variables in
[Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md).

The `opencti` and `connector` sections in `docker-compose.yml` and
`config.yml` work as for any other connector. See
[OpenCTI's connector documentation](https://filigran.io/docs/deploy/integrations/how-they-run/).

Key connector-specific variables:

| Variable | Description | Default |
| --- | --- | --- |
| `ODIN_API_URL` | 0DIN API base URL | `https://0din.ai` |
| `ODIN_API_KEY` | Optional API key for the gated JSON threat feed | unset |
| `ODIN_TLP_LEVEL` | TLP marking applied to created objects | `clear` |
| `ODIN_IMPORT_SINCE` | Initial `since` lower bound (ISO-8601 or duration) | `P30D` |
| `ODIN_IMPORT_PUBLIC_DISCLOSURES` | Import the public STIX bundle | `true` |
| `ODIN_IMPORT_THREAT_FEED` | Import the gated JSON feed when a key is set | `true` |
| `ODIN_PAGE_SIZE` | Records per API page | `100` |
| `ODIN_MAX_PAGES` | Maximum API pages per feed and run | `100` |
| `ODIN_REQUEST_TIMEOUT` | Per-request timeout in seconds | `60` |

## Deployment

### Docker

```shell
docker build -t opencti/connector-odin:latest external-import/odin
docker compose -f external-import/odin/docker-compose.yml up -d
```

### Manual

Create `config.yml` from `config.yml.sample`, install
`src/requirements.txt`, then run from `src/`:

```shell
python main.py
```

## Behavior

- Each run imports enabled feeds. The public feed is small and re-imported
  in full; its STIX objects (including the 0DIN property-extension and source
  timestamps) are passed through as-is with the configured TLP marking applied
  to each object, so repeated imports stay idempotent via the source STIX IDs.
- The gated feed is fetched with the `since` parameter set from the
  connector state (`threat_feed_last_updated`), falling back directly to
  `ODIN_IMPORT_SINCE` when no gated-feed checkpoint exists. The checkpoint
  advances only past reports that converted successfully; a report that
  fails validation or conversion holds the checkpoint before it so it is
  retried on the next run.
- Reaching `ODIN_MAX_PAGES` before the last page fails the run with a
  `DataRetrievalError` instead of saving a checkpoint past unread pages;
  increase `ODIN_MAX_PAGES` to import the remaining pages.
- A malformed item is logged at WARNING and skipped; it does not fail the
  run.
- Every bundle includes the 0DIN author identity and the configured TLP
  marking definition.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` for verbose request and conversion logs.
Logs use structured `meta=` context for endpoints, parameters, counts and
errors without exposing API keys.
