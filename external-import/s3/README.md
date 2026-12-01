# OpenCTI S3 Import connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

## Installation

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

## Behavior

### Processing Strategy

The connector uses a **fail-fast** strategy:

1. **Wait** until the ingestion works sent by the previous run are complete
2. **List** the files of each configured prefix, **oldest upload first**, at most 1,000 files per prefix and per run. Since processed files are deleted (`S3_DELETE_AFTER_IMPORT=true`, the default), the next runs take the rest of the backlog; with `S3_DELETE_AFTER_IMPORT=false` (debug) the same 1,000 oldest files are processed again on every run and the others are never reached
3. **Fetch and parse** these files
4. **Resolve versions** across all the files of the run (see below) and **build** every bundle before the first one is sent
5. For each file:
   - **Send** its bundle to OpenCTI
   - **Delete** the file from S3 only after successful processing
6. If **any error occurs** at any step, the run **stops immediately**: the error is reported to OpenCTI and the next run starts again. A failure on one file only skips that file (see Error Handling)

Runs are scheduled by the standard connector scheduler: one run every `CONNECTOR_DURATION_PERIOD` (30 seconds by default), or a single run when `CONNECTOR_RUN_AND_TERMINATE=true` or the period is zero.

### Versioning

The same entity, typically a vulnerability, can be published several times in a short window. OpenCTI workers apply bundles in parallel, and an upsert of equal confidence overwrites the fields of an entity whatever its `modified` date. The connector therefore makes sure that the newest version of an entity always wins:

- **Within a run**: all the versions of an entity found in the files of the run are merged, and every bundle that contains the entity carries the result. Single-valued fields come from the newest version (highest `modified`), multi-valued fields (labels, external references, aliases, history entries) keep the values of all versions, as OpenCTI does when the versions are applied in order; the source fields that the connector turns into labels and aliases (`x_zero_day`, `x_wormable`, `x_notable_vuln`, `x_and_prior_versions`, `x_alias`) follow the same rule, so a label or an alias of an older version is kept. The ID and the references of each copy (author, markings, object references) stay those of its own file, so every reference still resolves within its bundle. Whatever order the bundles are applied in, the entity ends up with its newest content.
- **Against the platform**: a vulnerability whose `modified` date is older than the `x_opencti_modified_at` already stored in OpenCTI is reduced to a reference (type, ID, name, author and markings). Its fields and its Title, Analysis and History notes are not sent, so they cannot overwrite the newer version. Its relationships and the other objects of its file are still sent. The IDs of the notes derive from the `created` date of the file, never from the one the platform holds, which other sources set too (the CVE connector sets the NVD publication date). Versions 7.261016.0 to 7.261026.0 derived them from the older of the two dates: the ID they gave is sent as an alias, so the notes they created are updated in place. This check covers vulnerabilities only: an older publication of another entity type that reaches the bucket after a newer one was already ingested by a previous run is sent as received.
- **Across runs**: a run starts only once the works sent by the previous run are complete, so a version is never applied before an older one still waiting in the queue. New files stay in the bucket in the meantime. A work that makes no progress for one hour is considered stalled: it is released once the connector queue is empty (its remaining messages are lost), while the connector keeps waiting, with a warning, as long as the queue still holds messages (for example after a worker outage). Resetting the connector state in OpenCTI clears the wait at any time.

### Multi-Platform Setup

For multi-platform deployments (multiple OpenCTI instances consuming from S3):

- **Use one dedicated bucket per connector/platform** to avoid race conditions
- Each connector processes and deletes files from its own bucket
- This ensures no data is lost due to concurrent access

### Error Handling

- If file fetching fails → run stops → file remains in S3
- If a file cannot be converted to STIX, or was deleted since it was listed → the file is skipped and reported as a warning → it remains in S3 and the other files are still sent
- If a file is not valid JSON → it is reported as a warning, then handled as a file with no valid STIX content (deleted when `S3_DELETE_AFTER_IMPORT=true`)
- If OpenCTI ingestion fails → run stops → file remains in S3
- If deletion fails → run stops → prevents inconsistent state
- If `S3_AUTHOR` is set and the author Organization cannot be created (refused, or an empty answer from the platform) → an error naming the cause is logged and the connector stops at startup; earlier versions kept running without `created_by_ref` on an empty answer

A run that stops is reported to OpenCTI with its error, so your platform team is alerted when issues occur, and no data is ever silently lost.

The S3 failures are reported with the standard connector error codes, and the work of the failed run is closed in error:

| S3 failure | Code | Criticity |
|---|---|---|
| Bucket missing (`NoSuchBucket`) | `api.not_found` | CRITICAL |
| Credentials rejected (`InvalidAccessKeyId`, `SignatureDoesNotMatch`, expired token) | `api.authentication` | CRITICAL |
| Access denied (missing permission to list, read or delete the files) | `api.authorization` | CRITICAL |
| Throttled (`SlowDown`, 429) | `api.rate_limit` | ERROR |
| S3 server error (5xx) | `api.server` | ERROR |
| Request timed out | `api.timeout` | ERROR |
| Endpoint unreachable (network, DNS, TLS) | `api.connection` | ERROR |
| Any other S3 failure | `api.unknown` | ERROR |

Any other error is reported as `other.unknown`.

A file that fails on its own is reported as a warning, and the run goes on:

| File failure | Code | Criticity |
|---|---|---|
| Not valid JSON, not UTF-8, or not a STIX bundle | `data.conversion` | WARNING |
| Cannot be converted to STIX | `data.conversion` | WARNING |
| Deleted from the bucket since it was listed (`NoSuchKey`) | `data.not_found` | WARNING |

### Original File Attachment

When `S3_ATTACH_ORIGINAL_FILE=true`, the connector will attach the original JSON file from S3 to each vulnerability entity in OpenCTI. This is useful for:

- **Audit trails**: Keep the original source data alongside the processed vulnerability
- **Debugging**: Easily access the raw data that created a vulnerability
- **Compliance**: Maintain original evidence files

The file will be visible in the "Data" tab of each vulnerability in the OpenCTI UI.
