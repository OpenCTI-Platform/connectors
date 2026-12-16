# FIRST EPSS Bulk connector: deprecation notice

> [!CAUTION]
> The FIRST EPSS Bulk connector is **deprecated** and will be removed in a future
> release. Migrate to [`first-epss`](../../internal-enrichment/first-epss).

## Status

| Item | Value |
|------|-------|
| Connector | `external-import/first-epss-bulk` (image `opencti/connector-first-epss-bulk`) |
| Deprecated since | 2026-12-16 |
| Planned removal | Not scheduled yet. It will be announced in advance. |
| Support until removal | None. Support stops on the deprecation date. |
| Recommended alternative | [`first-epss`](../../internal-enrichment/first-epss) ("FIRST EPSS", image `opencti/connector-first-epss`) |

## What changes for you

- Until the removal the connector keeps running, but it is no longer supported.
- It logs a `[DEPRECATED]` warning at startup and at every run, and prints a
  `FutureWarning` on stderr when the process starts.
- The connector is listed as "FIRST EPSS Bulk (Deprecated)" in the catalog.
- On the removal, the source code and the image
  `opencti/connector-first-epss-bulk` are no longer maintained or published.
  The date will be announced here and on the channels below before it happens.

## How to migrate

1. Deploy [`first-epss`](../../internal-enrichment/first-epss) following its
   README. It enriches vulnerabilities with the same EPSS score and percentile.
2. Stop and remove the `connector-first-epss-bulk` container once `first-epss`
   runs.

Data already imported stays in OpenCTI. EPSS values written by this connector
stay on the vulnerabilities until `first-epss` overwrites them.

## Announcement text

**Title:** FIRST EPSS Bulk connector deprecated, use first-epss

**Body:**

> The FIRST EPSS Bulk connector for OpenCTI (`external-import/first-epss-bulk`)
> is deprecated as of 2026-12-16. It will be removed in a future
> release. The removal date will be announced in advance.
>
> **What you need to do:** migrate to the FIRST EPSS internal-enrichment
> connector (`internal-enrichment/first-epss`). Until the removal, the bulk
> connector keeps running and logs a deprecation warning at every run, but it is no longer supported.
>
> **What stays the same:** data already imported into OpenCTI is kept.
>
> **Where to find help:** migration steps are in
> [DEPRECATION.md](https://github.com/OpenCTI-Platform/connectors/blob/master/external-import/first-epss-bulk/DEPRECATION.md).

**Short version (chat, release notes):**

> ⚠️ FIRST EPSS Bulk connector deprecated, use `first-epss`. Removal date to be
> announced.

## Where this deprecation is marked

Kept so the removal is a mirror image of the deprecation.

| Channel | Location |
|---------|----------|
| Catalog and composer | `__metadata__/connector_manifest.json` (`title`, `description`, `short_description`) |
| README | banner and "Deprecation notice" section in `README.md` |
| Runtime | `src/deprecation_notice.py`, called from `src/main.py` and `src/connector/connector.py` |
| Image | `org.opencontainers.image.description` label in `Dockerfile` |
| Deployment samples | header comment in `docker-compose.yml` and `src/config.yml.sample` |
