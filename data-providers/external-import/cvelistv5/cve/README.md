# cvelistV5 CVE data provider

`Cvelistv5CveDataProvider` implements the
[`StixDataProvider`](../../../shared/stix_data_provider.py) contract for the
**cve** stream of the [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5)
git repository: one JSON file per CVE record (CVE JSON 5.x), every change of a
record being a commit.

The source is a git repository, read through a local clone with
[GitPython](https://github.com/gitpython-developers/GitPython), as the
connector does. Unlike the connector (a full clone of about 8 GB), the clone is
partial and shallow: one commit and no blob at first, then the history back to
the date each poll needs; a record's blob is downloaded when it is read.

| Step | Git command | Result |
|------|-------------|--------|
| first use | `git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch <branch> <url>` | Local clone in `CVELISTV5_LOCAL_PATH`, when the directory is missing or empty |
| `poll_new_ids(cursor)` | `git fetch [--shallow-since=<cursor - 1 day>] origin +refs/heads/<branch>:refs/remotes/origin/<branch>`, `git rev-list -1 --before=<cursor> origin/<branch>` (the base), `git diff --name-only --no-renames --diff-filter=d <base> origin/<branch> -- cves/` | CVE ids of the record files added or modified after the cursor |
| `extract(id)` | `git show origin/<branch>:cves/<year>/<NNxxx>/<id>.json` | `CveRecord`: the full record |
| `get_object_creators()`, `add_relationships(data, bundle)` | none | Bundle of one CVE: the `vulnerability` (description, references, CWE labels, CVSS v3/v4 as external references), the vendor `identity` organizations, the affected and fixed `software` observables, one `note` per workaround, solution, exploit and configuration, and `related-to` relationships from each software to the vulnerability and to its vendor. A REJECTED or RESERVED record, or one without description, gives an empty bundle. See [`transform-report.yml`](transform-report.yml) |

The API maturity of this stream is in [`../api-maturity.yml`](../api-maturity.yml)
(used 3 by the connector, available 3), and its data source in
[`../datasource.yml`](../datasource.yml).

## Polling rules

- **All or nothing.** A poll fetches and lists the whole difference, or raises
  `Cvelistv5APIError`. The caller then keeps its cursor and runs the whole poll
  again.
- **Next cursor = poll start - 5 minutes** (`POLL_OVERLAP`). The margin absorbs
  clock drift and commits dated a little before they are pushed; an id seen
  again is harmless.
- **No paging**: the difference between the last commit before the cursor and
  the fetched branch is computed at once on the local clone, sorted on the
  path, that is on the CVE id. Ids are returned once per poll.
- **No commit before the cursor** in the local history: every record of the
  branch is returned (a superset, never a gap).
- Files other than CVE records (`delta.json`, `deltaLog.json`), deleted files,
  and records of a year before `CVELISTV5_HISTORY_START_YEAR` are left out.
- **First run**: from `CVELISTV5_CVE_START_DATE`, or 30 days back.

## Settings

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `CVELISTV5_REPO_URL` | no | `https://github.com/CVEProject/cvelistV5.git` | Git repository (can point to an internal mirror) |
| `CVELISTV5_REPO_BRANCH` | no | `main` | Branch to follow |
| `CVELISTV5_LOCAL_PATH` | no | `/opt/cvelistV5` | Directory of the local clone; cloned when missing or empty, must be writable |
| `CVELISTV5_HISTORY_START_YEAR` | no | `2024` | Oldest year of CVE ids returned (1999 at least) |
| `CVELISTV5_CVE_START_DATE` | no | 30 days before the first poll | Start of the first poll (ISO 8601) |

The repository is public: there is no credential.

## Tests

From this directory, with [uv](https://docs.astral.sh/uv/) and a `git` binary:

```shell
uv sync                              # environment with the shared package and GitPython
uv run pytest -m "not integration"   # unit tests, no network
uv run mypy cvelistv5_cve            # type check
```

Integration tests clone and fetch the real repository (about 30 MB, a few
seconds): one poll over the last 30 days must return at least one id, and the
first id must extract. They need no credential. The clone goes to
`CVELISTV5_LOCAL_PATH` when it is set (in the environment or in a git-ignored
`.env` file in this directory, see `.env.sample`), else to a temporary
directory:

```shell
uv run pytest -m integration -rs
```
