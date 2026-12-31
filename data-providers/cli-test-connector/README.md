# cli-test-connector

Runs one data provider end to end from the command line: it polls from a start
date, extracts and transforms every id returned, and writes each bundle as a JSON
file. With `--id`, it skips the poll and runs one element. It sends nothing to OpenCTI and keeps no state between runs. It runs the
providers installed in the environment it is started in, found by their entry
point (group `stix_data_providers`); it does not depend on the folder layout.

## Run a provider

From the root of the repository:

```shell
uv run --no-project --with-editable data-providers/cli-test-connector \
  --with-editable data-providers/external-import/vulnerability-lookup/vulnerability \
  cli-test-connector vulnerability-lookup-vulnerability --since 2026-12-01 --limit 2
```

- `--no-project --with-editable data-providers/cli-test-connector` puts the tool in a
  temporary environment, with its dependencies. Do not use `--project` here: the tool's
  own `.venv` script ignores the providers added with `--with-editable`. The first run
  builds that environment; `uv` keeps it in its cache afterwards.
- `--with-editable <provider dir>` installs a provider in that same environment. Repeat
  it to install several providers together; providers whose libraries conflict cannot
  share an environment, run them one at a time.
- `cli-test-connector <name>` is the provider's entry point name, for example
  `crowdstrike-actor`. `cli-test-connector --list` prints the installed names.

Options:

- `--since <date>`: start date, ISO 8601 (`2026-12-01` or `2026-12-01T00:00:00Z`).
  A date without time zone is UTC. Required unless `--id` is given.
- `--id <id>`: extract and transform this one element, without polling, for example
  to look at a record that failed or to compare it with the connector. One id only.
  It cannot be combined with `--since` nor `--limit`: the tool stops with a usage error
  (exit code 2) before reading any settings. The log says that the poll is skipped, and
  the summary has no count of ids polled.
- `--limit <n>`: extract and transform at most `n` ids: a first poll can return
  thousands of ids, and each extract is one call to the source.
- `--save-native`: also write the native model of each element, next to its bundle
  (see [Output](#output)). Off by default.
- `--env-file <path>`: load this file instead of the `.env` of the current directory.
- `--list`: print the installed provider names and exit.

Run one element by its id:

```shell
uv run --no-project --with-editable data-providers/cli-test-connector \
  --with-editable data-providers/external-import/crowdstrike/indicator \
  cli-test-connector crowdstrike-indicator --id hash_sha256_0056557cd10dd66c9da22fae07cbf491945626ce689ff65001816e8e4b105664 --save-native
```

## Settings

Settings come from the environment, after loading one `.env` file: the file given
with `--env-file`, otherwise the `.env` of the directory the tool is run from, when it
exists. Variables already set in the environment win over the file. With no file, the
settings are read from the environment only, and the log says so.

Copy the `.env.sample` of the provider next to where you run the tool, and fill it in:

```shell
cp data-providers/external-import/crowdstrike/actor/.env.sample .env
```

The tool's own parameters are read from the same file, under their own names
(see [`.env.sample`](.env.sample)):

- `CLI_TEST_CONNECTOR_OUTPUT_DIR`: where the bundles are written. Default: `output/` in this
  tool's folder (`data-providers/cli-test-connector/output/`), whatever the directory the tool
  is run from. A relative value is relative to the current directory.
- `CLI_TEST_CONNECTOR_LOG_LEVEL`: `DEBUG`, `INFO` (default), `WARNING` or `ERROR`.

Secrets are never logged.

## Output

Each bundle is one file, in a folder per provider:

```
data-providers/cli-test-connector/output/<provider>/<YYYYMMDDTHHMMSSZ>-<bundle id>.json
```

The date and time are the UTC time at which the extract of that element started. The file holds the bundle, as
pretty-printed STIX 2.1 JSON, and its bundle id is the one in its name. The `output/`
folder is git-ignored by the tool's own `.gitignore`.

With `--save-native`, the native model of each element is written in the same folder,
right after its extract and before its transform:

```
data-providers/cli-test-connector/output/<provider>/<YYYYMMDDTHHMMSSZ>-<element id>.json
```

```
output/cvelistv5-cve/
  20261211T151846Z-CVE-2024-10270.json            <- native model (--save-native)
  20261211T151846Z-bundle--088b81ea-....json      <- STIX bundle
```

- **Same date and time.** The two files of one element share the date and time of its
  extract, so they sort next to each other.
- **What the file holds.** The native model exactly as the provider's `extract` returned
  it, dumped as pretty-printed JSON: field names are the source's own where the model
  declares aliases (`cveId`, `dateUpdated`), and fields the model does not declare are
  kept. It is not the raw HTTP response: a provider may build its model from several
  calls or add fields of its own.
- **Kept on failure.** An element whose transform fails still has its native file, which
  is when it is most useful. An element whose extract fails has none.
- **File name.** Characters of the element id outside `A-Z a-z 0-9 . _ -` become `_`, so
  an id such as `a/b:c` gives `a_b_c`. Two ids that differ only by such characters give
  the same name for the same second, and the later file replaces the earlier one.

## Log

One line per step on standard error: the settings, the provider, the poll (number of
ids and next cursor), each id (`Extract 2/5 <id>`, then its transform and its file),
and a summary. `DEBUG` adds the detail of each step.

An error is one line, `<ExceptionType>: <message>`, with the id when it concerns one
(`Element <id> failed, skipped: ...`). The traceback is not shown at `INFO`: set
`CLI_TEST_CONNECTOR_LOG_LEVEL=DEBUG` to see it.

## Exit codes

- `0`: nothing failed (an empty poll is a success too).
- `1`: the poll failed (no file is written), or one or more ids failed (with `--id`, the
  element failed or the source has no such id: no file is written). Each failure
  is logged as one line with its id; the other ids are still written.
- `2`: the run did not start: bad usage, unknown provider, invalid date, missing
  env file, settings missing or invalid (the message names the variables), or the
  provider could not be loaded or built (one line, for example a folder it cannot
  create, and no poll).

## Tests

```shell
uv run pytest -q
uv run mypy cli_test_connector
```

The tests are offline: they use a fake provider and never call a source.
