# cli-test-connector

Runs one data provider end to end from the command line: it polls from a start
date, extracts and transforms every id returned, and writes each bundle as a JSON
file. It sends nothing to OpenCTI and keeps no state between runs. It runs the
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
  A date without time zone is UTC. Required.
- `--limit <n>`: extract and transform at most `n` ids: a first poll can return
  thousands of ids, and each extract is one call to the source.
- `--env-file <path>`: load this file instead of the `.env` of the current directory.
- `--list`: print the installed provider names and exit.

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

## Log

One line per step on standard error: the settings, the provider, the poll (number of
ids and next cursor), each id (`Extract 2/5 <id>`, then its transform and its file),
and a summary. `DEBUG` adds the detail of each step.

An error is one line, `<ExceptionType>: <message>`, with the id when it concerns one
(`Element <id> failed, skipped: ...`). The traceback is not shown at `INFO`: set
`CLI_TEST_CONNECTOR_LOG_LEVEL=DEBUG` to see it.

## Exit codes

- `0`: nothing failed (an empty poll is a success too).
- `1`: the poll failed (no file is written), or one or more ids failed. Each failure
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
