# provider-runner

A library that runs one data provider, given as a class, and writes each bundle
as a JSON file. It depends on the `shared` contract and on no provider: the code
that calls it, a [connector](../connectors/), chooses the provider. It sends
nothing to OpenCTI and keeps no state between runs.

## Calls

A connector needs one call, after loading its `.env`:

```python
from provider_runner import run_provider_from_env

result = run_provider_from_env(MyProvider)
```

It polls from now minus the lookback and calls `extract_since` with the runner
settings. It loads no file: it reads the process environment.

| Variable | Meaning | Default |
|---|---|---|
| `PROVIDER_RUNNER_OUTPUT_PATH` | Folder of the files; a relative path is relative to the current directory | `output` |
| `PROVIDER_RUNNER_LIMIT` | Maximum ids processed, at least 1 | no limit |
| `PROVIDER_RUNNER_LOOKBACK` | How far back to poll, ISO 8601 duration (`PT1H`, `P1D`) | `PT1H` |
| `PROVIDER_RUNNER_SAVE_NATIVE` | Also write the native models (`true`/`false`) | `false` |

An empty value means unset. An invalid one raises `SettingsError` before the
provider is built.

The two other calls take explicit arguments:

```python
from datetime import UTC, datetime
from pathlib import Path

from provider_runner import extract_id, extract_since

result = extract_since(MyProvider, datetime(2026, 12, 1, tzinfo=UTC), Path("output"), limit=2)
extract_id(MyProvider, "some-id", Path("output"), save_native=True)
```

- `extract_since(provider_class, since, output_path, *, limit=None, save_native=False)`
  polls once from `since` (UTC when it has no time zone), then extracts and
  transforms each id returned. `limit` caps the number of ids processed, not the
  poll: a poll from an old date can return thousands of ids.
- `extract_id(provider_class, id, output_path, *, save_native=False)` runs one
  element without polling.

All three return a `RunResult`: `polled` (`None` without a poll), `written`, `failed`
and `exit_code` (1 when an id failed).

## What the caller does

- **Settings.** The runner builds the provider from its settings type, read from
  the process environment. Load your `.env` before the call.
- **Log.** Each step is logged by the `provider_runner` loggers; configure logging
  to see it, for example `logging.basicConfig(level=logging.INFO)`. Secrets are
  never logged.
- **Errors.** A missing or invalid setting raises `SettingsError`, naming the
  variables. Errors of the build and of the poll reach the caller. A failing id is
  logged as one line with its id, counted, and the run goes on; the traceback is at
  `DEBUG`.

## Output

Files are written directly in `output_path`, created when absent:

```
<YYYYMMDDTHHMMSSZ>-<bundle id>.json     the STIX 2.1 bundle
<YYYYMMDDTHHMMSSZ>-<element id>.json    the native model, with save_native
```

The date and time are those at which the extract of the element started, so the
two files of one element sort together. In an element id, characters outside
`A-Z a-z 0-9 . _ -` become `_`. A native file is written right after the extract,
so it stays when the transform fails. It is the model the provider returned, not
the raw HTTP response.

## Tests

```shell
uv run pytest -q
uv run mypy provider_runner
```

The tests are offline: they use a fake provider.
