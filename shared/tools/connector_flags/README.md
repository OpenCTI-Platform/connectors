# connector-flags

Checks the criteria of a flag in a connector manifest, then turns the flag on.

Today there is one flag, `manager_supported`. It marks a connector whose
configuration is validated by Pydantic settings built on `connectors-sdk` and
that ships a generated config schema. Setting it by hand skips the checks that
make it true, and the guards behind it (the linter, `mise run gs`, the metadata
tests) only fail after the fact. This tool checks first and writes second.

It only turns a flag on. Nothing in it accepts `false` as a target value, and a
flag that is already `true` is never modified, even when its criteria no longer
hold. `check` does report that case, as a regression.

Who uses it:

- Filigran maintainers and contributors, locally, to enable a flag.
- The advisory CI workflow, to tell a PR author that a connector qualifies.
- The migration skill and agent, as the last step of a migration.

## Installation

The package depends on `connector-linter`, which lives next to it. It is managed
with [uv](https://docs.astral.sh/uv/).

```bash
cd shared/tools/connector_flags
uv sync
```

The examples below run from `shared/tools/connector_flags`.

## Usage

### Check a connector (read only)

```bash
uv run connector-flags check ../../../external-import/abuse-ssl
```

For each connector and each flag, the output says whether the flag is
activatable, blocked (with the failing criteria and a hint for each), already
active, or regressed. `check` always exits 0: it is advice, not a gate.

A flag that is already on is checked too, read only. It is **regressed** when a
blocking criterion no longer holds, for example a connector that is
`manager_supported` but whose `ConnectorSettings` is no longer exported, so its
config schema can no longer be generated. Otherwise it is reported as already
active. `apply` never touches such a flag: fixing it is a decision for a person.

Options:

- `--flag NAME`, repeatable: handle only these flags. The default is every
  registered flag.
- `--format text|json|github|markdown`: `github` prints `::notice` annotations
  for activatable connectors only, `markdown` is for job summaries and comments.
- `--only-activatable`: report only the connectors that can enable a flag.
- `--only-regressed`: report only the flags that are on but regressed. Given
  together with `--only-activatable`, report both.
- `--schema-generation-only`: for a flag that is already on, check only the
  criteria that decide whether its config schema can still be generated (for
  `manager_supported`: MS5 and MS11). It is meant for spotting a
  regression without the noise of long-standing gaps. A flag that is off always
  gets the full check, so "activatable" keeps its meaning.

### Enable a flag (local use)

```bash
uv run connector-flags apply ../../../external-import/abuse-ssl --flag manager_supported
```

`apply` evaluates the criteria. When they all hold, it writes the flag in the
manifest, then runs the flag's post-activation step. For `manager_supported`
that step is `mise run gs <path>`, which generates the config schema and proves
what a static check cannot: that `ConnectorSettings` imports. If the step fails,
the tool puts back the exact original bytes of the manifest. That undoes its own
write and nothing else.

Review the diff and commit the manifest and the generated schema together.

Options:

- `--flag NAME`, repeatable: as for `check`.
- `--no-post-activate`: skip the post-activation step. Use it only when `mise` is
  not available, then run `mise run gs <path>` yourself.

Exit code: 1 when a flag named with `--flag` could not be enabled (blocked,
rolled back or error), 0 otherwise. Without `--flag`, `apply` always exits 0.

### List the flags

```bash
uv run connector-flags list
```

## What the tool writes

`manifest.activate_flag` is the only code that turns a flag on. It rewrites the
text of `connector_manifest.json` in place and never loads and dumps it, because
most manifests have no trailing newline and a few are not indented with two
spaces. Only `"manager_supported": false` becomes `"manager_supported": true`.
The result always has a single space after the colon, the form `mise run gs`
looks for. Everything else stays identical to the byte.

A missing key, a value that is not a boolean, invalid JSON, or text that cannot
be located unambiguously gives an error and writes nothing.

## The `manager_supported` criteria

All criteria are static, so no virtualenv is needed. They come from the
migration procedure in
`.claude/skills/connector-manager-supported-migration/references/procedure.md`,
and are calibrated on the connectors that are already manager-supported.

A **blocking** criterion must pass before the flag can be enabled. An
**advisory** criterion is still evaluated and reported, as a `note`, but a
connector that fails it can enable the flag, and an active flag that fails it is
not regressed. Only what the flag cannot work without blocks: the manifest key
(MS1), the dependency and the settings export that the schema generator needs
(MS5, MS11), and a connector id that no other connector uses (MS13). A check that
reads the code to guess something (MS2, MS9, MS14) can be wrong, so it never
blocks: a false positive would stop a connector for nothing. The other advisory
ones are good practice or the ideal end state of a migration, which most existing
connectors do not reach yet. The real proof that the schema generates is
`mise run gs`, which `apply` runs right after writing the flag.
To make one required, set `blocking=True` on its `Criterion` in
`connector_flags/flags/manager_supported/criteria.py`.

| Id | Blocking | Criterion |
|---|---|---|
| MS1 | yes | The manifest exists and `manager_supported` is a boolean. |
| MS2 | no | VC305 has no error: the connector has a settings implementation, not legacy `get_config_variable`. A custom pydantic `BaseSettings` (a warning) is accepted. |
| MS3 | no | VC325 has no error: minimal settings tests exist. |
| MS4 | no | VC104 has no error: the config samples exist and follow the conventions. |
| MS5 | yes | The schema generator can find its dependency: the shallowest `requirements.txt` mentions `connectors-sdk` or `pydantic-settings`, or the shallowest `pyproject.toml` mentions `connectors-sdk`. Same rule as `mise run gs`. |
| MS6 | no | `docker-compose.yml` exists (not `.yaml`) and `CONNECTOR_TYPE` appears in no sample or compose file. |
| MS7 | no | `ConnectorSettings` (or `ConfigLoader`) has a `connector` field typed by a subclass of `Base<Type>ConnectorConfig` for the connector's type. |
| MS8 | no | `connector.id` defaults to a UUIDv4 literal. Without it the connector cannot be deployed from the catalog without manual input. |
| MS9 | no | No `get_config_variable`, and no yaml loading of `config.yml`, in `src/`. |
| MS10 | no | Every `OpenCTIConnectorHelper` is built with `config=...to_helper_config()`. |
| MS11 | yes | `ConnectorSettings` or `ConfigLoader` is exported from `src/__init__.py` or `src/main.py`, which is what the schema generator imports. |
| MS12 | no | `tests/test-requirements.txt`, `tests/conftest.py`, the four named tests of `tests/tests_connector/test_settings.py` and the three of `tests/test_main.py`. |
| MS13 | yes | The UUID `connector.id` defaults to appears in no other connector: two connectors must never share an id. The connector may repeat its own id, in its tests for instance, and the `tests` directories of other connectors are not searched. |
| MS14 | no | `connector.scope` has a list default in the generated schema: the SDK field has none, so the config class must override it (not empty, except for external-import and stream). The repository's `tests/tests_metadata` require it. Only a proven gap blocks; a default that cannot be read statically is not judged. |

The criteria that rely on the linter fail when the linter check returns no
result at all, so a renamed check, an `ignore` in a `pyproject.toml` or a `noqa`
never counts as a pass.

Measured on 2026-12-21 on the 337 connectors, templates left out: 278 have
`manager_supported` at `true`, and 274 of them (99%) meet every blocking
criterion. The 4 others fail MS13, because two pairs of connectors shared a
connector id. The advisory gaps are far more common among the 278: 244 lack the
test names of the migration procedure (MS12), 94 have no valid default
`connector.id` (MS8), 47 build the helper without `to_helper_config()` (MS10),
and 23 each miss the config samples conventions (MS4) or the connector config
class (MS7). Of the 59 connectors still at `false`, 2 can enable the flag today:
the 57 others lack the dependency the schema generator reads (MS5) or the
`ConnectorSettings` export (MS11), so they have to be migrated first. These
figures change with the repository: rerun `check --format json` on every
connector to refresh them.

## In CI

`.github/workflows/ci-connector-flags.yml` is advisory. It runs on pull requests,
never fails them and is not a required check. For the connectors a PR changed
and that have a registered flag set to `true` or `false`, it runs `check` with
`--schema-generation-only`, and:

- annotates the connectors that can enable a flag (`::notice`) and the flags that
  are on but regressed (`::warning`), also on forks,
- writes the full report to the job summary,
- posts one sticky comment, for PRs from the same repository only, listing both,
  and removes it when nothing is left to report.

The regression check only runs on connectors the PR touches, and only on the
schema-generation criteria, so it does not scan the whole repository. It cannot
see a break caused by a change to the SDK or a dependency alone.

It also runs this package's tests when the tool, the linter or the detection
script change.

## Adding a flag

Coding agents: see [AGENTS.md](AGENTS.md) in this directory for the full procedure,
including how to add or change a check and how to calibrate it.

A flag is one module under `connector_flags/flags/`. The CLI, the writer, the CI
and the formatters do not change.

1. Create `connector_flags/flags/<key>/__init__.py` (or `<key>.py`).
2. Write one function per criterion. Each takes a `ConnectorContext` and returns
   a `CriterionResult(passed, reason, hint)`.
3. Declare the flag. Add `post_activate` only if something must run right after
   the write. Return `False` or raise `PostActivateError` to have the write undone.

```python
from connector_flags.models import Criterion, CriterionResult
from connector_flags.registry import FlagDefinition, FlagRegistry
from connector_linter.models import ConnectorContext


def has_readme(ctx: ConnectorContext) -> CriterionResult:
    if ctx.has_readme:
        return CriterionResult(True)
    return CriterionResult(False, "No README.md", "Add a README.md.")


@FlagRegistry.register
class MyFlag(FlagDefinition):
    key = "my_flag"
    description = "What turning this flag on means."
    criteria = (Criterion("MF1", "has a README", has_readme),)
```

4. Add tests: each criterion passing and failing on a synthetic connector, and
   the flag as a whole. See `tests/tests_manager_supported/` for the pattern.

Modules whose name starts with an underscore are not imported, so they are safe
places for helpers.

## Limits

- The criteria are static. A connector can meet all of them and still fail at
  runtime. Only `mise run gs` after the write proves that settings import.
- The advisory criteria (MS3, MS4, MS6, MS7, MS8, MS10, MS12) do not block. A
  connector can enable the flag without settings tests, with `CHANGEME` samples, or
  without a default connector id, and the output only notes it. To require one,
  set `blocking=True` on it.
- The tool never turns a flag off, and nobody should by hand: the flags describe
  a state a connector reached.

## Tests

```bash
uv run pytest
```
