# connector-flags: instructions for coding agents

This file tells a coding agent how to extend `shared/tools/connector_flags/`: add a
new flag, or add or change a check (a criterion) of an existing flag. The
repository-wide rules in the root `AGENTS.md` still apply and win on any conflict.
Read `README.md` here first for what the tool does.

## Hard rules

- MUST write the tests first and see them fail, then write the code.
- MUST keep the "only turn a flag on" guarantee. Nothing may accept `false` as a
  target value, and a flag that is already `true` MUST NOT be modified by `apply`.
  `manifest.py` is the only module that writes a manifest. Do not add another writer.
- NEVER change the CLI (`__main__.py`), the writer, the formatters, the runner or the
  CI workflow to add a flag or a criterion. If you think you must, STOP and ask: the
  design is that a flag is one module and nothing else changes.
- NEVER make a criterion blocking, or relax a blocking one, without the user's
  decision. State the measured impact (see "Calibrate") and ask.
- NEVER edit a connector's `connector_manifest.json`, schema or doc by hand. Only
  `connector-flags apply` writes the flag.
- Use synthetic fixtures only in tests: no real connector paths, no network.
- Commits are Conventional Commits, made with `jj`, never pushed, never opened as a PR
  unless the user asks. `jj fix` is forbidden.

## Layout

```text
connector_flags/
  models.py     Criterion, CriterionResult, CriterionOutcome, FlagReport, FlagStatus
  registry.py   FlagDefinition, FlagRegistry, PostActivateError
  runner.py     discover_flags, evaluate_flag (read only), apply_flag (writes)
  manifest.py   activate_flag, restore_manifest (the only writers)
  formatters.py text, json, github, markdown
  flags/<key>/  one sub-package (or <key>.py) per flag, discovered automatically
tests/          conftest.py has the shared fixtures
```

A flag module is imported by `discover_flags`. Modules whose name starts with an
underscore are skipped, so helpers go in `_helpers.py`.

## Add a new flag

Starting state: a manifest key (boolean) that should only be turned on once
conditions hold. Target state: `connector-flags list/check/apply` handle it with no
other change.

1. Pick the key. It MUST be the manifest key, for example `my_flag`.
2. Write tests first, in `tests/tests_<key>/` (copy the pattern of
   `tests/tests_manager_supported/`):
   - one test per criterion passing and one failing, on a synthetic connector;
   - a flag-level test: compliant connector is `ACTIVATABLE`, a failing one is
     `BLOCKED`, `apply` writes only the key, and an already active flag is untouched;
   - if there is a `post_activate`: it succeeding, returning `False`, raising
     `PostActivateError`, and the manifest restored byte for byte each time.
3. Create `connector_flags/flags/<key>/__init__.py`:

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

   A criterion takes a `ConnectorContext` and returns a `CriterionResult(passed,
   reason, hint)`. Ids are unique per flag. Put the reason and an actionable hint on
   every failure. Reuse linter checks with `run_checks(path, select=[code])`, and treat
   an empty result as a failure, not a pass.
4. Add `post_activate(self, ctx) -> bool` only if something must run right after the
   write. Return `False` or raise `PostActivateError(message)` to have the write
   undone. Never write the manifest from it.
5. Document it: a section in `README.md` (criteria table with the Blocking column) and
   a line in the root `AGENTS.md` only if agents must know about it.

## Add or change a criterion of an existing flag

Starting state: a flag in `connector_flags/flags/<key>/criteria.py` (or its package).

1. Write the failing tests first: passing and failing synthetic connectors in the
   flag's criteria test files, plus the flag-level assertions that list ids, the
   blocking ids and the schema-generation ids (`test_flag.py` for `manager_supported`).
2. Add the function, then register it in the `CRITERIA` tuple. Keep ids ascending and
   never renumber or reuse an id: the ids appear in PR comments and docs.
3. Decide how it counts, with the user (see "Calibrate"):
   - `blocking=True` (default): keeps the flag from being enabled, and marks an active
     flag `regressed` when it fails. Use it only for what decides whether the flag can
     work.
   - `blocking=False`: reported as a `note`, never stops activation.
   - `schema_generation=True`: also checked by `check --schema-generation-only`. Use
     it only for criteria that decide whether the config schema can be generated.
4. Update `README.md` (criteria table, measured figures) and, if the connector
   migration is affected, the procedure under
   `.claude/skills/connector-manager-supported-migration/`.

## Calibrate

A criterion is only useful if it matches the connectors that already have the flag.
Before proposing `blocking=True`, measure it on the connectors where the flag is
`true`, read only:

```bash
cd shared/tools/connector_flags
uv run connector-flags check <paths of connectors at true> --flag <key> --format json
```

Report to the user: how many of them pass every blocking criterion, how many fail the
new one, and how many connectors at `false` become activatable or blocked. A new
blocking criterion that most active connectors fail is a sign it should be advisory.

## Validate

Run from the repository root. All of it MUST pass.

```bash
cd shared/tools/connector_flags && uv run pytest
uvx isort==7.0.0 --profile black --line-length 88 shared/tools/connector_flags
uvx black==26.10.1 shared/tools/connector_flags
uvx flake8 --ignore=E,W shared/tools/connector_flags --exclude=.venv
```

After each step print `✅ <step> - tests: <pytest result> - files: <list>`.

## Stop and ask before

- touching any file outside `shared/tools/connector_flags/` (README and root
  `AGENTS.md` mentions excepted);
- making a criterion blocking, relaxing a blocking one, or changing what an existing
  criterion accepts;
- running `connector-flags apply` on a real connector;
- anything that would write a manifest other than through `activate_flag`.

If a test fails twice after a fix attempt, stop and report the failing output.
