# TDR: Minimal connector declaration and generated boilerplate

Status: Proposed

## Overview

A connector is reduced to what is specific to it: its identity, its
source-specific settings and its ETL code. Everything that can be derived from
those three (entry point, Dockerfile, docker-compose, config sample, parts of
the manifest) is produced by the SDK instead of being copied into each
connector.

---

## Motivation

The most advanced SDK connectors (`flashpoint-vulnerability`, `censys-*`,
`spur-enrichment`) still carry a lot of files that are identical from one
connector to the next:

| File | What varies from one connector to another |
|---|---|
| `main.py` | The processor list. Error handling is copied, and differs (`flashpoint-vulnerability` reports `ConfigValidationError`, `spur-enrichment` does not). |
| `Dockerfile` | The directory name. |
| `docker-compose.yml`, `config.yml.sample` | Nothing: every line repeats a field name, default and description from `settings.py`. |
| README configuration table | Nothing, it is generated from `settings.py`. |
| manifest `container_image`, `container_type`, `slug`, `playbook_supported` | Nothing, they follow from the type, the name and the processors. |

The identity (`id`, `name`, `scope`) is also written several times: in
`settings.py` defaults, in the manifest, in the compose file and in the
Dockerfile. Each copy can drift, and every new connector multiplies the
files to review.

---

## Proposed Solution

### 1. A connector is three things

1. **Identity and catalog metadata**: slug, UUID, name, type, scope, descriptions,
   use cases, logo. Declared once, in the manifest (see section 3).
2. **Source-specific settings**: the Pydantic section of `settings.py`.
3. **ETL**: a client plus the data processors (`collect()` / `transform()`).

### 2. One declaration, exposed as a `pyproject.toml` entry point

The connector package exports one declaration object, registered in the
connector's `pyproject.toml` (decision: `pyproject.toml`, not
`requirements.txt`, as the single packaging file). The entry point name is the
connector slug:

```toml
[project.entry-points."opencti.connector"]
spur-enrichment = "connector:declaration"
```

```python
declaration = InternalEnrichmentDeclaration(
    settings=ConnectorSettings,
    processors=[SpurIPProcessor],
)
```

The declaration holds only what the code needs to run (settings class,
processors, and the state class for an external import). The identity (slug,
UUID, name) is not repeated in it: see the next section. There is one
declaration class per connector type.

### 3. The manifest is the source of truth for identity

`__metadata__/connector_manifest.json` and `pyproject.toml` overlap on a few
values. The **manifest wins**: it is read by the catalog, the composer,
`manifest.json` and CI, it is owned by maintainers (`verified`,
`manager_supported`), and it carries the identity. `pyproject.toml` must exist
in the repository to install the connector, so it cannot be a build artifact.

| Value | Source | Must agree with |
|---|---|---|
| `slug` | manifest | `[project] name`, entry point name, Dockerfile `ENTRYPOINT` argument |
| `short_description` | manifest | `[project] description` |
| `title` | manifest | `CONNECTOR_NAME` default in the settings |
| `container_type` | manifest | the declaration class |
| `container_image` | derived: `opencti/connector-<slug>` | manifest |
| `playbook_supported` | manifest | `true` for an SDK enrichment connector |

What only `pyproject.toml` holds stays there: dependencies, Python version,
the entry point value and the Docker system packages
(`[tool.opencti-connector.docker]`). What only the code holds (the declaration
class) is checked against the manifest, not copied.

For now the agreement is **checked, not generated**: the generator reports each
mismatch (`MANIFEST:` lines) and a CI check will fail on them. It avoids
rewriting a hand-written TOML file (comments and layout would be lost) for the
sake of three strings. Generating the identity block of `pyproject.toml` from
the manifest stays an option, to revisit if more values become shared.

### 4. A generic runner owned by the SDK

The SDK provides a runner that loads the entry point, builds the settings and
starts the connector. It owns configuration error reporting, the traceback and
the exit code. A connector no longer has a `main.py`.

### 5. Generated with Copier, from one command

The files of a connector come from [Copier](https://copier.readthedocs.io/)
templates. Python reads, Copier writes:

- **Reading** a connector (its settings, manifest, `pyproject.toml` and
  declaration) is Python, because it needs the connector installed. It produces a
  model of the connector and the list of inconsistencies (section 3).
- **Writing** is Copier. The templates only lay out values that are already
  computed, so a change of layout is a change of a template, not of Python code.

There are four templates:

- **`common`**: what every connector has (manifest, `pyproject.toml`, README,
  test setup). It owns all the questions, validators, defaults and computed
  values.
- **`internal-enrichment`** and **`external-import`**: the code and the tests of
  a connector of that type. They have no question: they are rendered right after
  `common`, into the same directory, with its answers. The shared files exist once
  and the files of a type have plain names, with no condition in the template.
- **`deployment`**: the Dockerfile, `.dockerignore`, `config.yml.sample` and
  `docker-compose.yml` of an existing connector (sections 6 and 7). It has no
  question: it is filled from the model.

The derived manifest fields are checked against the connector, not generated
(section 3).

`connector_config_schema.json` and `CONNECTOR_CONFIG_DOC.md` already follow
this approach (`mise run gs`).

**One development command.** Creating and maintaining a connector goes through a
single entry point, `mise run connector`, with the subcommands `new`, `check`,
`generate`, `schema` and `test`. The existing tools (`gs`, `run_test.sh`) become
its implementation, and CI keeps calling them. Running a connector is not a
development command: it is `python -m connectors_sdk` (section 4).

Copier limits to know:

- `copier update`, which would re-apply a template change to existing
  connectors, needs a template tagged in its own git repository. A subdirectory
  of this monorepo is not one. So no `.copier-answers.yml` is committed in the
  connector directories, and keeping existing connectors aligned with a template
  stays unsolved (see the alternatives).
- Titles and descriptions go through `tojson` in code and TOML, so any text gives
  valid code.

### 6. docker-compose is not stored in the repository

There is no `docker-compose.yml` in the connector directory. A command
generates one when needed, for standalone deployments, for example:

```bash
connectors-sdk compose spur-enrichment
```

Managed connectors (`manager_supported`) are deployed from the catalog and do
not use this file. Since the compose file is no longer committed, the
Dockerfile question below is settled together with it.

### 7. Dockerfile: generated per connector

The smallest step is a generated per-connector Dockerfile, not a shared base
image with `pip install <connector>`. CI keys on the Dockerfile (for example
the presence of `Dockerfile_fips` triggers an FIPS image build), and a shared
base image would require reworking that. A connector with extra system
dependencies (such as `libmagic`) declares them in `[tool.opencti-connector.docker]` of its `pyproject.toml`.

### 8. Generated files: committed for now, with a standing obligation to revisit

Generated files that the catalog and CI read from the repository (manifest
fields, Dockerfile, config sample, schema, doc) stay committed for now.
`build-manifest.yml` already commits generated files, so there is precedent.
A CI check verifies that they are up to date.

**This is a temporary compromise, not the target.** Every committed generated
file adds review noise and merge conflicts, and the more of them there are,
the more chaos. The goal is to commit as little as possible. This decision
**must be revisited** once the generators have run on real connectors, with the
question: which of these files can be produced at build or release time
instead of being stored?

### 9. Scope

The approach applies to **new connectors** and to the three reference
connectors (`flashpoint-vulnerability`, `censys-*`, `spur-enrichment`). The
~300 other connectors are not migrated until the generators have proved
themselves.

First implementation step: prototype the generators on `spur-enrichment` (the
simplest of the three) and check that the generated output matches what is
committed today. The prototype first used string generators in Python, then moved
to Copier (section 5). Its deployment templates produce the same output, byte for
byte, as the Python generators they replaced.

---

## Advantages

- A connector directory holds only what is specific to it: far less to write
  and to review.
- Identity is declared once, so the copies cannot drift.
- Startup behavior (config error reporting, exit code) is uniform and fixed in
  one place.
- Dockerfile and deployment conventions can change in the SDK, not in 300
  directories.

## Disadvantages

- Less visible: a reader no longer sees `main.py` or the Dockerfile in the
  connector directory, and the entry-point indirection makes debugging a
  little harder.
- The generators become critical infrastructure: a bug there affects every
  connector that uses them.
- Two ways to build a connector will coexist for a long time (old layout and
  generated layout), until the legacy connectors are migrated.
- While generated files stay committed, the repository does not get smaller,
  and a CI check is needed to keep them in sync.
- The Python entry point requires `pyproject.toml` packaging, which some
  connectors (those with only `requirements.txt`) do not have yet.

## Alternatives Considered

- **Shared base image with `pip install <connector>`:** the cleanest for
  images, but conflicts with CI that keys on the Dockerfile. Not discarded,
  postponed.
- **Keep the files and enforce them with templates only** (current
  `templates/` approach): copies still drift after creation, and nothing
  keeps existing connectors aligned. The Copier template of a new connector is
  this approach too, with better tooling (questions, validation, conditional
  files). It does not solve drift either, because `copier update` is not usable
  here (section 5); the generated deployment files and the consistency check
  do.
- **Generating the files with Python string generators:** the first version of
  the prototype. It worked, but the layout of every file was code. Replaced by
  Copier templates, with identical output.
- **Not committing any generated file right away:** the catalog and CI read
  them from the repository today, so this needs deeper changes. Kept as the
  target of the revisit in section 8.
- **`pyproject.toml` as the source of truth for identity:** it would have to
  absorb the catalog fields (`verified`, `manager_supported`, use cases) that
  the catalog, composer and CI read from the manifest. Rejected.
- **Generating the identity block of `pyproject.toml` from the manifest:**
  needs a TOML merge that keeps hand-written content. Postponed in favor of a
  check (section 3).
- **`requirements.txt` as the packaging file for the entry point:** cannot
  declare entry points.

## References

- `connectors-sdk/TDRs/2026-10-05-Internal_enrichment_connector_base.md`
- `connectors-sdk/TDRs/2026-11-03-Generic_data_processor_and_external_import_connector.md`
- `connectors-sdk/TDRs/2025-10-01-Typing_and_validation_of_configurations_with_Pydantic_Settings.md`
- `templates/`, `AGENTS.md` (Generated files)
- `shared/tools/connector_generator/` (prototype: `README.md`, `templates/`)
- Copier: https://copier.readthedocs.io/
- `.mise/tasks/` (`gs`, `generate_config_schema`)
