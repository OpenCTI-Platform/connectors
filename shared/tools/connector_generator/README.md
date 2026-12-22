# connector_generator (prototype)

Throwaway prototype for the TDR *Minimal connector declaration and generated
boilerplate*. One command, `mise run connector`, creates a connector and
maintains the files derived from it. It never writes generated deployment files
inside a connector.

```bash
mise run connector new internal-enrichment my-source   # or external-import
mise run connector check internal-enrichment/my-source
mise run connector generate internal-enrichment/my-source --out /tmp/out
mise run connector schema internal-enrichment/my-source
mise run connector test internal-enrichment/my-source
```

| Command | What it does |
|---|---|
| `new <type> <slug>` | Creates the connector from the Copier templates `common` and the one of its type (manifest, `pyproject.toml`, settings, state, processor with `TODO`s, tests, logo placeholder, README), formats it with the versions of `ci-requirements.txt`, then runs `check` and `schema`. Options: `--title`, `--description`, `--scope`. |
| `check <dir>` | Fails (exit 1) when the manifest, `pyproject.toml`, the settings and the declaration disagree (see Findings). |
| `generate <dir> --out <out>` | Renders the Copier template `templates/deployment` into `<out>`: `Dockerfile`, `.dockerignore`, `config.yml.sample` and `docker-compose.yml`. Also runs `check`. |
| `schema <dir>` | `connector_config_schema.json` and `CONNECTOR_CONFIG_DOC.md` (the `gs` task). |
| `test <dir>` | The connector tests (`run_test.sh`, forced to run). |

## How it is built

```text
connector_generator/
├── cli.py                  the commands (`mise run connector ...`)
├── introspect.py           reads a connector, writes the model of its settings (JSON)
└── templates/              Copier templates (copier.yml + files/)
    ├── common/             what every connector has; owns all the questions
    ├── internal-enrichment/  code and tests of an enrichment connector
    ├── external-import/    code and tests of an external import
    └── deployment/         the deployment files, no question: filled from the model
```

- Python reads (`introspect.py`: settings, manifest, `pyproject.toml`,
  declaration) and Copier writes (the templates only lay out values that are
  already computed). A change of layout is a change of a template.
- `introspect.py` needs the connector installed, Copier does not: `check` and
  `generate` run `introspect.py` in a throwaway virtual environment, against this
  checkout's `connectors-sdk`. Nothing to set up by hand.
- `new` renders two templates into the same directory: `common` first (it asks
  the questions and computes the values: class name, settings section, catalog
  values of the type), then the template of the type, which has no question and
  receives these answers. The shared files exist once, and the files of a type
  have plain names, with no condition in the template.
- A new connector therefore needs `new`: `copier copy` on `common` alone gives
  only the shared files.
- Titles and descriptions go through `tojson` in code and TOML, so any text
  gives valid code (a `&` is written `\u0026`, which is the same string).
  The catalog values of the manifest are fixed texts and are written as they are.
- No `.copier-answers.yml` is written, so a connector directory holds no file
  that is only there for the generator. `copier update` needs a template that is
  tagged in its own git repository, which a subdirectory of this monorepo is not.

Running a connector is not a development command: it is
`python -m connectors_sdk <slug>` (the container entry point).

After `new`, fill the `TODO`s: description, use cases and logo in the manifest,
the settings of the source, `collect()` and `transform()`. The new connector runs
as it is (it imports nothing and sends nothing). Its tests are placeholders.

## Findings (spur-enrichment-poc, flashpoint-vulnerability)

- The settings class is enough to generate compose and config sample: same
  variable set as the committed files, plus what the SDK added since
  (`OPENCTI_JSON_LOGGING`), which the hand-written files miss.
- `CONNECTOR_ID` is removed from the JSON schema on purpose, so the generator
  must read the settings class, not the schema.
- Hand-written comments in the committed files move into the settings: a
  description override on the field for operational notes (spur: "each
  enrichment consumes one query of the quota" on `auto`), and
  `Field(examples=[...])` for example values of optional fields without default
  (flashpoint: `MIN_SEVERITY=high`).
- Drift between connectors: spur's Dockerfile differed from the template
  (`apk update && apk upgrade` vs `apk --no-cache upgrade`); flashpoint's
  compose set `restart: "no"` while every template says `always`.
- A section whose settings are all optional must keep one setting uncommented
  in the config sample, or it loads as a null section.
- Docker system packages come from `[tool.opencti-connector.docker]` in
  `pyproject.toml` (`build-dependencies` removed after the install,
  `runtime-dependencies` kept). Default: the template set, all removed.
- Manifest and `pyproject.toml` overlap, so the generator checks they agree
  (the manifest is the source of truth): `[project] name` = `slug`,
  `[project] description` = `short_description`, the entry point name = `slug`,
  `container_type` = the declaration class, `container_image` = derived from
  the slug, `title` = `CONNECTOR_NAME` default, and `playbook_supported` for
  enrichment. Reported as `MANIFEST:` lines; nothing is generated from them yet.
- Not covered: the other manifest fields.
