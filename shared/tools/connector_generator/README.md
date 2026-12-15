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
| `new <type> <slug>` | Scaffolds the connector from `skeleton/` (manifest, `pyproject.toml`, settings, state, processor with `TODO`s, tests, logo placeholder, README), formats it with the versions of `ci-requirements.txt`, then runs `check` and `schema`. Options: `--title`, `--description`, `--scope`. |
| `check <dir>` | Fails (exit 1) when the manifest, `pyproject.toml`, the settings and the declaration disagree (see Findings). |
| `generate <dir> --out <out>` | Writes `Dockerfile`, `.dockerignore`, `config.yml.sample` and `docker-compose.yml` into `<out>`, and runs `check`. |
| `schema <dir>` | `connector_config_schema.json` and `CONNECTOR_CONFIG_DOC.md` (the `gs` task). |
| `test <dir>` | The connector tests (`run_test.sh`, forced to run). |

`check` and `generate` install the connector in a throwaway virtual environment,
against this checkout's `connectors-sdk`. Nothing to set up by hand.

Running a connector is not a development command: it is
`python -m connectors_sdk <slug>` (the container entry point).

After `new`, fill the `TODO`s: description, use cases and logo in the manifest,
the settings of the source, `collect()` and `transform()`. The skeleton runs as it
is (it imports nothing and sends nothing). Its tests are placeholders.

`generate.py` is the implementation of `check` and `generate`; call it directly
only from an environment where the connector is installed.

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
