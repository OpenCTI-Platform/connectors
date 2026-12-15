# connector_generator (prototype)

Throwaway prototype for the TDR *Minimal connector declaration and generated
boilerplate*. It imports a connector's real `ConnectorSettings` and renders
`docker-compose.yml`, `config.yml.sample`, `Dockerfile` and `.dockerignore` into an output
directory. It never writes inside the connector.

```bash
# An environment with the connector, installed against the local connectors-sdk
uv venv --python 3.12 /tmp/generator-venv
echo "connectors-sdk @ $PWD/connectors-sdk" > /tmp/sdk-override.txt
uv pip install --python /tmp/generator-venv/bin/python --overrides /tmp/sdk-override.txt \
  ./internal-enrichment/spur-enrichment-poc ./connectors-sdk

/tmp/generator-venv/bin/python shared/tools/connector_generator/generate.py \
  internal-enrichment/spur-enrichment-poc --out /tmp/out
```

The connector must have a `pyproject.toml` with an `opencti.connector` entry point.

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
