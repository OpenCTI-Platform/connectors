# connector_generator (prototype)

Throwaway prototype for the TDR *Minimal connector declaration and generated
boilerplate*. It imports a connector's real `ConnectorSettings` and renders
`docker-compose.yml`, `config.yml.sample`, `Dockerfile` and `.dockerignore` into an output
directory. It never writes inside the connector.

```bash
grep -v '^connectors-sdk' internal-enrichment/spur-enrichment/src/requirements.txt > /tmp/req.txt
uv run --python 3.12 --no-project --with ./connectors-sdk --with-requirements /tmp/req.txt \
  python shared/tools/connector_generator/generate.py internal-enrichment/spur-enrichment --out /tmp/out
```

## Findings (spur-enrichment, flashpoint-vulnerability)

- The settings class is enough to generate compose and config sample: same
  variable set as the committed files, plus what the SDK added since
  (`OPENCTI_JSON_LOGGING`), which the hand-written files miss.
- `CONNECTOR_ID` is removed from the JSON schema on purpose, so the generator
  must read the settings class, not the schema.
- Hand-written comments in the committed files are lost, unless they move into
  the field `description`. Two kinds: operational notes overriding a base field
  (spur: "each enrichment consumes one query of the quota" on `auto`) and
  example values for optional fields without default (flashpoint:
  `MIN_SEVERITY=high`). Candidates: a description override in the connector's
  settings, and pydantic `Field(examples=[...])`.
- Drift between connectors: spur's Dockerfile differs from the template
  (`apk update && apk upgrade` vs `apk --no-cache upgrade`); flashpoint's
  compose sets `restart: "no"` while every template says `always`.
- Not covered: `main.py` (the SDK runner), the build-from-`pyproject.toml`
  Dockerfile layout of flashpoint, per-connector system dependencies other than
  the template set (`--system-dependency`), manifest fields other than
  `container_image`, `container_type`, `title`, `playbook_supported`.
