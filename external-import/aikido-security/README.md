# OpenCTI Aikido Security Connector (POC)

> [!WARNING]
> This connector is a **proof of concept** ([#9249](https://github.com/OpenCTI-Platform/connectors/issues/9249)).
> It is not verified and its STIX mapping may change.

| Status | Date | Comment |
|--------|------|---------|
| POC    | -    | -       |

## Introduction

[Aikido Security](https://www.aikido.dev) publishes Aikido Intel, a feed of malicious open source packages,
extensions and AI models across npm, PyPI, Hugging Face, browser and VS Code extensions, GitHub Actions and
more. Each verdict comes with a written analysis.

This connector imports that feed into OpenCTI through the Aikido public API
(`GET /api/public/v1/research/malware/packages`).

## Requirements

- OpenCTI Platform >= 6.8.12
- An Aikido API client (Aikido > Integrations > API) with the `research:read` scope

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker deployment

Build the image, fill in `docker-compose.yml` and start it:

```shell
docker build . -t opencti/connector-aikido-security:latest
docker compose up -d
```

### Manual deployment

Create a `config.yml` from `config.yml.sample`, then:

```shell
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Behavior

The feed is sorted by `last_updated`, newest first. Each run reads it page by page (20 records per page) and
stops at the first record older than the checkpoint of the previous run. The first run starts at
`AIKIDO_SECURITY_IMPORT_START_DATE` (30 days ago by default, about 1,000 pages).

The OAuth2 token is requested with the client credentials and reused until it expires. Requests answered
with 429 are retried after `Retry-After`.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` to log every fetched page.

## Additional information

- The token host is `app.aikido.dev` (or the region host), not `app.aikido.io` as the OpenAPI spec says.
- Records can move between pages while a run reads the feed. A record pushed onto a page already read is only
  imported if it is updated again.
