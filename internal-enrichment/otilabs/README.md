# OpenCTI OTI Labs Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | - | - |

This connector enriches domain names and hostnames with [OTI Labs](https://oti-labs.com/domain-intelligence-api): who registered the domain through and when, the addresses it resolves to and the networks behind them, its mail servers, its certificate, how many subdomains are known, and its SPF and DMARC policy.

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Behavior](#behavior)
- [Debugging](#debugging)

## Introduction

An API key is required ([terms](https://oti-labs.com/terms), [privacy](https://oti-labs.com/privacy)). A [free key](https://oti-labs.com/free-api-key) needs an email address and gives 1,000 lookups a month; more lookups are [prepaid](https://oti-labs.com/domain-intelligence-api#pricing). The key goes in the `X-OTI-Key` header, never in the URL.

**A lookup is not fully passive.** OpenCTI only calls the OTI Labs API, but the OTI Labs servers then resolve the name, check a list of common subdomain names in DNS and open a TLS connection to read the certificate. Whoever runs the domain can see that traffic, coming from OTI Labs. Keep `CONNECTOR_AUTO=false`, the default, if that matters for what you investigate.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk), matching your OpenCTI version

## Configuration variables

The `opencti` and `connector` options are the same as for any other connector ([OpenCTI's documentation](https://docs.opencti.io/latest/deployment/connectors/)). The connector's defaults are `CONNECTOR_SCOPE=Domain-Name,Hostname`, `CONNECTOR_AUTO=false` and `CONNECTOR_MAX_TLP=green`: an entity marked above it is never sent to OTI Labs.

| Parameter | config.yml | Docker environment variable | Default | Mandatory | Description |
|---|---|---|---|---|---|
| API key | `otilabs.api_key` | `OTILABS_API_KEY` | | Yes | Your OTI Labs API key |
| API base URL | `otilabs.api_base_url` | `OTILABS_API_BASE_URL` | `https://oti-labs.com` | No | The API's base URL |
| TLP level | `otilabs.tlp_level` | `OTILABS_TLP_LEVEL` | `clear` | No | The TLP marking of the relationships and the note the connector creates |

## Deployment

### Docker Deployment

Build the image from the `Dockerfile`, set the variables in `docker-compose.yml`, then start it:

```shell
docker build . -t opencti/connector-otilabs:latest
docker compose up -d
```

### Manual Deployment

Copy `config.yml.sample` to `src/config.yml` and set it, then:

```shell
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Behavior

Each enrichment is one lookup. It adds:

- the IPv4 and IPv6 addresses the name resolves to (`resolves-to`), and the autonomous system of each (`belongs-to`)
- an external reference to the domain's report on oti-labs.com, a public page
- a note with the registrar, the registration dates, status and nameservers, the mail servers, the certificate's issuer, subject and dates, the number of subdomains found, whether there is an SPF record, and the DMARC policy

The connector gives no verdict or score. Subdomains are counted, not created as observables: a large domain has thousands.

For a hostname such as `docs.example.com`, the registration is that of `example.com`, and the note says so. For a domain nobody registered, the note says it isn't registered. When one part of a lookup fails, the note names it and keeps the rest.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. A 401 means the API key is wrong, a 402 that it has no lookups left, and a 429 that requests come too fast.
