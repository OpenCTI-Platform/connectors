# OpenCTI VPNDetection Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | - | - |

This connector enriches IPv4 and IPv6 observables with [VPNDetection](https://vpndetection.io): whether the address is a VPN, a privacy relay such as iCloud Private Relay, a Tor node, a residential, datacenter, ISP, mobile or public proxy, a hosting or CDN address or a known bot, with the provider behind each where one is known.

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Behavior](#behavior)
- [Debugging](#debugging)

## Introduction

It works without an API key ([terms](https://vpndetection.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors), [privacy](https://vpndetection.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors)), though the VPN flag then goes after your first lookups. A free key keeps it, and a [paid key](https://vpndetection.io/pricing?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors) adds the proxy, hosting, CDN and bot flags, the providers, the city and the organization the address is registered to. The key goes in the `Authorization` header, never in the URL.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk), matching your OpenCTI version

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

The connector's defaults are `CONNECTOR_SCOPE=IPv4-Addr,IPv6-Addr`, `CONNECTOR_AUTO=false` and `CONNECTOR_MAX_TLP=green`: an entity marked above it is never sent to VPNDetection. No VPNDetection option is mandatory: the API key is optional (see [Introduction](#introduction)).

## Deployment

### Docker Deployment

Build the image from the `Dockerfile`, set the variables in `docker-compose.yml`, then start it:

```shell
docker build . -t opencti/connector-vpndetection:latest
docker compose up -d
```

### Manual Deployment

Copy `config.yml.sample` to `config.yml` (in the connector's root directory) and set it, then:

```shell
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Behavior

Each enrichment is one lookup of the address. It adds:

- labels on the address, one per detection: `vpn`, `privacy-relay`, `tor`, `residential-proxy`, `datacenter-proxy`, `isp-proxy`, `mobile-proxy`, `public-proxy`, `hosting`, `cdn` and `bot`, and an external reference to its page on vpndetection.io
- an `anonymization` Infrastructure for each VPN, relay or proxy provider named, which `consists-of` the address
- the autonomous system (`belongs-to`) and the country (`located-at`)
- a note listing every detection as yes, no or not checked, with its provider, confidence and the date the address was last seen as such, then the ASN, the prefix, the organization, the location, the hostname and the day of the lookup (UTC). The same answer on the same day adds no second note; on a later day it adds one with that day

A detection the answer leaves out reads "Not checked" in the note and adds no label: it does not mean the address is clean. Private and reserved addresses and networks are skipped. A key past its quota is refused, so the enrichment fails rather than record less.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. A 401 means the API key is wrong, and a 429 that its quota is used.
