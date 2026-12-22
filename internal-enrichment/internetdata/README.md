# OpenCTI InternetData Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | - | - |

This connector enriches IPv4 and IPv6 observables with [InternetData](https://internetdata.io): where the address is, the autonomous system and company that hold it, who to reach about abuse, and whether it is a VPN, a privacy relay such as iCloud Private Relay, a Tor node, a residential, datacenter, mobile, ISP or public proxy, a hosting or CDN address or a known bot, with the provider behind each where one is known.

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Behavior](#behavior)
- [Debugging](#debugging)

## Introduction

It works without an API key ([terms](https://internetdata.io/terms), [privacy](https://internetdata.io/privacy)), answering the country, the autonomous system and the Tor and privacy relay flags. A key on a [paid plan](https://internetdata.io/pricing), at the volume you need, adds the VPN, proxy, hosting, CDN and bot flags, the providers, the city, the company and the abuse contact, each as your plan answers it. The key goes in the `Authorization` header, never in the URL.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk), matching your OpenCTI version

## Configuration variables

The `opencti` and `connector` options are the same as for any other connector ([OpenCTI's documentation](https://docs.opencti.io/latest/deployment/connectors/)). The connector's defaults are `CONNECTOR_SCOPE=IPv4-Addr,IPv6-Addr`, `CONNECTOR_AUTO=false` and `CONNECTOR_MAX_TLP=green`: an entity marked above it is never sent to InternetData.

| Parameter | config.yml | Docker environment variable | Default | Mandatory | Description |
|---|---|---|---|---|---|
| API key | `internetdata.api_key` | `INTERNETDATA_API_KEY` | | No | Your InternetData API key: a free key, with no card, or a paid plan's for the paid detections |
| API base URL | `internetdata.api_base_url` | `INTERNETDATA_API_BASE_URL` | `https://api.internetdata.io` | No | The API's base URL |
| TLP level | `internetdata.tlp_level` | `INTERNETDATA_TLP_LEVEL` | `clear` | No | The TLP marking of the objects the connector creates |

## Deployment

### Docker Deployment

Build the image from the `Dockerfile`, set the variables in `docker-compose.yml`, then start it:

```shell
docker build . -t opencti/connector-internetdata:latest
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

Each enrichment is one lookup of the address. It adds:

- labels on the address, one per detection: `vpn`, `privacy-relay`, `tor`, `residential-proxy`, `datacenter-proxy`, `mobile-proxy`, `isp-proxy`, `public-proxy`, `hosting`, `cdn` and `bot`, and an external reference to its page on internetdata.io
- an `anonymization` Infrastructure for each VPN, relay or proxy provider named, which `consists-of` the address
- the autonomous system (`belongs-to`) and the country (`located-at`)
- a note listing every detection as yes, no or not checked, with its provider, confidence and the date the address was last seen as such, then the ASN, the prefix, the company, the abuse contact, the location, the place the address's network serves (an airport, a hotel or a campus) and the hostname

A detection the answer leaves out reads "Not checked" in the note and adds no label: it does not mean the address is clean. Private and reserved addresses and networks are skipped. A key past its quota is refused, so the enrichment fails rather than record less.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. A 401 means the API key is wrong, and a 429 that its quota is used.
