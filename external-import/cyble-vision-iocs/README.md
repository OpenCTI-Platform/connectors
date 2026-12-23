# OpenCTI Cyble Vision IOCs Connector

Table of Contents

- [OpenCTI Cyble Vision IOCs Connector](#opencti-cyble-vision-iocs-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
    - [Filters](#filters)
  - [Deployment](#deployment)
    - [OpenCTI catalog](#opencti-catalog)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [IOC mapping](#ioc-mapping)
    - [Threat actor and malware profiles](#threat-actor-and-malware-profiles)
    - [Updates and duplicates](#updates-and-duplicates)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

[Cyble Vision](https://cyble.com) is a threat intelligence and digital risk protection platform. Its threat
intelligence feed publishes indicators of compromise (IOCs) collected from Cyble's research and from open and
commercial sources, each with a risk score, a confidence rating, behaviour tags and, where known, the threat actors,
malware and targets it relates to.

This connector imports those IOCs into OpenCTI as STIX 2.1 Indicators and Observables. Every imported object carries
the Cyble author and a configurable TLP marking.

For Cyble Vision alerts (leaked credentials, phishing, exposed assets and more), deploy the companion
[Cyble Vision](../cyble-vision) connector.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- A Cyble Vision API token with access to the IOC API and, for threat actor and malware details, the profile API
  (`https://bifrost.cyble.ai`)

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other
connector. For more information regarding variables, please refer to
[OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

### Filters

Filters decide which IOCs are imported. IOC types and the risk score range are always applied. The other filters are
applied only when set; leaving one empty imports IOCs whatever their value for it.

| Filter | Variable | Default | Values |
|---|---|---|---|
| IOC types | `CYBLE_VISION_IOCS_IOC_TYPES` | All | `Domain`, `Email`, `FileHash-MD5`, `FileHash-SHA1`, `FileHash-SHA256`, `IPv4`, `IPv6`, `URL`, `Wallet-Address` |
| Risk score | `CYBLE_VISION_IOCS_MIN_RISK_SCORE`, `CYBLE_VISION_IOCS_MAX_RISK_SCORE` | 70 to 100 | 0 to 100 |
| Confidence | `CYBLE_VISION_IOCS_CONFIDENCE_RATINGS` | All | `High`, `Medium`, `Low` |
| Target regions | `CYBLE_VISION_IOCS_REGIONS` | All | `Asia & Pacific (APAC)`, `Australia and New Zealand (ANZ)`, `Europe & UK`, `Middle East & Africa (MEA)`, `North America (NA)`, `South America (SA)`, `Worldwide` |
| Target industries | `CYBLE_VISION_IOCS_INDUSTRIES` | All | Cyble's industry list, for example `BFSI`, `Healthcare`, `Government & LEA` (see the deploy form or the [configuration reference](./__metadata__/CONNECTOR_CONFIG_DOC.md)) |
| Target countries | `CYBLE_VISION_IOCS_COUNTRY_CODES` | All | Two-letter ISO codes, for example `IN`, `US`, `GB` |
| Threat actors | `CYBLE_VISION_IOCS_THREAT_ACTORS` | All | Free text, as named in Cyble Vision |
| Malware | `CYBLE_VISION_IOCS_MALWARE` | All | Free text, as named in Cyble Vision |
| Behaviour tags | `CYBLE_VISION_IOCS_BEHAVIOUR_TAGS` | All | Free text, as named in Cyble Vision |

Several values are separated by commas (`Domain,IPv4`). Threat actor, malware and behaviour tag values must match the
names used in Cyble Vision exactly; a misspelt value matches no IOC.

The default risk range (70 to 100) keeps the volume manageable: without filters, Cyble can publish more than 200,000
IOCs a day.

## Deployment

### OpenCTI catalog

On a platform running the OpenCTI connector manager, deploy the connector from **Integrations → Catalog → Cyble
Vision IOCs**. The deployment form is generated from
[`__metadata__/connector_config_schema.json`](__metadata__/connector_config_schema.json). Fill in
`CYBLE_VISION_IOCS_API_TOKEN`, then set the filters under **Advanced options**: IOC types, confidence, regions,
industries and countries are picked from lists, and threat actors, malware and behaviour tags are typed in.

### Docker Deployment

The image is published on Docker Hub as `opencti/connector-cyble-vision-iocs`. To build it yourself instead, use the
provided `Dockerfile`:

```shell
docker build . -t opencti/connector-cyble-vision-iocs:latest
```

Set the variables in `docker-compose.yml` (at least `OPENCTI_URL`, `OPENCTI_TOKEN` and `CYBLE_VISION_IOCS_API_TOKEN`),
add the service to the OpenCTI `docker-compose.yml` and start it:

```shell
docker compose up -d
```

### Manual Deployment

Copy `config.yml.sample` to `src/config.yml` and fill in the values, then install the dependencies and run the
connector:

```shell
pip3 install -r src/requirements.txt
cd src
python3 main.py
```

## Usage

After the connector starts it runs immediately, then every `CONNECTOR_DURATION_PERIOD` (one hour by default). To
reimport from `CYBLE_VISION_IOCS_IMPORT_SINCE`, go to **Data management → Ingestion → Connectors**, open the
connector and reset its state.

## Behavior

On each run the connector:

1. Takes the time range from the end of the last run (or `CYBLE_VISION_IOCS_IMPORT_SINCE`, one day by default, on the
   first run) to now, and splits it into slices of `CYBLE_VISION_IOCS_WINDOW_SIZE` (one hour by default).
2. For each slice, pages through the IOCs whose Cyble `last_seen` falls in the slice, with the configured filters, one
   request per second.
3. Looks up the Cyble profile of each threat actor and malware named on the page, once per run (see
   [Threat actor and malware profiles](#threat-actor-and-malware-profiles)).
4. Converts each page to STIX and sends it to OpenCTI as one bundle, leaving out objects already sent earlier in the
   run (see [Updates and duplicates](#updates-and-duplicates)).
5. Records the end of each completed slice. If the Cyble API fails, the run stops, the error is reported on the
   connector in OpenCTI, and the next run resumes at the first unfinished slice.

### IOC mapping

| Cyble IOC type | Observable | Indicator pattern |
|---|---|---|
| `Domain` | Domain-Name | `[domain-name:value = '…']` |
| `IPv4` / `IPv6` | IPv4-Addr / IPv6-Addr | `[ipv4-addr:value = '…']` / `[ipv6-addr:value = '…']` |
| `URL` | Url | `[url:value = '…']` |
| `FileHash-MD5` / `FileHash-SHA1` / `FileHash-SHA256` | File with that hash | `[file:hashes.'MD5' = '…']`, `'SHA-1'`, `'SHA-256'` |
| `Email` | Email-Addr | `[email-addr:value = '…']` |
| `Wallet-Address` | Cryptocurrency-Wallet | `[cryptocurrency-wallet:value = '…']` |

IOCs of any other type are skipped with a warning.

| Cyble field | OpenCTI |
|---|---|
| `risk_score` | Score of the Indicator and the Observable |
| `confidence_rating` | Indicator confidence: High 80, Medium 50, Low 20 (capped by the connector user's maximum confidence) |
| `first_seen` | Listed in the Indicator description |
| `last_seen` | Indicator valid from. Valid until is `CYBLE_VISION_IOCS_INDICATOR_VALIDITY` (30 days by default) after it; empty for no expiry. When indicator decay is enabled in OpenCTI, the decay rule sets valid until instead, counting from `last_seen` |
| `behaviour_tags` | Labels |
| `sources` | Listed in the Indicator description |
| `related_threat_actors` | Threat Actor (Group) that the Indicator `indicates` |
| `related_malware` | Malware family that the Indicator `indicates` |
| `target_countries`, `target_regions`, `target_industries` | Country, Region and Sector the Indicator is `related-to`, shown on the Indicator's Knowledge tab |
| `is_whitelisted` | The Indicator is revoked, and no Observable is created |

The Indicator and the Observable are linked with a `based-on` relationship; both carry the behaviour tags as labels.
Set `CYBLE_VISION_IOCS_CREATE_OBSERVABLES=false` to import Indicators only.

OpenCTI does not let an Indicator `target` a location or sector, so an IOC's targets are linked with `related-to`.

IOC values are imported exactly as Cyble sends them.

### Threat actor and malware profiles

When `CYBLE_VISION_IOCS_FETCH_PROFILES` is `true` (the default), the connector looks up each threat actor and malware
named by an IOC in the Cyble Vision profile API (`CYBLE_VISION_IOCS_PROFILE_API_URL`), with the same API token. The
name is turned into the profile key by lowercasing it and keeping letters and digits only: `Vinci Rat` becomes
`vincirat`, `Plume Castle` becomes `plumecastle`.

Each profile is requested at most once per run, one request per second, and the next run requests it again so
OpenCTI follows changes. When Cyble has no profile, or the lookup fails, the threat is imported with its name only
and the IOCs are imported as usual.

| Profile field | Threat Actor (Group) | Malware |
|---|---|---|
| `name` | Name (the IOC's spelling is added as an alias when it differs) | Name (same) |
| `ai_summary` | Description | Description |
| `aliases_info` | Aliases | Aliases |
| `first_seen`, `last_seen` | First seen, last seen | `last_used` is the last seen |
| `categories` | Labels | Labels |
| `types` | | Malware types (`RAT` is `remote-access-trojan`); other types become labels |
| `platforms` | | Labels |
| `language` | | Implementation language |
| `sponsor` | Added to the description | |
| `origin_country` (or `origin_region`) | Country (or Region) the actor is `located-at` | |
| `target_countries`, `target_regions`, `target_industries` | Country, Region and Sector the actor `targets` | Same, for the malware |
| `tools_malware_info` | Malware the actor `uses` | |
| `threat_actor_info` | | Threat actors that `use` the malware |

Malware and threat actors named inside a profile are created with their name only; their own profile is fetched when
an IOC names them.

### Updates and duplicates

Object IDs are derived from the IOC value. When Cyble sees an IOC again, the connector sends it with the same ID and
OpenCTI updates the existing Indicator (score, confidence, labels, validity) instead of creating a new one. The same
applies to IOCs already imported by the [Cyble Vision](../cyble-vision) alerts connector.

Many IOCs name the same malware or threat actor. Within a run, the connector sends each threat, location, sector and
relationship once; later bundles only carry the new links, together with the objects those links point to. An object
is sent again in the same run only when its content changes, for example an IOC that comes back in a later slice
with a new score.

OpenCTI only lets the connector update an Indicator whose confidence is not higher than the connector user's maximum
confidence level. If updates do not appear, check that user's confidence level in **Settings → Security → Users**.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug` for detailed logs. Each page fetched is logged with its time slice, page number and
size. IOCs that cannot be converted are logged at `warning` level and skipped; the rest of the page is still imported.
Failed Cyble API calls and skipped IOCs are also reported to OpenCTI with a standard error code (for example
`api.authentication` for a rejected token, `data.conversion` for an IOC that could not be converted).

## Additional information

- Contact: [support@cyble.com](mailto:support@cyble.com)
- Product: [Cyble Vision](https://cyble.com)
