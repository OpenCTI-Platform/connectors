# OpenCTI Internal Enrichment Connector: AlienVault OTX

> **Status: under development (epic [#8537](https://github.com/OpenCTI-Platform/connectors/issues/8537)).**
> The connector looks the observable up in AlienVault OTX, adds an external reference to its OTX
> page, attaches a summary note to it, for IPv4 addresses adds the Country and City locations and,
> for the recent pulses that contain it, adds the countries they target (linked to the observable,
> or imported with the pulses as reports). The configuration described here is the one of the
> final connector.

Table of Contents

- [OpenCTI Internal Enrichment Connector: AlienVault OTX](#opencti-internal-enrichment-connector-alienvault-otx)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)

## Introduction

[AlienVault OTX](https://otx.alienvault.com) (Open Threat Exchange) is an open threat intelligence
community. This connector enriches observables already present in OpenCTI with what OTX knows about
them, through the OTX DirectConnect API.

It is distinct from the [AlienVault external import connector](../../external-import/alienvault/README.md),
which imports the pulses you subscribed to. This connector works on demand, on one entity at a time.

For an IPv4 address, a domain name or a URL, it adds:

- an external reference to the OTX indicator page;
- a summary note (OTX reputation for IPv4 addresses, and the tags, malware families,
  MITRE ATT&CK IDs and targeted industries of the pulses that contain the indicator);
- for an IPv4 address, a `Country` and a `City` with `located-at` relationships;
- the countries targeted by the recent pulses that contain the indicator, as `related-to`
  relationships from the observable or, when enabled, as one report per pulse.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 7.261117.0
- An AlienVault OTX account and its API key
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk) library matching your OpenCTI version

## Configuration variables

Configuration parameters are provided either in `config.yml` or as environment variables
(see `config.yml.sample` and `docker-compose.yml`). Environment variables are the section name, then the
field name, in upper case (for example `ALIENVAULT_OTX_API_KEY`).

### OpenCTI environment variables

| Parameter     | config.yml    | Docker environment variable | Mandatory | Description                                  |
|---------------|---------------|-----------------------------|-----------|----------------------------------------------|
| OpenCTI URL   | `opencti.url` | `OPENCTI_URL`               | Yes       | The URL of the OpenCTI platform.             |
| OpenCTI Token | `opencti.token` | `OPENCTI_TOKEN`           | Yes       | The default admin token of the OpenCTI platform. |

### Base connector environment variables

| Parameter       | config.yml            | Docker environment variable | Default                                | Mandatory | Description                                                                                                                                                       |
|-----------------|-----------------------|-----------------------------|----------------------------------------|-----------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Connector ID    | `connector.id`        | `CONNECTOR_ID`              | `0781c790-5d76-4539-b3b5-d8e6e74bc9a2` | No        | A unique `UUIDv4` identifying this connector instance. Set your own when you run several instances.                                                              |
| Connector Name  | `connector.name`      | `CONNECTOR_NAME`            | `AlienVault OTX`                       | No        | The name of the connector in OpenCTI.                                                                                                                             |
| Connector Scope | `connector.scope`     | `CONNECTOR_SCOPE`           | `IPv4-Addr`                            | No        | Comma-separated entity types to enrich, among `IPv4-Addr`, `Domain-Name` and `Url`. A type the connector does not handle is rejected at startup.                  |
| Log Level       | `connector.log_level` | `CONNECTOR_LOG_LEVEL`       | `error`                                | No        | Log verbosity: `debug`, `info`, `warn`, `warning` or `error`.                                                                                                     |
| Auto            | `connector.auto`      | `CONNECTOR_AUTO`            | `false`                                | No        | Enrich entities automatically when they are created or updated. Keep it off unless you accept that every matching entity is sent to OTX.                          |
| Max TLP         | `connector.max_tlp`   | `CONNECTOR_MAX_TLP`         | `TLP:AMBER`                            | No        | The highest TLP of the entities the connector may enrich: `TLP:CLEAR`, `TLP:WHITE`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT` or `TLP:RED`.                    |

### Connector extra parameters environment variables

| Parameter    | config.yml                  | Docker environment variable  | Default                      | Mandatory | Description                                      |
|--------------|-----------------------------|------------------------------|------------------------------|-----------|--------------------------------------------------|
| API key      | `alienvault_otx.api_key`    | `ALIENVAULT_OTX_API_KEY`     |                              | Yes       | The API key of your AlienVault OTX account.      |
| API base URL | `alienvault_otx.api_base_url` | `ALIENVAULT_OTX_API_BASE_URL` | `https://otx.alienvault.com` | No        | The base URL of the OTX API.                     |
| Import pulses as reports | `alienvault_otx.import_pulses_as_reports` | `ALIENVAULT_OTX_IMPORT_PULSES_AS_REPORTS` | `false` | No | Import each recent OTX pulse that contains the indicator as a report (with its targeted countries), instead of linking the indicator to the targeted countries with `related-to` relationships. |
| Pulse maximum age | `alienvault_otx.pulse_max_age` | `ALIENVAULT_OTX_PULSE_MAX_AGE` | `P365D` | No | Positive ISO-8601 duration compared with the modified date of the pulses: older pulses are ignored. |

_The `opencti` and `connector` options are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

## Deployment

### Docker Deployment

Build a Docker image using the provided `Dockerfile`.

Example:

```shell
docker build . -t opencti/connector-alienvault-otx:latest
```

Replace the environment variables in `docker-compose.yml` with the appropriate configurations for your
environment (especially the "**ChangeMe**" values), then start the container:

```shell
docker compose up -d
# -d for detached
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`.

Replace the configuration variables (especially the "**ChangeMe**" variables) with the appropriate configurations for
your environment.

Install the required Python dependencies (preferably in a virtual environment):

```shell
pip3 install -r src/requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

The connector enriches an entity when it is triggered:

- manually, from the entity in OpenCTI (the enrichment button);
- automatically, if `CONNECTOR_AUTO` is `true`;
- by a playbook, through the enrichment step.

## Behavior

Whatever the trigger, the connector processes each entity in this order:

1. **Scope**: an entity whose type is not in `CONNECTOR_SCOPE` is skipped.
2. **Max TLP**: an entity marked with a TLP above `CONNECTOR_MAX_TLP` is skipped, before any call to OTX.
   An entity without TLP marking is enriched.
3. **General lookup**: one call to the OTX `general` endpoint of the indicator
   (`/api/v1/indicators/<IPv4|domain|url>/<value>/general`).
   For a `Domain-Name` that the `domain` section does not know (0 pulse), a second call queries the
   `hostname` section, because OTX files subdomains (such as `www.example.com`) under it.
   No second call is made when the `domain` call is rejected (HTTP 400) or answers 404.
4. **Enrichment**: the observable is enriched, and the summary note is attached to it, when OTX knows it.
   For an IPv4 address, the Country and City locations and the `located-at` relationships are added too.
   The countries targeted by the pulses modified less than `ALIENVAULT_OTX_PULSE_MAX_AGE` before the
   lookup are added as well: linked to the observable with `related-to` relationships or, with
   `ALIENVAULT_OTX_IMPORT_PULSES_AS_REPORTS`, imported with those pulses as reports.
   The note is built from the answer of the `general` lookup: no other call is made.

In a playbook, the connector always sends the bundle it received back, unchanged when it skips the
entity or finds nothing, so that the next step of the playbook runs. Outside playbooks, a skipped
entity sends nothing and its work is completed.

Entity types: `IPv4-Addr`, `Domain-Name` and `Url` are handled. Only `IPv4-Addr` is enabled by default:
add the others to `CONNECTOR_SCOPE` to enable them.

### Known indicators

OTX answers a `general` lookup for any valid indicator, so an answer does not mean OTX knows it.
An indicator is **known** when at least one OTX pulse contains it (`pulse_info.count` greater than 0).
An unknown indicator is not enriched: nothing is sent.

### What is added

For a known indicator, the connector sends:

- the observable itself, with the same value (so the same STIX id), and one external reference:
  source `AlienVault OTX`, pointing to
  `https://otx.alienvault.com/indicator/<ip|domain|hostname|url>/<value>`, where the value is URL-encoded
  (a URL such as `http://malicious.example/a?b=1` is encoded as `http%3A%2F%2Fmalicious.example%2Fa%3Fb%3D1`).
  A domain name known only through the `hostname` section links to `/indicator/hostname/<value>`.
  The observable carries no author and no marking: those of the entity are left untouched;
- the author `AlienVault`, an organization identity shared with the
  [AlienVault external import connector](../../external-import/alienvault/README.md) (same name, same
  STIX id);
- the `TLP:CLEAR` marking definition, and the marking of the note when it is more restrictive
  (see below);
- the summary note, described below;
- for an IPv4 address only, the locations that OTX gives, described below;
- the countries targeted by the recent pulses, described below;
- with `ALIENVAULT_OTX_IMPORT_PULSES_AS_REPORTS`, one report per recent pulse, with its author and its TLP
  marking (described below).

#### Locations (IPv4 addresses only)

| OTX field      | OpenCTI entity | Notes                                                                         |
|----------------|----------------|-------------------------------------------------------------------------------|
| `country_name` | `Country`      | The same country name gives the same STIX id as in the AlienVault external import connector (which uses the pulse `targeted_countries` names, possibly spelled differently). |
| `city`         | `City`         | The id depends on the name only: same-name cities in different countries are one entity. |
| `region`       | none           | Ignored.                                                                      |

The connector also creates these `located-at` relationships, when both ends exist:

- `IPv4-Addr` to `Country`;
- `IPv4-Addr` to `City`;
- `City` to `Country`.

A field that OTX does not return gives no entity and no relationship. The locations have the author
`AlienVault` and the `TLP:CLEAR` marking, and carry no date, so a new enrichment updates the same
objects instead of creating new ones. Domain names and URLs get no location.

#### Targeted countries

The pulses that contain the indicator list the countries they target (`targeted_countries`).

| OTX data                         | OpenCTI entity | Notes                                                                                   |
|----------------------------------|----------------|-----------------------------------------------------------------------------------------|
| pulse `targeted_countries` item  | `Country`      | One country per distinct name. A country already built from the geolocation is not repeated. |
| pulse (option on)                | `Report`       | One report per pulse, that holds the observable and the countries the pulse targets.    |
| indicator (option off, default)  | `related-to` relationship | From the observable to each targeted country.                              |

- Only the pulses **modified** less than `ALIENVAULT_OTX_PULSE_MAX_AGE` (default `P365D`) before the
  lookup are used, whether the option is on or off. A pulse without a modification date is ignored.
- OTX returns at most 50 pulses per indicator, so at most 50 reports are made.
- A report has the author and the TLP of the same pulse in the
  [AlienVault external import connector](../../external-import/alienvault/README.md), and the same
  name and publication date, so OpenCTI merges both into one report. Its labels are the tags of the
  pulse, split on commas. A pulse without a name or a creation date gives no report, and none of its
  countries is imported either (with the option off, the same pulse still gives its countries).
- The author of a report is the pulse author, an organization created by `AlienVault`. A missing TLP
  or an unknown one is `TLP:CLEAR`, and `white` is the `TLP:CLEAR` marking of the connector. The levels
  are those of the note: `green`, `amber`, `amber+strict` and `red`.
- The TLP of a report is the TLP of its pulse, even above `CONNECTOR_MAX_TLP`. That setting only
  limits which entities are sent to OTX; it does not filter what OTX returns. A `red` pulse gives a
  `TLP:RED` report, which only users allowed to see `TLP:RED` can read.
- No sighting is created. A sighting says that the indicator was observed in a place, whereas
  `targeted_countries` says where an attack was aimed: it is not where the indicator was seen.

#### Summary note

The note is titled `AlienVault OTX Enrichment Results`, is attached to the observable, has the author
`AlienVault`, one TLP marking and the non-TLP markings of the observable. Its content is Markdown, with one `##` section per kind of data. A
section with no data is left out, and the title is not repeated in the content:

| Section               | Content                                                                                            |
|-----------------------|----------------------------------------------------------------------------------------------------|
| `General`             | `Indicator`: the value of the observable. `Type`: the OTX section that answered (`IPv4`, `domain`, `hostname` or `url`). `OTX reputation`: IPv4 addresses only, when OTX gives one (a reputation of `0` is shown). |
| `Tags`                | The tags of the pulses that contain the indicator.                                                 |
| `Malware families`    | The malware families of those pulses.                                                              |
| `MITRE ATT&CK IDs`    | The ATT&CK technique IDs of those pulses (`T1027`).                                                |
| `Targeted industries` | The targeted industries of those pulses.                                                           |

Example, for an IPv4 address:

```markdown
## General

- **Indicator**: 192.0.2.10
- **Type**: IPv4
- **OTX reputation**: 0

## Tags

- bruteforce
- SSH
- webscanner

## Malware families

- ExampleBot

## MITRE ATT&CK IDs

- T1027
```

How the lists are built:

- The values come from the pulses that OTX returns with the indicator. OTX returns at most 50 pulses per
  indicator, so for an indicator in more pulses the note covers the pulses OTX returned.
- The values of all the pulses are merged. Values that differ only by their case (`ssh`, `SSH`) are one
  value, shown with the spelling that comes first in character-code order (uppercase before lowercase,
  e.g. `SSH`). The list is sorted alphabetically, without regard to case, so that the order of the
  pulses in the answer does not change the note.
- A tag or an industry that OTX gives as a comma-separated list is split into one item per value.
- The targeted countries of the pulses are not part of the note.
- Whitespace inside a value (line breaks and tabs included) is collapsed to a single space, and the
  characters that Markdown would interpret (``\ ` * _ [ ] < > | #``) are escaped with a backslash.

The note is marked with the most restrictive TLP among the TLP of the observable and the TLPs of the
pulses it summarizes, so that it never shares data under a lighter TLP than its source. OTX pulses
marked `white` count as `TLP:CLEAR`, and a missing or unknown TLP counts as `TLP:CLEAR` (an unknown
TLP is logged as a warning). For example,
a `TLP:CLEAR` observable found in a `green` pulse gets a `TLP:GREEN` note, and a `TLP:AMBER`
observable gets a `TLP:AMBER` note. Users who cannot see that TLP do not see the note.

The note names the observable, so it also keeps the markings of the observable that are not TLP
(for example a custom access-control marking): users who cannot see the observable cannot read its
value in the note either.

There is one note per observable. Its identifier is built from its title and its content, which names
the indicator, so two observables never share a note. Enriching the same observable again with unchanged OTX data updates the same note. When the
OTX data has changed, the content is different and a new note is created for that observable: the
previous one is kept.

### Errors

- HTTP 404 (no such indicator): nothing is sent.
- HTTP 400 (OTX rejects the value, for example a private IP address, a CIDR range or an invalid
  domain): a warning is logged and nothing is sent.
- Any other failure (authentication error, HTTP 5xx or 429 after the retries, network error, invalid
  response): the work is put in error.
- Requests time out after 60 seconds. Timeouts and the HTTP statuses 408, 429, 500, 502, 503 and 504
  are retried up to 3 times with a backoff, and the `Retry-After` header is honoured. An unresponsive
  OTX can therefore keep an enrichment busy for several minutes before it fails.

## Debugging

The connector can be debugged by setting the appropriate log level (`CONNECTOR_LOG_LEVEL=debug`).
A debug message is logged for every entity that reaches the processor, before the OTX lookup. The
rejected indicators (HTTP 400) are logged as warnings, with the detail given by OTX.
