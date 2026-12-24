# OpenCTI whatoblock IP Intelligence Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | - | - |

Table of Contents

- [OpenCTI whatoblock IP Intelligence Connector](#opencti-whatoblock-ip-intelligence-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Decay exclusion rule](#decay-exclusion-rule)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [What each verdict becomes](#what-each-verdict-becomes)
    - [Enriching again](#enriching-again)
    - [Drafts](#drafts)
    - [Errors](#errors)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

This connector looks up `IPv4-Addr` and `IPv6-Addr` observables in the
[whatoblock IP Intelligence API](https://whatoblock.com/documentation/ip-lookup-api) and writes the
verdict back to OpenCTI: labels, the observable score, a link to the evidence, the network context
and, for malicious addresses, an indicator that expires when the verdict does.

The API gives each address one of four verdicts, `malicious`, `suspicious`, `known_service` or
`not_seen`, from what its honeypot sensors recorded: scanning, exploit payloads, botnet C2 activity,
proxy and Tor exit use.

## Installation

### Requirements

- OpenCTI Platform >= 7.0.0
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk), matching your OpenCTI version
- A whatoblock API key, from your profile on [whatoblock.com](https://whatoblock.com). A free
  account includes 25 lookups a day, [paid plans](https://whatoblock.com/pricing) include more.
  Every lookup counts against the allowance of the key, also when the answer is `not_seen`.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

The connector's defaults are `CONNECTOR_SCOPE=IPv4-Addr,IPv6-Addr`, `CONNECTOR_AUTO=false` and
`CONNECTOR_MAX_TLP=amber`: an observable marked above it is never sent to the API.

| Parameter | config.yml | Docker environment variable | Default | Mandatory | Description |
|---|---|---|---|---|---|
| API key | `whatoblock.api_key` | `WHATOBLOCK_API_KEY` | | Yes | Your whatoblock API key |
| API base URL | `whatoblock.api_base_url` | `WHATOBLOCK_API_BASE_URL` | `https://api.whatoblock.com` | No | The API's base URL, `https` only (plain `http` only on a loopback address, for a local test server) |
| Suspicious indicators | `whatoblock.suspicious_indicators` | `WHATOBLOCK_SUSPICIOUS_INDICATORS` | `false` | No | Also create indicators for suspicious answers |
| Update earlier results | `whatoblock.update_earlier_results` | `WHATOBLOCK_UPDATE_EARLIER_RESULTS` | `true` | No | Take an earlier verdict off when a new lookup drops it (see [Enriching again](#enriching-again)) |

Keep `CONNECTOR_AUTO=false` unless your plan covers every IP observable your platform creates. With
`true`, each new observable from every feed and report is looked up.

## Deployment

The connector's OpenCTI user needs the Connector role. With `WHATOBLOCK_UPDATE_EARLIER_RESULTS=true`
it also needs to update observables and indicators and to create labels.

The image runs the connector as the unprivileged user `connector`: a `config.yml` mounted into the
container must be readable by it.

### Decay exclusion rule

OpenCTI's built in decay rule for IP indicators (a lifetime of 47 days, revoked at score 20)
replaces the `valid_until` the connector sends. In our tests an indicator sent with a `valid_until`
of 15 December 2026 was stored until 13 January 2027. A decay exclusion rule for the connector's
author keeps the date from the answer. Create it before the first enrichment:

1. Under Entities, Organizations, create an organization named `whatoblock` if it does not exist
   yet. It is the author of everything the connector writes.
2. Under Settings, Customization, Decay rules, open the Decay exclusion rules tab and create a rule
   with the filter Author is `whatoblock`. Make sure it is active.

OpenCTI applies the rule when an indicator is created. An indicator that was already decaying keeps
decaying, which is why the rule comes before the first enrichment. With the rule in place, OpenCTI
revokes the indicator within minutes after its `valid_until`.

### Docker Deployment

Build the image from the `Dockerfile`, set the values marked `ChangeMe` in `docker-compose.yml`,
then start it:

```shell
docker build . -t opencti/connector-whatoblock:latest
docker compose up -d
```

Keep the API key out of the compose file if you share it, for example with an `env_file`.

### Manual Deployment

Copy `config.yml.sample` to `src/config.yml` and set the values marked `ChangeMe`, then:

```shell
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Usage

The connector enriches the OpenCTI entities whose type is in `CONNECTOR_SCOPE`:

- automatically, when an entity is created or updated, if `CONNECTOR_AUTO` is `true`,
- manually, from the "Enrichment" button of an entity in the OpenCTI platform,
- from a playbook, with the "Enrich through connector" step.

## Behavior

### What each verdict becomes

| Verdict | Observable | Indicator |
|---|---|---|
| `malicious` | Score from the answer, labels `whatoblock:malicious` and one per reason | `malicious-activity`, confidence 85, valid from `last_seen` until `valid_until`, detection on, linked with `based-on` |
| `suspicious` | Score from the answer, labels `whatoblock:suspicious` and one per reason | None. With `WHATOBLOCK_SUSPICIOUS_INDICATORS=true`: `anomalous-activity`, confidence 45, detection off, only while `valid_until` lies ahead |
| `known_service` | Score 0, labels `whatoblock:known_service` and the reason that makes it one, such as `whatoblock:allowlisted` | None |
| `not_seen` | Nothing is written | None |

Reasons become labels such as `whatoblock:c2_server`, `whatoblock:scanning_broad` or
`whatoblock:malicious_earlier`. The [API documentation](https://whatoblock.com/documentation/ip-lookup-api)
lists them all.

For `malicious`, `suspicious` and `known_service` the connector also adds:

- an external reference `whatoblock` to the evidence page of the address (IPv4 only, the API has no
  evidence page for IPv6 yet),
- the autonomous system (`belongs-to`) and the country (`located-at`),
- a file for each C2 malware sample hash in the answer (`related-to`), each hash once.

The relationships and the indicator carry the markings of the observable. The indicator's
description holds the verdict, the score, the reasons, the earlier reasons and when the address was
seen.

The confidence is the same for every answer of a verdict. The score ranks addresses within one
verdict and is no confidence. A suspicious answer is context, not a detection, which is why it
becomes an indicator only with `WHATOBLOCK_SUSPICIOUS_INDICATORS=true`.

### Enriching again

A verdict can drop on a later lookup, for example from malicious to suspicious with
`malicious_earlier` once its evidence is older than 7 days. OpenCTI does not take the earlier
verdict off when a bundle is sent again: a bundle only adds labels, does not reactivate a revoked
indicator and does not move `valid_until`. So, with `WHATOBLOCK_UPDATE_EARLIER_RESULTS=true` (the
default), on every enrichment the connector, through the OpenCTI API:

- removes the `whatoblock:` labels the new answer no longer gives,
- revokes its indicator when the new answer no longer supports one (revoked, `valid_until` now,
  detection off),
- updates its indicator when the new answer still supports one, for example when the address is
  malicious again: reactivated, with the new `valid_until`, score, type, confidence and verdict
  label.

It only changes an indicator whose author is `whatoblock`. At start it creates the labels
`whatoblock:malicious`, `whatoblock:suspicious` and `whatoblock:known_service` with their colors.

A `not_seen` answer removes the connector's labels and revokes its indicator, but the observable
keeps the score an earlier enrichment gave it.

With `WHATOBLOCK_UPDATE_EARLIER_RESULTS=false` the connector writes only through the bundle: labels
of an earlier verdict stay, and an indicator stays active until the `valid_until` it was created
with, also when a later answer is `suspicious`, `known_service` or `not_seen`.

OpenCTI keeps one indicator per pattern, so an indicator another source created for the same address
has the id of the connector's indicator. Whatever the setting, before an answer becomes an indicator
the connector reads the indicator with that id. When its author is not `whatoblock`, the indicator
and its `based-on` relationship stay out of the bundle and the existing indicator is left as it is.
The observable is enriched as usual.

### Drafts

An enrichment started in a draft runs in that draft: the bundle goes to the draft, and the labels
the connector removes and the indicator it revokes or updates change in the draft only. Live
knowledge changes when the draft is approved.

With `CONNECTOR_VALIDATE_BEFORE_IMPORT=true`, or when a message asks for validation, and no draft, the
connector updates nothing through the API: only the bundle goes to validation, so labels of an
earlier verdict stay.

### Errors

Any failed lookup fails the work. The work shows the reason, such as
`whatoblock API answered 401 unauthorized: Valid authentication is required.`, and the observable
keeps what it had. A failed lookup is never written as clean.

- `429 rate_limited` and `503 unavailable` are retried once after the `Retry-After` the API sends,
  when it is 60 seconds or less. A server error without `Retry-After` is not retried. A connection
  that cannot be opened (refused, timed out, name not resolved) is retried once. A connection that
  drops after the lookup was sent, or a lookup without an answer within 30 seconds, is not retried:
  the API may have counted it. Each lookup sends one `Idempotency-Key`, the same on its retry, so
  the API counts a retried lookup once.
- `429 quota_exhausted` is not retried: its `Retry-After` runs to the next reset, often hours away.
  The message names the reset time.
- Your plan also limits the addresses per hour, see the
  [API documentation](https://whatoblock.com/documentation/ip-lookup-api). Past it lookups fail with
  `429 rate_limited` and a long `Retry-After`. Enrich the rest later.
- An answer the connector cannot read (no JSON, no verdict, a field of an unexpected type, a sample
  hash that is not a hex digest, a `valid_until` that is not after `last_seen`) fails the work
  before anything is written. The whole bundle is built before a label comes off or an indicator
  changes, so the observable keeps its labels and indicator when the answer cannot be converted.
- A redirect is not followed, so the API key never goes to another address: the work fails with
  `whatoblock API answered 301, a redirect, not followed`. Check `WHATOBLOCK_API_BASE_URL`. An
  answer over 1 MiB is not read and fails the work.
- Observables whose value is not a single address the API accepts, such as a `198.51.100.0/24`
  network stored as `IPv4-Addr` or an IPv6 address with a zone id (`fe80::1%eth0`), are skipped
  without a lookup.
- Refused key: after `401` the connector sends no request with that key for 5 minutes, and after
  `429 quota_exhausted`, or a `429 rate_limited` that asks to wait more than 60 seconds, none for as
  long as the API asks, at most 15 minutes. Lookups in that time fail with the earlier error and
  `no request sent`. Repeated refused keys can block the client address for a while, and automatic
  enrichment sends one lookup per new address. A changed key is used at once.

In a playbook the connector always passes the bundle on, also when it skips an observable or the
lookup fails. The observable in the bundle it returns carries only the `whatoblock:` labels of the new
answer: for `not_seen` with `WHATOBLOCK_UPDATE_EARLIER_RESULTS=true` it leaves out the labels it
removed. OpenCTI 7.261215.0 merges the bundle a step returns with the bundle of the step before and
adds up their labels, so a later step can still see the labels of an earlier verdict, and a later step
that imports the bundle adds them back. A bundle cannot remove a label.

## Debugging

To see more logs, set `CONNECTOR_LOG_LEVEL` to `debug`.

- An indicator's `valid_until` lies weeks after the answer's: the decay exclusion rule is missing,
  inactive, or was created after the indicator.
- Old `whatoblock:` labels stay on observables: the connector's user cannot update observables, or
  `WHATOBLOCK_UPDATE_EARLIER_RESULTS` is `false`.
- `Label could not be created` in the log: the connector's user cannot create labels. Create
  `whatoblock:malicious`, `whatoblock:suspicious` and `whatoblock:known_service` by hand, or ignore
  it (the labels are then created without their colors on first use).
- Many works fail with `quota_exhausted`: automatic enrichment or a playbook looks up more addresses
  than your allowance. Check `CONNECTOR_AUTO` and your plan.

## Additional information

- API documentation: https://whatoblock.com/documentation/ip-lookup-api
- Support: ops@whatoblock.com
