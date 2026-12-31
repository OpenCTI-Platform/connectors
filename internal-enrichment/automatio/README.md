# OpenCTI Automatio Connector

See the web page behind a URL, a domain name or a hostname without opening it: [Automatio](https://automatio.ai) opens
the page, and the connector adds its title, its text and a screenshot to the observable.

Table of Contents

- [OpenCTI Automatio Connector](#opencti-automatio-connector)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [Mapping](#mapping)
    - [What leaves OpenCTI](#what-leaves-opencti)
    - [What the connector does not do](#what-the-connector-does-not-do)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

[Automatio](https://automatio.ai) is a web automation platform. Its API reads a web page or takes a picture of it. This
connector uses these two calls to show an analyst what is behind a suspicious address: neither OpenCTI nor the browser
of the analyst contacts the site.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 6.8.12
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- An Automatio account and an API key, created in Automatio under **Integrations > API Keys**

The connector must reach `https://automatio.ai` and the storage of the screenshots,
`https://ue3kcebnzhso5m0y.public.blob.vercel-storage.com`. It downloads a screenshot from no other host
(`AUTOMATIO_SCREENSHOT_HOSTS`).

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-automatio:latest
```

Replace the environment variables in `docker-compose.yml` with the appropriate configurations for your environment.
Then, start the docker container with the provided `docker-compose.yml`.

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`, and replace the `ChangeMe` values.

Install the required python dependencies (preferably in a virtual environment):

```shell
pip3 install -r src/requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

The connector enriches `Url`, `Domain-Name` and `Hostname` observables:

- manually, from the "Enrichment" button of an observable;
- automatically, when an observable is created, if `CONNECTOR_AUTO` is `true`. Every page costs credits of the Automatio
  account, so it is off by default;
- from a playbook, with the "Enrich through connector" step.

## Behavior

The connector uses `InternalEnrichmentConnector` from `connectors-sdk`. For each observable, it:

1. skips the observable if its TLP is higher than `CONNECTOR_MAX_TLP` (default `green`): the address is never sent to
   Automatio. In a playbook, a step before this one can have changed the markings, so the TLP stored in OpenCTI and the
   one of the received bundle are both read, and the stricter counts. The observable is also skipped when it has a TLP
   that is not a standard one, or a marking that is defined neither in OpenCTI nor in the bundle. An observable with no
   TLP marking is sent;
2. skips, without calling the API, what is not the address of a public web page: a scheme other than `http` and `https`,
   a private or reserved IP address, a name without a dot or with an internal suffix (`.local`, `.internal`, `.lan`...),
   and an address that holds a user name or a password. A domain name or a hostname is opened as `https://<name>/`; to
   read a page over `http`, enrich its `Url`;
3. calls `POST https://automatio.ai/api/v1/tools/web_read_url`, then
   `POST https://automatio.ai/api/v1/tools/web_screenshot`. The second call is not made if `AUTOMATIO_TAKE_SCREENSHOT`
   is `false`, or if the observable or `AUTOMATIO_TLP_LEVEL` is above TLP:CLEAR (see
   [What leaves OpenCTI](#what-leaves-opencti));
4. sends the new objects to OpenCTI.

If only one of the two calls works, its result is added and the other one is logged as a warning. If Automatio cannot
open the address (HTTP 400, there is no such site for example), nothing is added and the work is not in error. Any other
failure puts the work in error, and it can be run again: nothing is retried automatically. A page that itself answers
with an error, such as a 404, can end this way too. No redirect is followed, an answer or a picture of more than 10 MB is
refused, and so is a picture that is not a whole PNG file. An error message holds the HTTP status or the type of the
failure, never the API key or the answer.

### Mapping

| Automatio | OpenCTI |
|---|---|
| `web_read_url`: `title`, `content` | Note on the observable: its type, the title and the address of the page, and the first `AUTOMATIO_MAX_TEXT_LENGTH` characters of the text |
| `web_screenshot`: the picture | File `automatio-screenshot-<date>.png` on the observable, 1920 x 1080 |

The page is untrusted, so the note holds its title, address and text as code blocks: links and pictures stay plain text,
and reading the note contacts none of them. The abstract holds the address defanged (`hxxps://example[.]com`) and in a
code span, because OpenCTI would make a link of it. Control characters and the characters that change the direction of
the text are removed. The screenshot is not given to the import connectors of OpenCTI automatically.

The note is created by the `Automatio` organization. The note and the screenshot carry the `AUTOMATIO_TLP_LEVEL` marking
(default `clear`), or the TLP of the observable when it is stricter, and every other marking of the observable, such as
PAP or a statement. The observable is sent back as it was received, with the screenshot added: its labels, score,
markings and author do not change.

The id of the note comes from its content, so enriching an unchanged page again updates the same note, and a page that
changed gets a new one. A domain name and a hostname with the same value have a note each. Every enrichment adds a new
screenshot, with its date in the name.

### What leaves OpenCTI

The value of the observable goes to Automatio, and nothing else. A URL is sent whole, with its query string: a phishing
link can hold the e-mail address of the person it was sent to. Automatio opens the page, so the owner of the site can see
a visit, but not from your network.

Automatio keeps a screenshot for 30 days at a public address that is hard to guess, and the picture can show what is
restricted. So the connector takes no screenshot of an observable above TLP:CLEAR, nor when `AUTOMATIO_TLP_LEVEL` is
above `clear`: only the note is added. An observable with no TLP marking gets a screenshot; set
`AUTOMATIO_TAKE_SCREENSHOT` to `false` if that does not suit you.

### What the connector does not do

It gives no verdict on the page: no score, no label, no indicator. It does not follow the links of the page and it does
not extract observables from its text. A site can show Automatio another page than the one its victims see.

## Debugging

To see more logs, set `CONNECTOR_LOG_LEVEL` to `debug`.

`HTTP 401` in an error is an invalid API key, `HTTP 402` an account without enough credits, `HTTP 403` a key that may not
use the two tools (`web_read_url` and `web_screenshot`), `HTTP 429` too many requests.

## Additional information

- Developers page of Automatio: https://automatio.ai/docs/developers
- Pricing and plans: https://automatio.ai/pricing
- Contact: support@automatio.ai
