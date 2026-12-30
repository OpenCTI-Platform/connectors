# OpenCTI RST Threat Library Connector

**One threat, many names.** The RST Threat Library connector keeps the threat profiles in OpenCTI clean and
consistent: one intrusion set, malware, tool or campaign per threat, with the names that vendors and the community
use for it.

Table of Contents

- [OpenCTI RST Threat Library Connector](#opencti-rst-threat-library-connector)
  - [Introduction](#introduction)
    - [Why you need it](#why-you-need-it)
    - [What to expect](#what-to-expect)
  - [Merge and split](#merge-and-split)
    - [Why a standard import is not enough](#why-a-standard-import-is-not-enough)
    - [How it works](#how-it-works)
    - [What stays under your control](#what-stays-under-your-control)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Behavior](#behavior)
  - [Debugging](#debugging)

## Introduction

[RST Threat Library](https://www.rstcloud.com/rst-threat-library/) maps campaigns, malware, intrusion sets and tools
across more than 80 threat taxonomies. It describes more than 6,500 threats, including more than 1,100 intrusion sets.

### Why you need it

Threat objects reach OpenCTI from many places: open sources such as MITRE ATT&CK and Malpedia, commercial
intelligence providers, reports, and your own analysts. Each source has its own names.

- The same group arrives under several names, and OpenCTI creates one entity for each of them. Its reports,
  indicators and relationships are then spread over the duplicates.
- Sources do not always say how their names map to the names of others. Public mappings are often incomplete or wrong.
- Names change. A new activity cluster gets its own profile, and months later it is confirmed to be a known group.

RST Threat Library adds a median of 65 new threats each week. Following these changes by hand is not practical.

### What to expect

| When | What happens |
| --- | --- |
| First run | The whole catalogue is imported. This takes a while: the catalogue is large and it is read in small pages. |
| Every hour | New and changed profiles are imported. |
| With `merge_split` enabled | Duplicates are merged and wrongly grouped threats are split, before the import. The changed profiles are checked on every run. The whole catalogue is compared with OpenCTI once a day, and also when a changed profile shows a conflict. |

You get, for each threat: name, aliases, description, labels and external references, and depending on the type:
motivations, goals, resource level, malware types, capabilities, first and last seen dates.

The connector does not import relationships, indicators or reports.

## Merge and split

`merge_split` is **disabled by default**, because a merge cannot be undone in OpenCTI. We recommend to enable it once
you have read this section and set the protections you need.

### Why a standard import is not enough

OpenCTI recognizes these objects by their name and aliases. A STIX bundle can add a name to an entity, but it cannot
say "these two entities are the same threat" or "this name belongs to another threat".

**Two names turn out to be the same threat.** OpenCTI has the intrusion sets `Alpha` and `Bravo`. RST Cloud confirms
that `Bravo` is another name of `Alpha`.

| | Result in OpenCTI |
| --- | --- |
| Import only | `Alpha` and `Bravo` both stay. OpenCTI drops the alias, because `Bravo` already uses this name. |
| With `merge_split` | One entity, `Alpha`, with the alias `Bravo` and the relationships of both. |

**One entity covers two threats.** OpenCTI has `Xray` with the alias `Yankee`. RST Cloud finds that `Yankee` is a
different group.

| | Result in OpenCTI |
| --- | --- |
| Import only | `Xray` is renamed to `Yankee` and gets its description. There is still one entity for two groups. |
| With `merge_split` | Two entities, `Xray` and `Yankee`. |

After a split, the existing relationships stay on the original entity. OpenCTI cannot know which ones belong to the
other threat, so review them. Splits are rare.

### How it works

1. The connector reads from OpenCTI the entities that use the names of the changed threats. It only reads.
2. It compares them with the catalogue. A name counts only if exactly one RST threat uses it.
3. It sends the alias removals, the merges and the updated profiles together, in this order, in one bundle. The
   OpenCTI worker applies them one after the other, with the rights of the connector user.
4. It gives the updated entities the max confidence of the connector user, if they had a lower one. Otherwise OpenCTI
   keeps the old level, and the next import of another feed could undo the correction.

The entity kept by a merge is the one that has the RST name. If there is none, it is the entity with the highest
confidence, then the one with the most aliases. An entity that is split is not merged in the same run.

A split entity stays with the RST threat that owns its name. Sometimes another source has renamed it through a shared
alias. So if at least two thirds of its names belong to one other RST threat, the entity gets the name of that threat and
keeps its relationships. If RST Cloud does not know the name, more than half of the names decide.

### What stays under your control

- **Confidence.** Give the connector user a max confidence level higher than the one of the feeds RST Cloud should
  correct, such as MITRE ATT&CK or Malpedia, and lower than the one of the sources and analysts you trust more. For
  example: feeds 75, RST Threat Library 90, analysts 100. The connector skips the merge or split of any entity with a
  higher confidence, and OpenCTI refuses it too. The same level decides if an import can update an existing entity.
- **Labels.** Entities with one of the `RST_THREAT_LIBRARY_RECONCILE_EXCLUDE_LABELS` are never merged or split.
- **Authors.** With `RST_THREAT_LIBRARY_RECONCILE_ALLOW_CREATED_BY`, only entities created by the given authors are
  merged or split.
- **Log.** With `CONNECTOR_LOG_LEVEL=info`, every planned merge and split is logged with the names and ids. Skipped
  ones are logged as warnings.

When a split is refused, the other threat (`Yankee` in the example) is not imported, because OpenCTI would write it
over the protected entity. It is imported when the protection or the alias is removed.

Merges need the capability `Merge knowledge`. The default `Connector` role has it.

## Installation

### Requirements

- Python >= 3.11
- OpenCTI Platform >= 7.261229.0
- [`pycti`](https://pypi.org/project/pycti/) library matching your OpenCTI version
- [`connectors-sdk`](https://github.com/OpenCTI-Platform/connectors.git@master#subdirectory=connectors-sdk) library matching your OpenCTI version
- An RST Cloud Threat Library API key. Contact [trial@rstcloud.com](mailto:trial@rstcloud.com) to get one.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

### Connector account

Use a dedicated service account in the `Connectors` group, with its own max confidence level. OpenCTI shows a connector
as degraded when its user is not a service account.

OpenCTI can create this account when the connector starts:

```yaml
- CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=true
- CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT_CONFIDENCE_LEVEL=90 # default: 50
```

`OPENCTI_TOKEN` must then belong to a user who can manage users. The confidence level is used only when the account is
created. To change it later, edit the user in OpenCTI. Set these two options as environment variables, not in
`config.yml`.

## Deployment

### Docker Deployment

Build a Docker image using the provided `Dockerfile`.

```shell
docker build . -t opencti/connector-rst-threat-library:latest
```

Replace the environment variables in `docker-compose.yml` with the values of your environment, then start the container:

```shell
docker compose up -d
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample` and replace the `ChangeMe` values.

Install the dependencies, preferably in a virtual environment:

```shell
pip3 install -r src/requirements.txt
```

Then start the connector from the `src` directory:

```shell
python3 main.py
```

## Behavior

- **Deterministic ids.** The STIX ids are built from the object name. Running the connector again updates the same
  objects. It does not create duplicates.
- **First run.** The whole catalogue is imported, because names can only be compared when all of them are known. To
  import only recent changes, set `RST_THREAT_LIBRARY_IMPORT_SINCE` to a period (`P7D` for the last 7 days) or a date
  (`2026-01-01`).
- **Next runs.** The connector remembers the newest `modified` date of each object type and imports only the objects
  modified since then.
- **Failures.** If an API fails, the run fails and nothing is saved. The next run starts again from the last
  checkpoint. An object that cannot be converted is skipped with a warning, and tried again on the next run.
- **Author, marking and labels.** The author is `RST Cloud`. The marking is `CONNECTOR_TLP_LEVEL`. The labels are the
  ones from RST Cloud and `RST_THREAT_LIBRARY_SYNC_LABELS`.
- **Confidence.** The connector does not set any confidence on the imported objects. OpenCTI gives new entities the
  confidence level of the connector user, and keeps the level of existing ones. With `merge_split`, existing entities
  updated by RST Cloud are raised to the level of the connector user.
- **Unset dates.** RST Cloud sends `1970-01-01` or `5138-11-16` when `first_seen` or `last_seen` is not set. These
  dates are not imported.

## Debugging

Set `CONNECTOR_LOG_LEVEL` to `info` to follow the merges and splits, or to `debug` for more details.

- **`504` or timeout from the RST Cloud API.** Keep a small `RST_THREAT_LIBRARY_PAGE_SIZE` and increase
  `RST_THREAT_LIBRARY_TIMEOUT` and `RST_THREAT_LIBRARY_RETRY`.
- **`User effective max confidence level is insufficient` in a work.** The confidence of the entity was raised after
  the connector read it. Nothing was changed. The next daily check skips it.
