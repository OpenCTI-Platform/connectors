# OpenCTI Athar Connector

Imports the rules of [Athar](https://github.com/Athar-HQ/Athar), an open library
of YAML fingerprints for Internet-facing services (C2 servers, malware panels,
phishing kits, offensive tools), as OpenCTI indicators.

## Introduction

An Athar rule describes what a service looks like on the network, not an IP or a
domain. The connector stores the rule in OpenCTI, where analysts can find which
rules identify a given malware. It does **not** run the rules: matching
them against scan data is done with the Athar tooling.

## Requirements

- OpenCTI Platform >= 7.261215.0
- Outbound HTTPS to `api.github.com` and `codeload.github.com`
- A connector user with the capability to manage vocabularies, needed once to
  create the `athar` pattern type (or add it by hand in
  Settings > Taxonomies > Vocabularies > `pattern_type_ov`)

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

### Docker

Set the `pycti` version of `src/requirements.txt` to your OpenCTI version, then:

```shell
docker build . -t opencti/connector-athar:latest
docker compose up -d
```

### Manual

Copy `config.yml.sample` to `config.yml`, fill it in, then:

```shell
pip3 install -r src/requirements.txt
cd src && python3 main.py
```

## Behavior

### Data model

| Athar | OpenCTI |
| --- | --- |
| Rule | Indicator, `pattern_type` `athar`, the YAML unchanged as pattern |
| `title`, `description`, `falsepositives`, `author` | Name and description |
| `id` | Additional STIX ID `indicator--<id>` and external reference |
| `date` | `valid_from` (day of the import when the rule has none) |
| `confidence` | Score: certain/high 80, medium 60, low 30 |
| `identifies.category`, `status` | Labels `athar:<category>` and `athar:<status>` |
| `identifies.category` | Indicator type `malicious-activity` for `c2` and `malware-panel` |
| Identified software, offensive tools included | `indicates` a Malware |
| `attack.tNNNN` tags | `indicates` an Attack Pattern |
| `related: variant-of` | `derived-from` the family indicator |

Indicators are not flagged for detection, and no observable is created.

### Synchronization

The connector keeps the last synchronized commit. On each run:

- no new commit: nothing is sent;
- new or modified rules: sent, a modified rule updates the same indicator;
- withdrawn or deprecated rules: the indicator is revoked (score 0), never deleted.

### Categories

`ATHAR_CATEGORIES` accepts `c2`, `offensive-tool`, `phishing-kit`,
`malware-panel`, `remote-access`, `ai-infrastructure`, `network-appliance`,
`ics`, `iot`, `cms`, `web-server` and `database`. Removing a category stops its
updates: indicators already imported stay as they are.

`ATHAR_IMPORT_ATTACK_PATTERNS` covers all techniques or none. Turning it off does
not remove links already created.

## Things to know

- **Decay.** OpenCTI applies its decay rules to these indicators, although a
  fingerprint does not age like an IP address. To avoid it, create a decay
  exclusion rule on `Pattern type = athar` **before** the first run.
- **Analyst changes.** When a rule changes, or when technique links are enabled
  afterwards, the indicator is sent again and fields such as the score can be
  overwritten.
- **Tools are Malwares.** Software that another source imports as a Tool (for
  example from MITRE ATT&CK) exists twice: the Tool, and the Malware created here.
- **Existing entities.** A malware that already exists is reused. As with
  any import, OpenCTI may rename it to the spelling sent by the connector, and may
  replace its author if the connector's user has a higher confidence level. Give
  that user a moderate maximum confidence level to limit this.
- **Restored rules.** If Athar withdraws a rule and later restores it, its
  indicator can stay revoked in OpenCTI. Un-revoke it by hand.
- **Unknown techniques.** A technique ID the connector has no ATT&CK name for is
  not linked, and a warning is logged.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. Invalid rules are skipped with a warning naming
the file. Reset the connector state in OpenCTI to import every rule again.

## Licence

Athar rules are published under the
[Detection Rule License 1.1](https://github.com/Athar-HQ/Athar/blob/main/LICENSE.Detection.Rules.md),
which requires naming the rule author: each indicator description does.
