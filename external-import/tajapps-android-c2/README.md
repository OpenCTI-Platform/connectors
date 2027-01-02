# OpenCTI TajApps Android C2 Feed connector

| Status    | Date | Comment |
|-----------|------|---------|
| Community | -    | -       |

This external import connector brings the [TajApps Android C2 Feed](https://tajapps.com/feed/) into OpenCTI:
command-and-control (C2) servers, delivery sites and APK hashes of Android malware (banking trojans, RATs,
droppers and SMS stealers).

TAJ APPS finds these indicators itself, by running the samples on virtual Android devices. It is not a
compilation of other lists. Every indicator is checked before it is published.

## Table of Contents

- [Free or real time](#free-or-real-time)
- [Installation](#installation)
- [Configuration](#configuration)
- [What is imported](#what-is-imported)
- [Life of an indicator](#life-of-an-indicator)
- [Troubleshooting](#troubleshooting)

## Free or real time

The same connector reads both feeds. The only difference in the configuration is the API key.

|                   | Free feed                        | Real-time feed                            |
|-------------------|----------------------------------|-------------------------------------------|
| API key           | none, no account                 | API key of a [subscription](https://tajapps.com/feed/) |
| Delay             | 7 days                           | none                                      |
| Marking           | TLP:CLEAR                        | TLP:AMBER, then TLP:CLEAR after 7 days    |
| Licence           | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), commercial use allowed | terms of the subscription |
| Suggested period  | `PT1H` (it changes once an hour) | `PT15M`                                   |

You can start with the free feed and add a key later. The objects have the same identifiers in both, so they are
updated and not duplicated.

## Installation

### Requirements

- OpenCTI Platform >= 6.8.12
- Outbound HTTPS to `tajapps.com` (free feed) or `feed.tajapps.com` (real-time feed)

### Docker

```shell
docker build . -t opencti/connector-tajapps-android-c2:latest
```

Set at least `OPENCTI_URL`, `OPENCTI_TOKEN` and `CONNECTOR_ID` in `docker-compose.yml`, then:

```shell
docker compose up -d
```

### Manual

```shell
cp config.yml.sample src/config.yml   # then edit it
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Configuration

Settings are read from environment variables or from `config.yml`. Only the three settings of the platform and
the connector ID are needed.

| Parameter          | config.yml                             | Environment variable                    | Default                   | Mandatory | Description |
|--------------------|----------------------------------------|-----------------------------------------|---------------------------|-----------|-------------|
| OpenCTI URL        | `opencti.url`                          | `OPENCTI_URL`                           |                           | Yes       | The URL of the OpenCTI platform. |
| OpenCTI token      | `opencti.token`                        | `OPENCTI_TOKEN`                         |                           | Yes       | The token of the OpenCTI user of the connector. |
| Connector ID       | `connector.id`                         | `CONNECTOR_ID`                          |                           | Yes       | A unique UUIDv4 for this connector. |
| Connector name     | `connector.name`                       | `CONNECTOR_NAME`                        | `TajApps Android C2 Feed` | No        | The name shown in OpenCTI. |
| Period             | `connector.duration_period`            | `CONNECTOR_DURATION_PERIOD`             | `PT1H`                    | No        | Time between two runs, as an ISO 8601 duration. |
| Log level          | `connector.log_level`                  | `CONNECTOR_LOG_LEVEL`                   | `error`                   | No        | `debug`, `info`, `warn` or `error`. |
| API key            | `tajapps_android_c2.api_key`           | `TAJAPPS_ANDROID_C2_API_KEY`            |                           | No        | API key of a subscription (`tcf_...`). Empty: free feed. |
| Import since       | `tajapps_android_c2.import_since`      | `TAJAPPS_ANDROID_C2_IMPORT_SINCE`       | `P90D`                    | No        | First run only: ISO 8601 duration or date. |
| Indicator classes  | `tajapps_android_c2.indicator_classes` | `TAJAPPS_ANDROID_C2_INDICATOR_CLASSES`  | `c2,delivery,payload`     | No        | `c2`: C2 servers. `delivery`: sites and URLs that hand out the malware. `payload`: SHA-256 of the APK files. |
| Target countries   | `tajapps_android_c2.target_countries`  | `TAJAPPS_ANDROID_C2_TARGET_COUNTRIES`   |                           | No        | Only malware that targets these countries, for example `IN,TR,BR`. Empty: no filter. |
| Create observables | `tajapps_android_c2.create_observables`| `TAJAPPS_ANDROID_C2_CREATE_OBSERVABLES` | `true`                    | No        | Also create the observables and the links between them. |
| API URL            | `tajapps_android_c2.api_base_url`      | `TAJAPPS_ANDROID_C2_API_BASE_URL`       | `https://feed.tajapps.com/v1` | No    | The real-time API. |
| Free feed URL      | `tajapps_android_c2.free_feed_url`     | `TAJAPPS_ANDROID_C2_FREE_FEED_URL`      | `https://tajapps.com/research/iocs/feed/all.json` | No | The free feed. |

When the API key is added or removed, or any setting of the feed changes, the next run imports the feed again from
`import_since`. The withdrawn indicators are always included, also on the first run, so that none stays active.

## What is imported

```mermaid
graph LR
    Indicator -->|based-on| Observable[Domain / IP address / URL / File]
    Indicator -->|indicates| Malware[Malware family]
    Malware -->|targets| Country
    Site[Delivery site] -->|related-to: delivers| APK[File: APK]
    APK -->|related-to: uses| C2[C2 server]
```

| Feed                       | OpenCTI |
|----------------------------|---------|
| C2 server                  | Indicator (domain, URL, IP address or IP address and port), label `c2`, phase *command-and-control* of MITRE ATT&CK Mobile |
| Delivery site or URL       | Indicator, label `malware-delivery`, phase *initial-access* |
| APK                        | Indicator on the SHA-256, label `malware-payload` |
| Family, when identified    | Malware (family) |
| Brand the fake app copies, when proven | In the description, with its country, and an external reference to the page with the pictures and the proof |
| APK file on MalwareBazaar, once it is there | External reference on the indicator of the APK |
| Targeted countries         | Country, with the names of OpenCTI's own list. A country that is already in the platform is not modified |
| Confidence                 | Score of the indicator and of the observable |

## Life of an indicator

| In the feed                 | In OpenCTI |
|-----------------------------|------------|
| Live                        | Active, with the feed's confidence as its score. OpenCTI's decay rules apply as usual. |
| No longer answering         | `valid_until` is set to the date it stopped, so OpenCTI revokes it. The score becomes 20 or less. Use it for hunting, not for blocking. |
| Answering again             | Active again. Its scores are 1 lower after each comeback: OpenCTI ignores an update that repeats a score already sent by the same source. |
| Withdrawn (false positive...) | Revoked, with a score of 0 and a description that says so. |

An IP address can host several servers on different ports. When one of them stops, only its indicator is revoked:
the score of the address does not change.

## Troubleshooting

Set `CONNECTOR_LOG_LEVEL=info` to see which feed is used and how many indicators each run imports.

| Message | Meaning |
|---------|---------|
| `No API key set: using the free feed, which is 7 days delayed` | Normal without a key. |
| `The free feed has not changed since the last run` | Normal: the file changes once an hour. |
| `The API key was refused` | The key is wrong or revoked, or the subscription has ended. Nothing is lost: the import resumes where it stopped. |
| `a feed API key starts with 'tcf_'` | The value is not a feed key. Leave it empty to use the free feed. |

To import everything again, reset the state of the connector in OpenCTI (Data > Ingestion > Connectors).

False positives and questions: support@tajapps.com
