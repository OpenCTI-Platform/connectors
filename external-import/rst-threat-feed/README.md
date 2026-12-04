# RST Threat Feed Connector for OpenCTI by RST Cloud

The **RST Threat Feed Connector** integrates RST Cloud threat intelligence feeds into OpenCTI. This connector imports Indicators (IP, Domain, URL, Hash) with their relationships to malware, TTPs, tools, threat groups, sectors, CVE, and other objects. This enhances the capability of OpenCTI by providing actionable threat intelligence data, allowing users to make informed decisions based on the latest information from ([RST Threat Feed](https://www.rstcloud.com/rst-threat-feed/)).

The feed delivers approximately 200K indicators daily, with the ability to filter by score. Each indicator has an individual score, allowing OpenCTI to keep indicator scores updated when inactive indicators become active again (c2 went offline, a domain had no A DNS entry, a phishing website was not active, etc). Scoring is aligned with OpenCTI scoring algorithms and allows you to set a custom decay speed in your platform.

![RST Cloud and OpenCTI Scoring and Decay algorithms integration](scoring.png "RST Cloud and OpenCTI Scoring and Decay algorithms integration")

Data scored between 0 and 20 is typically considered noisy. Data with a score of 45+ is used in SIEMs for real-time detection, while data scored 55+ is used for active blocking. However, everyone can set their own thresholds to find the optimal balance for their needs.

Data can be retrieved every hour or daily, depending on the use case. The feed includes multiple threat categories.
| Examples of Threat Categories |              |            |            |
| ----------------------------- | ------------ | ---------- | ---------- |
| backdoor                      | banker       | bootkit    | botnet     |
| c2                            | cryptomining | downloader | drainer    |
| dropper                       | fraud        | keylogger  | malware    |
| phishing                      | proxy        | raas       | ransomware |
| rat                           | rootkit      | scam       | scan       |
| screenshotter                 | shellprobe   | spam       | spyware    |
| stealer                       | tor_exit     | trojan     | vpn        |
| vulndriver                    | webattack    | wiper      |            |

## Key Features

- **Lots of contextual information**: Indicators come with additional info including threat category, malware name, threat actor names, tools and frameworks, TTPs, CVE, industry tags, reference to the source of the indicator and more.
- **OpenCTI Integration**: Seamlessly integrates the fetched data into OpenCTI's database.
- **Customizable Data Ingestion**: Users can specify a score threshold to control what indicators are being imported and also configure to import only new indicators.
- **Customizable Detection Flag**: Users can specify per each indicator type what is the score threshold to mark an Indicator as ready for detection (x_opencti_detection=true|false)

This connector empowers users with an expanded and in-depth insight into the cyber threat landscape by tapping into the detailed threat intelligence delivered by RST Cloud.

## Requirements
- OpenCTI Platform version 7.261127.0 or higher (aligned with `__metadata__/connector_manifest.json`).
- An API Key for accessing RST Cloud (trial@rstcloud.net).

## Recommended connectors
This connector is aligned with data populated by common OpenCTI connectors. We recommend to install the following connectors alongside with RST Threat Feed Connector:
 - MITRE Datasets (https://github.com/OpenCTI-Platform/connectors/tree/master/external-import/mitre)
 - OpenCTI Datasets (https://github.com/OpenCTI-Platform/connectors/tree/master/external-import/opencti)
 - CISA Known Exploited Vulnerabilities (https://github.com/OpenCTI-Platform/connectors/tree/master/external-import/cisa-known-exploited-vulnerabilities)
 - **RST Threat Library** is an optional, paid add-on for RST Threat Feed customers who want access to a comprehensive threat taxonomy and alias mapping (https://rstcloud.com/rst-threat-library/) 

 By default, the RST Threat Feed connector maps threat names from the RST codename taxonomy to format that is used public repositories (MITRE, Malpedia) where possible. However, many threat names are not present in public taxonomies. With RST Threat Library, you get:
  - All aliases of the same threat name, not just the primary code.
  - Unified threat profiles, enabling you to correlate and consume intelligence from multiple sources (e.g., MITRE, Recorded Future, Microsoft, CrowdStrike, and many more) under a single taxonomy.
  - Enhanced context and mapping for threat actors, malware, campaigns, tools, TTPs, and vulnerabilities.

**Note:**  
The RST Threat Feed connector includes basic mapping to public taxonomies for free. RST Threat Library is a separate subscription for customers who need full aliasing and advanced threat profile mapping. For more information or to request access, contact [trial@rstcloud.net](mailto:trial@rstcloud.net).


## Configuration

Configuring the connector is straightforward. The minimal setup requires entering the RST Cloud API key and specifying the OpenCTI connection settings.

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

Each feed is split into bounded bundles (up to 5,000 objects per bundle), ordered **author → marking definitions → entities (including sector identities) → relationships**, with `cleanup_inconsistent_bundle=True`. Failed works are marked `in_error` before retry so they do not stack in OpenCTI.

## Service accounts

Indicators are stored as the OpenCTI user that owns `OPENCTI_TOKEN` after startup. Auto-create is how that user becomes `[C] RST Threat Feed - Domain` (or the other connector names) instead of the admin account.

In OpenCTI, open **Settings → Security → Users** and look for a user named `[C]` plus the connector's `CONNECTOR_NAME`. With `docker-compose-multiple-connectors.yml` those users are:

| Compose service | User to look for |
| --- | --- |
| `connector-rst-threat-feed-hourly` | `[C] RST Threat Feed - Hourly` |
| `connector-rst-threat-feed-ip` | `[C] RST Threat Feed - IP` |
| `connector-rst-threat-feed-domain` | `[C] RST Threat Feed - Domain` |
| `connector-rst-threat-feed-url` | `[C] RST Threat Feed - URL` |
| `connector-rst-threat-feed-hash` | `[C] RST Threat Feed - Hash` |

A single shared `OPENCTI_TOKEN` in `.env` is one account. Each service that must import as its own `[C]` user needs its own token variable.

### No service account yet

1. Set `CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=true`.
2. Set `OPENCTI_TOKEN` to an admin token that can create users and API tokens.
3. Start the connector. On first start it creates the `[C]` user in the Connectors group, creates an API token, and imports as that user.

If the container then restarts and the log shows `Create token for user` followed by `AUTH_REQUIRED` / HTTP 401, the account may already exist from that attempt. Follow the steps below. Do not delete the connector to retry auto-create; startup fails on the new token, not because the user is missing.

### Service account already exists

1. Leave the `[C]` user in place.
2. On that user, create one API token and copy it once. OpenCTI does not show the token again.
3. Put it in the env file under a name used only by that service, for example `RST_THREAT_FEED_DOMAIN_OPENCTI_TOKEN`.
4. In that service, set `OPENCTI_TOKEN` to that variable and set `CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=false`.

```yaml
- OPENCTI_TOKEN=${RST_THREAT_FEED_DOMAIN_OPENCTI_TOKEN}
- CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT=false
```

Auto-create left on will revoke the connector token and issue a new one at every start. Turn it off when that new token is rejected and the container stays in `Restarting` with `AUTH_REQUIRED`. With it off, the service keeps importing as the `[C]` user whose token you set.

