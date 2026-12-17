# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The OpenCTI platform URL. |
| OPENCTI_TOKEN | `string` | ✅ | Length: `string >= 1` |  |  | The token of the user who represents the connector in the OpenCTI platform. |
| RECORDED_FUTURE_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Recorded Future API token for authentication. |
| CONNECTOR_NAME | `string` |  | Length: `string >= 1` |  | `"Recorded Future"` | Name of the connector. |
| CONNECTOR_SCOPE | `array` |  | Length: `string >= 1` |  | `["ipv4-addr", "ipv6-addr", "vulnerability", "domain", "url", "file-sha256", "file-md5", "file-sha1"]` | The scope or type of data the connector is importing, either a MIME type or Stix Object (for information only). |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"P1D"` | The period of time to await between two runs of the connector (in ISO 8601 format, e.g., 'PT24H' for 24 hours). |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` | Should always be set to EXTERNAL_IMPORT for this connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | Determines the verbosity of the logs. |
| RECORDED_FUTURE_INITIAL_LOOKBACK | `integer` |  | `0 < x ` |  | `240` | Initial lookback period in hours when first running the connector (alerts and analyst notes). |
| RECORDED_FUTURE_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber+strict"` | Default Traffic Light Protocol (TLP) marking for imported data. |
| RECORDED_FUTURE_INTERVAL | `integer` |  | `0 < x ` |  | `1` | Polling interval in hours for fetching Recorded Future data. |
| RECORDED_FUTURE_PULL_ANALYST_NOTES | `boolean` |  | boolean |  | `true` | Whether to import Recorded Future analyst notes. |
| RECORDED_FUTURE_TOPIC | `array` |  | Length: `string >= 1` |  | `["VTrvnW", "g1KBGI", "ZjnoP0", "aDKkpk", "TXSFt5", "UrMRnT", "TXSFt3", "wJv-Gk"]` | Comma-separated list of topic IDs to filter analyst notes. Examples: VTrvnW (Yara Rule), g1KBGI (Sigma Rule), ZjnoP0 (Snort Rule), aDKkpk (TTP Instance), TXSFt5 (Validated Intelligence Event), UrMRnT (Informational), TXSFt3 (Threat Lead), wJv-Gk (Vulnerability Intelligence). |
| RECORDED_FUTURE_INSIKT_ONLY | `boolean` |  | boolean |  | `true` | Whether to import only Insikt notes (Recorded Future's analyst reports). |
| RECORDED_FUTURE_PULL_SIGNATURES | `boolean` |  | boolean |  | `false` | Whether to import detection signatures (Yara/Snort/Sigma rules) from analyst notes. |
| RECORDED_FUTURE_PERSON_TO_TA | `boolean` |  | boolean |  | `false` | Whether to convert Person entities to Threat Actor entities. |
| RECORDED_FUTURE_TA_TO_INTRUSION_SET | `boolean` |  | boolean |  | `false` | Whether to map Threat Actor entities to Intrusion Set instead of Threat Actor. |
| RECORDED_FUTURE_RISK_AS_SCORE | `boolean` |  | boolean |  | `true` | Whether to import risk scores as confidence scores in OpenCTI. |
| RECORDED_FUTURE_RISK_THRESHOLD | `integer` |  | `0 <= x <= 100` |  | `60` | Minimum risk score (0-100) for the indicators (IP address, domain, URL, hash) found in analyst notes. Indicators with a lower risk score, or without any risk score, are not imported. Set to 0 to disable this filtering and import all indicators. Only applies to analyst notes: risk lists use `risk_list_threshold`. |
| RECORDED_FUTURE_ANALYST_NOTES_GUESS_RELATIONSHIPS | `boolean` |  | boolean |  | `false` | Enable or disable the automatic guessing of relationships between entities when processing analyst notes. |
| RECORDED_FUTURE_ANALYST_NOTES_INCLUDE_CONTEXT_ENTITIES | `boolean` |  | boolean |  | `false` | Whether to also import the context entities of analyst notes, i.e. entities referenced in the note's context but not tagged as primary. Disabled by default as they can add a lot of noise and false positives. |
| RECORDED_FUTURE_ANALYST_NOTES_EXTRACT_IOCS_FROM_TEXT | `boolean` |  | boolean |  | `false` | Whether to also extract the IOCs (URLs, IPv4 addresses, domains, hashes) found in the text of analyst notes, when Recorded Future does not tag them as note entities. Disabled by default as the extraction is regex based and can add false positives. The extracted IOCs go through the risk threshold: keep it above 0 to filter the noise (file names, documentation links). |
| RECORDED_FUTURE_PULL_RISK_LIST | `boolean` |  | boolean |  | `false` | Whether to import Recorded Future risk lists. |
| RECORDED_FUTURE_RISKRULES_AS_LABEL | `boolean` |  | boolean |  | `false` | Whether to import risk rules as labels in OpenCTI. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD | `integer` |  | `0 <= x <= 100` |  | `70` | Minimum risk score (0-100) for importing risk list entities. Applies to every risk list without a threshold of its own (`risk_list_threshold_<list>`). Set to 0 to import all entities. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD_IP | `integer` |  | `0 <= x <= 100` |  | `null` | Minimum risk score (0-100) for the IP address risk list. Overrides `risk_list_threshold` for this list when set. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD_DOMAIN | `integer` |  | `0 <= x <= 100` |  | `null` | Minimum risk score (0-100) for the domain risk list. Overrides `risk_list_threshold` for this list when set. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD_URL | `integer` |  | `0 <= x <= 100` |  | `null` | Minimum risk score (0-100) for the URL risk list. Overrides `risk_list_threshold` for this list when set. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD_HASH | `integer` |  | `0 <= x <= 100` |  | `null` | Minimum risk score (0-100) for the hash risk list. Overrides `risk_list_threshold` for this list when set. |
| RECORDED_FUTURE_RISK_LIST_THRESHOLD_VULNERABILITY | `integer` |  | `0 <= x <= 100` |  | `null` | Minimum risk score (0-100) for the vulnerability risk list. Overrides `risk_list_threshold` for this list when set. |
| RECORDED_FUTURE_RISKLIST_RELATED_ENTITIES | `array` |  | Length: `string >= 1` |  | `["Malware", "Hash", "URL", "Threat Actor", "MitreAttackIdentifier"]` | Comma-separated list of entity types to import from risk lists. Available choices: Malware, Hash, URL, Threat Actor, MitreAttackIdentifier. |
| RECORDED_FUTURE_PULL_THREAT_MAPS | `boolean` |  | boolean |  | `false` | Whether to import Threat Actors and Malware from Recorded Future threat maps. |
| RECORDED_FUTURE_THREAT_MAPS_LINKS_SOURCES | `array` |  | Length: `string >= 1` |  | `["insikt"]` | Limits the search based on the source type: technical links, links from Insikt notes or both. Leave an empty string or add 'technical,insikt' to fetch all. Allowed: technical or insikt. |
| ALERT_ENABLE | `boolean` |  | boolean |  | `false` | Whether to enable fetching Recorded Future alerts. |
| ALERT_DEFAULT_OPENCTI_SEVERITY | `string` |  | `low` `medium` `high` `critical` |  | `"low"` | Default severity level for alerts imported into OpenCTI. |
| ALERT_PRIORITY_ALERTS_ONLY | `boolean` |  | boolean |  | `false` | Whether to import only high-priority alerts. |
| PLAYBOOK_ALERT_ENABLE | `boolean` |  | boolean |  | `false` | Whether to enable fetching Recorded Future playbook alerts. |
| PLAYBOOK_ALERT_CATEGORIES | `array` |  | Length: `string >= 1` |  | `["domain_abuse", "identity_novel_exposures", "code_repo_leakage"]` | Comma-separated list of Playbook Alert categories to import. Leave blank to fetch all categories available to your licence.Supported values: 'domain_abuse', 'identity_novel_exposures', 'code_repo_leakage'. |
| PLAYBOOK_ALERT_SEVERITY_THRESHOLD_DOMAIN_ABUSE | `string` |  | `Informational` `Moderate` `High` |  | `"Informational"` | Minimum severity threshold for domain abuse playbook alerts. |
| PLAYBOOK_ALERT_SEVERITY_THRESHOLD_IDENTITY_NOVEL_EXPOSURES | `string` |  | `Informational` `Moderate` `High` |  | `"Informational"` | Minimum severity threshold for identity novel exposures playbook alerts. |
| PLAYBOOK_ALERT_SEVERITY_THRESHOLD_CODE_REPO_LEAKAGE | `string` |  | `Informational` `Moderate` `High` |  | `"Informational"` | Minimum severity threshold for code repository leakage playbook alerts. |
| PLAYBOOK_ALERT_SEVERITY_THRESHOLD_CYBER_VULNERABILITY | `string` |  | `Informational` `Moderate` `High` |  | `"Informational"` | Minimum severity threshold for cyber vulnerabilities playbook alerts. |
| PLAYBOOK_ALERT_DEBUG | `boolean` |  | boolean |  | `false` | Whether to enable debug logging for playbook alerts. |
| RECORDED_FUTURE_LAST_PUBLISHED_NOTES | `integer` |  | `0 < x ` | ⛔️ | `24` | Deprecated, ignored: analyst notes are now fetched from the most recent published date already imported. |
