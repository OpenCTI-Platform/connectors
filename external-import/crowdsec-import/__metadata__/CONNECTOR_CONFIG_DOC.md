# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CROWDSEC_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The CrowdSec CTI API key. |
| CONNECTOR_NAME | `string` |  | string | `"CrowdSec Import"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["IPv4-Addr", "IPv6-Addr"]` | The scope of the connector, e.g. the types of observables imported. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"P1D"` | The period of time to await between two runs of the connector. |
| CROWDSEC_ENRICHMENT_THRESHOLD_PER_IMPORT | `integer` |  | integer | `2000` | Maximum number of IP addresses to enrich in one import. |
| CROWDSEC_MAX_TLP | `string` |  | string | `"TLP:AMBER"` | Do not send any data to CrowdSec if the TLP of the observable is greater than this. |
| CROWDSEC_TLP_LEVEL | `string` |  | string | `"amber"` | TLP of the created STIX objects (clear, white, green, amber, amber+strict, red). |
| CROWDSEC_CREATE_NOTE | `boolean` |  | boolean | `true` | Enable/disable the creation of a note in the observable for each enrichment. |
| CROWDSEC_CREATE_SIGHTING | `boolean` |  | boolean | `true` | Enable/disable the creation of a sighting of the observable related to the CrowdSec organization. |
| CROWDSEC_VULNERABILITY_CREATE_FROM_CVE | `boolean` |  | boolean | `true` | Create vulnerabilities from CVEs. |
| CROWDSEC_MIN_DELAY_BETWEEN_ENRICHMENTS | `integer` |  | integer | `86400` | Minimum delay (in seconds) between two CrowdSec enrichments. |
| CROWDSEC_LAST_ENRICHMENT_DATE_IN_DESCRIPTION | `boolean` |  | boolean | `true` | Enable/disable saving the last CrowdSec enrichment date in the observable description. |
| CROWDSEC_CREATE_TARGETED_COUNTRIES_SIGHTINGS | `boolean` |  | boolean | `false` | Enable/disable the creation of a sighting of the observable related to a targeted country. |
| CROWDSEC_INDICATOR_CREATE_FROM | `array` |  | string | `["malicious", "suspicious", "known"]` | Reputations to create indicators from (malicious, suspicious, known, safe). |
| CROWDSEC_ATTACK_PATTERN_CREATE_FROM_MITRE | `boolean` |  | boolean | `true` | Create attack patterns from MITRE techniques. |
| CROWDSEC_IMPORT_QUERY_SINCE | `integer` |  | integer | `24` | Range in hours of the fetched CrowdSec data. |
| CROWDSEC_IMPORT_QUERY | `string` |  | string | `"behaviors.label:\"SSH Bruteforce\""` | Lucene query to filter the CrowdSec data to import. |
| CROWDSEC_LABELS_SCENARIO_NAME | `boolean` |  | boolean | `true` | Enable/disable labels based on the CTI scenario name. |
| CROWDSEC_LABELS_SCENARIO_LABEL | `boolean` |  | boolean | `false` | Enable/disable labels based on the CTI scenario label. |
| CROWDSEC_LABELS_SCENARIO_COLOR | `string` |  | string | `"#2E2A14"` | Color of the scenario based labels. |
| CROWDSEC_LABELS_CVE | `boolean` |  | boolean | `true` | Enable/disable labels based on the CTI CVE name. |
| CROWDSEC_LABELS_CVE_COLOR | `string` |  | string | `"#800080"` | Color of the CVE based labels. |
| CROWDSEC_LABELS_BEHAVIOR | `boolean` |  | boolean | `false` | Enable/disable labels based on the CTI behavior. |
| CROWDSEC_LABELS_BEHAVIOR_COLOR | `string` |  | string | `"#808000"` | Color of the behavior based labels. |
| CROWDSEC_LABELS_MITRE | `boolean` |  | boolean | `true` | Enable/disable labels based on the CTI MITRE technique. |
| CROWDSEC_LABELS_MITRE_COLOR | `string` |  | string | `"#000080"` | Color of the MITRE technique based labels. |
| CROWDSEC_LABELS_REPUTATION | `boolean` |  | boolean | `true` | Enable/disable labels based on the CTI reputation. |
| CROWDSEC_LABELS_REPUTATION_MALICIOUS_COLOR | `string` |  | string | `"#FF0000"` | Color of the malicious reputation label. |
| CROWDSEC_LABELS_REPUTATION_SUSPICIOUS_COLOR | `string` |  | string | `"#FFA500"` | Color of the suspicious reputation label. |
| CROWDSEC_LABELS_REPUTATION_SAFE_COLOR | `string` |  | string | `"#00BFFF"` | Color of the safe reputation label. |
| CROWDSEC_LABELS_REPUTATION_KNOWN_COLOR | `string` |  | string | `"#808080"` | Color of the known reputation label. |
