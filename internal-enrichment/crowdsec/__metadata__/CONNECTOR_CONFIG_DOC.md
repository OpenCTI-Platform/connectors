# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CROWDSEC_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | CrowdSec CTI API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"CrowdSec"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "IPv6-Addr"]` | The scope of the connector (observable types to enrich). |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| CONNECTOR_UPDATE_EXISTING_DATA | `boolean` |  | boolean |  | `false` | Update existing data in database during enrichment. |
| CROWDSEC_API_VERSION | `const` |  | `v2` |  | `"v2"` | CrowdSec CTI API version (only 'v2' is supported). |
| CROWDSEC_LABELS_SCENARIO_NAME | `boolean` |  | boolean |  | `true` | Add scenario names as labels. |
| CROWDSEC_LABELS_SCENARIO_LABEL | `boolean` |  | boolean |  | `true` | Add scenario labels as labels. |
| CROWDSEC_LABELS_SCENARIO_COLOR | `string` |  | string |  | `"#2E2A14"` | Color of scenario labels. |
| CROWDSEC_LABELS_CVE | `boolean` |  | boolean |  | `false` | Add CVE identifiers as labels. |
| CROWDSEC_LABELS_CVE_COLOR | `string` |  | string |  | `"#800080"` | Color of CVE labels. |
| CROWDSEC_LABELS_MITRE | `boolean` |  | boolean |  | `false` | Add MITRE technique identifiers as labels. |
| CROWDSEC_LABELS_MITRE_COLOR | `string` |  | string |  | `"#000080"` | Color of MITRE technique labels. |
| CROWDSEC_LABELS_BEHAVIOR | `boolean` |  | boolean |  | `false` | Add behavior names as labels. |
| CROWDSEC_LABELS_BEHAVIOR_COLOR | `string` |  | string |  | `"#808000"` | Color of behavior labels. |
| CROWDSEC_LABELS_REPUTATION | `boolean` |  | boolean |  | `false` | Add the reputation as label. |
| CROWDSEC_LABELS_REPUTATION_MALICIOUS_COLOR | `string` |  | string |  | `"#FF0000"` | Color of the malicious reputation label. |
| CROWDSEC_LABELS_REPUTATION_SUSPICIOUS_COLOR | `string` |  | string |  | `"#FFA500"` | Color of the suspicious reputation label. |
| CROWDSEC_LABELS_REPUTATION_SAFE_COLOR | `string` |  | string |  | `"#00BFFF"` | Color of the safe reputation label. |
| CROWDSEC_LABELS_REPUTATION_KNOWN_COLOR | `string` |  | string |  | `"#808080"` | Color of the known reputation label. |
| CROWDSEC_INDICATOR_CREATE_FROM | `array` |  | string |  | `[]` | Comma-separated list of reputations to create indicators from (malicious, suspicious, known, safe). |
| CROWDSEC_ATTACK_PATTERN_CREATE_FROM_MITRE | `boolean` |  | boolean |  | `false` | Create attack patterns from MITRE techniques. |
| CROWDSEC_VULNERABILITY_CREATE_FROM_CVE | `boolean` |  | boolean |  | `true` | Create vulnerabilities from CVEs. |
| CROWDSEC_CREATE_NOTE | `boolean` |  | boolean |  | `false` | Create a note in the observable for each enrichment. |
| CROWDSEC_CREATE_SIGHTING | `boolean` |  | boolean |  | `true` | Create a sighting for each enrichment. |
| CROWDSEC_CREATE_TARGETED_COUNTRIES_SIGHTINGS | `boolean` |  | boolean |  | `true` | Create a sighting for each targeted country. |
| CROWDSEC_LAST_ENRICHMENT_DATE_IN_DESCRIPTION | `boolean` |  | boolean |  | `true` | Save the last enrichment date in the observable description. |
| CROWDSEC_MIN_DELAY_BETWEEN_ENRICHMENTS | `integer` |  | `0 <= x ` |  | `300` | Minimum delay between two CrowdSec enrichments of the same observable, in seconds (uses the last enrichment date saved in the description). |
| CROWDSEC_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
