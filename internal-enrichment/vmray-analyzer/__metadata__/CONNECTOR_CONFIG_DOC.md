# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| VMRAY_ANALYZER_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | VMRay Analyzer API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"VMRay Analyzer"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Artifact"]` | The scope of the connector, only `Artifact` is supported. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the artifacts the connector is allowed to submit. Artifacts marked with a higher TLP are skipped and never sent to VMRay. |
| VMRAY_ANALYZER_SERVER | `string` |  | string |  | `"https://us.cloud.vmray.com"` | VMRay Analyzer server URL (e.g. `https://eu.cloud.vmray.com` or your on-premise server). |
| VMRAY_ANALYZER_SHAREABLE | `boolean` |  | boolean |  | `false` | Whether the submitted samples can be shared with the public / VirusTotal. |
| VMRAY_ANALYZER_REANALYZE | `boolean` |  | boolean |  | `true` | Whether to reanalyze a sample when analyses already exist for it. |
| VMRAY_ANALYZER_DEFAULT_COLOR | `string` |  | string |  | `"#54483b"` | Color of the default `dynamic` label. |
| VMRAY_ANALYZER_CLASSIFICATIONS_COLOR | `string` |  | string |  | `"#54483b"` | Color of the classification labels. |
| VMRAY_ANALYZER_THREAT_NAMES_COLOR | `string` |  | string |  | `"#0059f7"` | Color of the threat name labels. |
| VMRAY_ANALYZER_DEFAULT_TLP | `string` |  | string |  | `"TLP:CLEAR"` | TLP marking applied to the created STIX objects, one of TLP:CLEAR, TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:RED. |
| VMRAY_ANALYZER_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
