# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| INTEZER_SANDBOX_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The Intezer Analyze API key (see https://analyze.intezer.com/account-details). |
| CONNECTOR_NAME | `string` |  | string |  | `"IntezerSandbox"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Artifact"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| INTEZER_SANDBOX_FAMILY_COLOR | `string` |  | string |  | `"#0059f7"` | The color of the malware family label. |
| INTEZER_SANDBOX_MALICIOUS_COLOR | `string` |  | string |  | `"#d90e18"` | The color of the `malicious` verdict label. |
| INTEZER_SANDBOX_TRUSTED_COLOR | `string` |  | string |  | `"#06c93a"` | The color of the `trusted` verdict label. |
| INTEZER_SANDBOX_UNKNOWN_COLOR | `string` |  | string |  | `"#ffff00"` | The color of the `unknown` verdict label. |
| INTEZER_SANDBOX_SUSPICIOUS_COLOR | `string` |  | string |  | `"#f79e00"` | The color of the `suspicious` verdict label. |
| INTEZER_SANDBOX_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
