# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| LAMIS_NETWORK_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Lamis Network API key for authentication. |
| CONNECTOR_NAME | `string` |  | string |  | `"Lamis Network IP Intelligence"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "IPv6-Addr"]` | Supported observable entity types. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should automatically enrich incoming observables. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| LAMIS_NETWORK_API_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"https://api.lamisnetwork.com"` | Lamis Network API base URL. |
| LAMIS_NETWORK_TIMEOUT | `integer` |  | `1 <= x ` |  | `10` | HTTP request timeout in seconds. |
| LAMIS_NETWORK_SUSPICIOUS_THRESHOLD | `integer` |  | `0 <= x <= 100` |  | `75` | Fraud score threshold (0-100) above which observable is tagged suspicious. |
| LAMIS_NETWORK_CREATE_INDICATOR | `boolean` |  | boolean |  | `true` | Whether to generate high-risk STIX Indicators. |
| LAMIS_NETWORK_ADD_RELATIONSHIPS | `boolean` |  | boolean |  | `true` | Whether to create belongs-to and located-at STIX relationships. |
| LAMIS_NETWORK_DEFAULT_TLP | `string` |  | `TLP:CLEAR` `TLP:WHITE` `TLP:GREEN` `TLP:AMBER` `TLP:AMBER+STRICT` `TLP:RED` |  | `"TLP:CLEAR"` | Default TLP marking applied when observable carries no explicit marking. |
| LAMIS_NETWORK_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
