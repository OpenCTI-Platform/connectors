# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description | Examples |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- | -------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |  |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |  |
| METRAS_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Metras API key (X-API-KEY header). | ```ChangeMe``` |
| CONNECTOR_NAME | `string` |  | string |  | `"Metras-Enrichment"` | The name of the connector. | ```Metras-Enrichment``` |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "StixFile"]` | Entity types this connector enriches. | ```['IPv4-Addr', 'StixFile']``` |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |  |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Automatically enrich entities when they are created. | ```False``` |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber+strict"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |  |
| METRAS_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"https://api.metras.sa/api"` | Base URL of the Metras API. | ```https://api.metras.sa/api``` |
| METRAS_VERIFY_SSL | `boolean` |  | boolean |  | `true` | Verify TLS certificates. | ```True``` |
| METRAS_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |  |
