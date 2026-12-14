# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| HOSTIO_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Token for the Host.io or IPinfo API (14 alphanumeric characters). |
| CONNECTOR_NAME | `string` |  | string |  | `"hostio"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "Domain-Name", "IPv6-Addr"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"white"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| HOSTIO_LIMIT | `integer` |  | integer |  | `5` | Limit for returned results, update to match the page limit of your subscription (5 for the Free subscription). |
| HOSTIO_LABELS | `array` |  | string |  | `["hostio"]` | Comma-separated list of labels to add to the created notes. |
| HOSTIO_MARKING_REFS | `string` |  | string |  | `"TLP:WHITE"` | TLP marking applied to the created objects, one of TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:RED. |
| HOSTIO_TLP_MAX | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
