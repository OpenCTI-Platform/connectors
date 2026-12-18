# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| LASTINFOSEC_API_KEY_CTI | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The LastInfoSec (Gatewatcher) CTI API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"LastInfoSec Enrichment"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["StixFile", "Domain-Name", "Hostname", "Url"]` | The scope of the connector, e.g. 'StixFile,Domain-Name,Hostname,Url'. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| PROXY_HTTP | `string` |  | string |  | `null` | The proxy to use for HTTP requests to the LastInfoSec API. |
| PROXY_HTTPS | `string` |  | string |  | `null` | The proxy to use for HTTPS requests to the LastInfoSec API. |
| CONFIG_LIS_APIKEY_CTI | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | ⛔️ | `null` | Use LASTINFOSEC_API_KEY_CTI instead. |
