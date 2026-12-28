# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description | Examples |
| -------- | ---- | -------- | --------------- | ------- | ----------- | -------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |  |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |  |
| METRAS_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Metras API key (X-API-KEY header). | ```ChangeMe``` |
| CONNECTOR_NAME | `string` |  | string | `"Metras-Feed"` | The name of the connector. | ```Metras-Feed``` |
| CONNECTOR_SCOPE | `array` |  | string | `["Metras"]` | The scope of the connector. | ```Metras``` |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |  |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1H"` | ISO-8601 duration (e.g. 'PT1H') representing the period between two runs. | ```PT1H``` |
| METRAS_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.metras.sa/api"` | Base URL of the Metras API. | ```https://api.metras.sa/api``` |
| METRAS_VERIFY_SSL | `boolean` |  | boolean | `true` | Verify TLS certificates. | ```True``` |
| METRAS_IMPORT_ALERTS | `boolean` |  | boolean | `true` | Import EDR alerts. | ```True``` |
| METRAS_IMPORT_BINARIES | `boolean` |  | boolean | `true` | Import binaries as StixFile. | ```True``` |
| METRAS_IMPORT_ENDPOINTS | `boolean` |  | boolean | `true` | Import endpoints as System identities. | ```True``` |
| METRAS_BINARY_MALICIOUS_ONLY | `boolean` |  | boolean | `true` | Only import banned/unsigned binaries (reduces noise). | ```True``` |
| METRAS_PAGE_SIZE | `integer` |  | `1 <= x <= 500` | `50` | Records per page. | ```50``` |
| METRAS_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber"` | TLP marking applied to imported objects. | ```amber``` |
