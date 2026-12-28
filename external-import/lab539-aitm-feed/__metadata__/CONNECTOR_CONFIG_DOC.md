# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| AITM_FEED_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Lab539 AiTM Feed API key. |
| CONNECTOR_NAME | `string` |  | string | `"Lab539 AiTM Feed"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["ipv4-addr", "ipv6-addr", "domain-name"]` | The scope of the connector, e.g. 'ipv4-addr,ipv6-addr,domain-name'. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"info"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT15M"` | The period of time to await between two runs of the connector. |
| AITM_FEED_API_BASE_URL | `string` |  | string | `"https://aitm.lab539.io/v1.0"` | Base URL of the Lab539 AiTM Feed API. |
| AITM_FEED_TLP_LEVEL | `string` |  | `white` `green` `amber` `amber+strict` `red` | `"amber"` | TLP marking level applied to all imported objects. |
| AITM_FEED_FIRST_RUN_LOOKBACK_DAYS | `integer` |  | integer | `7` | Number of days of historical data to import on first run. |
