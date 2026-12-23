# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| FORTINET_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The Fortinet FortiGuard API key (premium subscription required). |
| CONNECTOR_NAME | `string` |  | string |  | `"FORTINET-TI"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Fortinet"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"P1D"` | The period of time to await between two runs of the connector. |
| FORTINET_URL | `string` |  | string |  | `"https://premiumapi.fortinet.com/v1/cti/feed/stix2?cc=all"` | The Fortinet FortiGuard threat feed URL. |
| FORTINET_IOC_SCORE | `integer` |  | `0 <= x <= 100` |  | `50` | The score (0 to 100) set on the imported Indicators and Observables (`x_opencti_score`). |
| FORTINET_MARKING | `string` |  | string |  | `"TLP:AMBER+STRICT"` | The TLP marking applied to imported data: `TLP:CLEAR`, `TLP:WHITE`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT` or `TLP:RED`. |
| FORTINET_MARKING_DEFINITION | `string` |  | string | ⛔️ | `null` | Use FORTINET_MARKING instead. |
| FORTINET_INTERVAL | `integer` |  | integer | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. |
