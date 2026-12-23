# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| HARFANGLAB_INCIDENTS_URL | `string` | ✅ | string |  | The URL of the HarfangLab instance. |
| HARFANGLAB_INCIDENTS_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The token of the HarfangLab user. |
| HARFANGLAB_INCIDENTS_ALERT_STATUSES | `string` | ✅ | string |  | Comma-separated alert statuses to import. Available: new, investigating, false_positive, closed. |
| HARFANGLAB_INCIDENTS_ALERT_TYPES | `string` | ✅ | string |  | Comma-separated alert types to import. Available: yara, sigma, ioc. |
| CONNECTOR_NAME | `string` |  | string | `"Harfanglab Incidents Connector"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["harfanglab"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT5M"` | The period of time to await between two runs of the connector, in ISO-8601 duration format. |
| HARFANGLAB_INCIDENTS_SSL_VERIFY | `boolean` |  | boolean | `true` | Enable the SSL certificate check. |
| HARFANGLAB_INCIDENTS_IMPORT_THREATS | `boolean` |  | boolean | `false` | If true, threats are imported too (as Case Incidents), otherwise only alerts are imported (as Incidents). |
| HARFANGLAB_INCIDENTS_DEFAULT_MARKING | `string` |  | `TLP:CLEAR` `TLP:GREEN` `TLP:AMBER` `TLP:RED` | `"TLP:CLEAR"` | TLP marking applied to all imported entities. Accepted values: TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:RED. |
| HARFANGLAB_INCIDENTS_DEFAULT_SCORE | `integer` |  | `0 <= x <= 100` | `null` | Default score (0 to 100) of the imported indicators and observables. No score is set when left empty. |
| HARFANGLAB_INCIDENTS_IMPORT_START_DATE | `string` |  | string | `"1970-01-01"` | Date to start the import from (YYYY-MM-DD), used when the connector state has no last imported datetime. |
