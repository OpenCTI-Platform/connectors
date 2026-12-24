# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CAPE_API_URL | `string` | ✅ | string |  |  | The CAPE API endpoint, an http(s) URL (e.g. `https://cape.example.com/apiv2/`). |
| CAPE_BASE_URL | `string` | ✅ | string |  |  | The CAPE web interface URL, an http(s) URL (e.g. `https://cape.example.com/`). |
| CONNECTOR_NAME | `string` |  | string |  | `"CAPE"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["cape"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"PT30M"` | The period of time to await between two runs of the connector, as an ISO-8601 duration (e.g. `PT30M`). It must be at least one second: a zero period is rejected. |
| CAPE_CREATE_INDICATORS | `boolean` |  | boolean |  | `false` | Create indicators from the observables. |
| CAPE_ENABLE_NETWORK_TRAFFIC | `boolean` |  | boolean |  | `false` | Create network traffic observables (very verbose). |
| CAPE_ENABLE_REGISTRY_KEYS | `boolean` |  | boolean |  | `false` | Create registry key observables (very verbose). |
| CAPE_START_TASK_ID | `integer` |  | integer |  | `0` | The first CAPE task ID to synchronize from. |
| CAPE_REPORT_SCORE | `integer` |  | `0 <= x <= 10` |  | `0` | The minimum CAPE malscore required to create a report. A report is created when the integer part of the task malscore is greater than or equal to this value. Accepted values range from 0 to 10, the CAPE malscore scale. The default of 0 creates a report for every task. |
| CAPE_VERIFY_SSL | `boolean` |  | boolean |  | `true` | Require SSL/TLS verification for the CAPE API connections. |
| CAPE_INTERVAL | `integer` |  | integer | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. |
| VERIFY_SSL | `boolean` |  | boolean | ⛔️ | `null` | Use CAPE_VERIFY_SSL instead. |
