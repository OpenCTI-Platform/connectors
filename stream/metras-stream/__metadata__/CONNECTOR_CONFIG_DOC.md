# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description | Examples |
| -------- | ---- | -------- | --------------- | ------- | ----------- | -------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |  |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |  |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | UUID of the OpenCTI live stream collection to consume (must be created and activated in Data > Data sharing > Live streams). | ```00000000-0000-0000-0000-000000000000``` |
| METRAS_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Metras API key (X-API-KEY header). | ```ChangeMe``` |
| CONNECTOR_NAME | `string` |  | string | `"Metras-Stream"` | The name of the connector. | ```Metras-Stream``` |
| CONNECTOR_SCOPE | `array` |  | string | `["Metras"]` | The scope of the connector. | ```Metras``` |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |  |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |  |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |  |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |  |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Whether to replay historical events from the database on first start (recover/backfill). Enabled by default: on its first run the connector replays all existing data (up to 'live_stream_recover_iso_date' if set) before switching to live events. Set to false to only process new events from now on. Only applied on the connector's first run (no existing state). |  |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |  |
| METRAS_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.metras.sa/api"` | Base URL of the Metras API. | ```https://api.metras.sa/api``` |
| METRAS_VERIFY_SSL | `boolean` |  | boolean | `true` | Verify TLS certificates. | ```True``` |
| METRAS_BLOCKLIST_ACTION | `string` |  | `ALERT` `BLOCK` | `"ALERT"` | Action for pushed blocklists. | ```ALERT``` |
| METRAS_BLOCKLIST_PLATFORM | `string` |  | `windows` `linux` `darwin` | `"windows"` | Default OS platform for blocklists. | ```windows``` |
| METRAS_BLOCKLIST_SEVERITY | `string` |  | `Informational` `Low` `Medium` `High` `Critical` | `"Medium"` | Default severity for blocklists. | ```Medium``` |
