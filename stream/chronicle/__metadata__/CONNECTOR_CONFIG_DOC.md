# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to connect to. |
| CHRONICLE_URL | `string` | ✅ | string |  | The Chronicle API URL (e.g. https://backstory.googleapis.com). |
| CHRONICLE_LIST_NAME | `string` | ✅ | string |  | The name of the Chronicle reference list to populate. |
| CHRONICLE_PROJECT_ID | `string` | ✅ | string |  | The `project_id` from the Google service account JSON. |
| CHRONICLE_PRIVATE_KEY_ID | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The `private_key_id` from the Google service account JSON. |
| CHRONICLE_PRIVATE_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The `private_key` from the Google service account JSON. |
| CHRONICLE_CLIENT_EMAIL | `string` | ✅ | string |  | The `client_email` from the Google service account JSON. |
| CHRONICLE_CLIENT_ID | `string` | ✅ | string |  | The `client_id` from the Google service account JSON. |
| CHRONICLE_AUTH_URI | `string` | ✅ | string |  | The `auth_uri` from the Google service account JSON. |
| CHRONICLE_TOKEN_URI | `string` | ✅ | string |  | The `token_uri` from the Google service account JSON. |
| CHRONICLE_AUTH_PROVIDER_CERT | `string` | ✅ | string |  | The `auth_provider_x509_cert_url` from the Google service account JSON. |
| CHRONICLE_CLIENT_CERT_URL | `string` | ✅ | string |  | The `client_x509_cert_url` from the Google service account JSON. |
| CONNECTOR_NAME | `string` |  | string | `"Chronicle"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["chronicle"]` | Not used by this stream connector. The events to process are selected by the live stream (`CONNECTOR_LIVE_STREAM_ID`). |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Whether to replay historical events from the database on first start (recover/backfill). Enabled by default: on its first run the connector replays all existing data (up to 'live_stream_recover_iso_date' if set) before switching to live events. Set to false to only process new events from now on. Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| CONNECTOR_CONSUMER_COUNT | `integer` |  | `1 <= x ` | `10` | Number of consumer threads used to push data to Chronicle. |
| CHRONICLE_IGNORE_TYPES | `array` |  | string | `["relationship", "marking-definition"]` | Comma-separated list of STIX `type` values of the stream payload to ignore (e.g. `relationship`, `marking-definition`). Events whose `type` is in this list are skipped. |
| METRICS_ENABLE | `boolean` |  | boolean | `false` | Whether to expose Prometheus metrics. |
| METRICS_PORT | `integer` |  | `1 <= x <= 65535` | `9113` | Port on which metrics should be exposed. |
| METRICS_ADDR | `string` |  | string | `"0.0.0.0"` | IP address on which metrics should be exposed. |
