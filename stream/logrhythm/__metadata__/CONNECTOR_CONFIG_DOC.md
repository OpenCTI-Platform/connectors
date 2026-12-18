# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to connect to. |
| LOGRHYTHM_URL | `string` | ✅ | string |  | LogRhythm Admin API URL (e.g. https://LRIP:8501/lr-admin-api). |
| LOGRHYTHM_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | LogRhythm API token used for authentication. |
| LOGRHYTHM_ENTITY | `string` | ✅ | string |  | LogRhythm entity name owning the lists (from the LogRhythm console or the /identities/ API). |
| CONNECTOR_NAME | `string` |  | string | `"Logrhythm"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["logrhythm"]` | Not used by this stream connector. The events to process are selected by the live stream (`CONNECTOR_LIVE_STREAM_ID`). |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Whether to replay historical events from the database on first start (recover/backfill). Enabled by default: on its first run the connector replays all existing data (up to 'live_stream_recover_iso_date' if set) before switching to live events. Set to false to only process new events from now on. Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| CONNECTOR_CONSUMER_COUNT | `integer` |  | `1 <= x ` | `5` | Number of consumer threads used to push data to LogRhythm. |
| LOGRHYTHM_SSL_VERIFY | `boolean` |  | boolean | `false` | Intended to verify the SSL certificate of the LogRhythm API. Currently not applied: list lookup, list creation and item creation requests never verify the certificate, and item deletion requests always do. |
| LOGRHYTHM_LIST_NAME | `string` |  | string | `"prefix"` | Base name of the LogRhythm lists: one list is created per observable type (e.g. `prefix` gives `prefix_Url`). |
| LOGRHYTHM_IGNORE_TYPES | `array` |  | string | `["label", "marking-definition", "identity", "organization"]` | Comma-separated list of STIX `type` values of the stream payload to ignore (e.g. `label`, `marking-definition`, `identity`). Events whose `type` is in this list are skipped. |
| METRICS_ENABLE | `boolean` |  | boolean | `true` | Whether to expose Prometheus metrics. |
| METRICS_PORT | `integer` |  | `1 <= x <= 65535` | `9113` | Port on which metrics should be exposed. |
| METRICS_ADDR | `string` |  | string | `"0.0.0.0"` | IP address on which metrics should be exposed. |
