# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to connect to. |
| WEBHOOK_TYPE | `const` | ✅ | `URL` |  | The type of webhook integration (only `URL` is supported). |
| WEBHOOK_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The destination URL of the webhook POST requests. |
| CONNECTOR_NAME | `string` |  | string | `"OpenCTI Webhook Stream Connector"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["webhook"]` | Not used by this stream connector: the filters of the live stream decide which events are sent. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Where the connector starts reading the live stream on its first run (no existing state). When `true`, it sends the current matching data from the OpenCTI database (up to `live_stream_recover_iso_date` if set) as an initial snapshot, then live events. When `false`, there is no database snapshot: without `live_stream_start_timestamp` it reads from the oldest event still kept in the platform stream (limited by the platform's `redis:trimming` setting, about one month by default), so older data that did not change since is never sent. Set `live_stream_start_timestamp` (epoch in milliseconds) to start from a point in time. |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| CONNECTOR_CONSUMER_COUNT | `integer` |  | `1 <= x ` | `10` | Number of consumer threads that push events to the webhook. |
| WEBHOOK_AUTH_TYPE | `string` |  | `NONE` `TOKEN` | `"NONE"` | The authentication type. `NONE` sends no authentication header; `TOKEN` sends `<header>: <token>` with the configured `header` and `token`. |
| WEBHOOK_HEADER | `string` |  | string | `null` | The name of the header carrying the token (when `auth_type` is `TOKEN`). |
| WEBHOOK_TOKEN | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | The authentication token value (when `auth_type` is `TOKEN`). |
| METRICS_ENABLE | `boolean` |  | boolean | `false` | Whether to enable the Prometheus metrics server. |
| METRICS_ADDR | `string` |  | string | `"0.0.0.0"` | The bind address of the metrics endpoint. |
| METRICS_PORT | `integer` |  | `1 <= x <= 65535` | `9113` | The port of the metrics endpoint. |
