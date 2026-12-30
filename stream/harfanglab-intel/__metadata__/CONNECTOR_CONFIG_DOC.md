# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to connect to. |
| HARFANGLAB_INTEL_URL | `string` | ✅ | string |  | The base URL of the HarfangLab instance the rules are pushed to (for example `https://harfanglab.example.com`). |
| HARFANGLAB_INTEL_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The HarfangLab API token used to authenticate against the instance. It must be allowed to read and write threat intelligence sources and rules. |
| HARFANGLAB_INTEL_SOURCE_LIST_NAME | `string` | ✅ | string |  | The name of the HarfangLab source list the rules are stored in. The list is looked up by exact name and created when it does not exist (for example `from_OpenCTI`). |
| HARFANGLAB_INTEL_RULE_MATURITY | `string` | ✅ | `stable` `testing` |  | The status given to the rules created in HarfangLab. Accepted values are `stable` and `testing`. |
| CONNECTOR_NAME | `string` |  | string | `"HarfangLab Intel"` | The name of the connector, as displayed in OpenCTI. |
| CONNECTOR_SCOPE | `array` |  | string | `["harfanglab"]` | The scope of the connector, as a comma-separated list of labels (for example `harfanglab`). |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Where the connector starts reading the live stream on its first run (no existing state). When `true`, it sends the current matching data from the OpenCTI database (up to `live_stream_recover_iso_date` if set) as an initial snapshot, then live events. When `false`, there is no database snapshot: without `live_stream_start_timestamp` it reads from the oldest event still kept in the platform stream (limited by the platform's `redis:trimming` setting, about one month by default), so older data that did not change since is never sent. Set `live_stream_start_timestamp` (epoch in milliseconds) to start from a point in time. |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| HARFANGLAB_INTEL_SSL_VERIFY | `boolean` |  | boolean | `true` | Whether to verify the SSL certificate of the HarfangLab instance. Set to `false` only for instances with a self-signed certificate. |
| HARFANGLAB_INTEL_REMOVE_INDICATOR | `boolean` |  | boolean | `false` | How to handle an indicator deleted in OpenCTI. When `true`, its rule is permanently deleted from HarfangLab. When `false`, the rule is only disabled and stays in HarfangLab. |
