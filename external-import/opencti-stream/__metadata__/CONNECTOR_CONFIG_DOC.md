# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_SCOPE | `array` | ✅ | string |  | The scope of the connector, e.g. 'indicator, vulnerability'. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The OpenCTI live stream to subscribe to. Use 'live' for the global live stream, 'raw' for the raw stream, or the UUID of a stream collection. |
| CONNECTOR_NAME | `string` |  | string | `"OpenCTI Stream"` | The name of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1M"` | Period between scheduled health checks of the SSE consumer thread. The thread itself runs continuously; this only controls how often the watchdog verifies it is alive and restarts it if it has died. |
| CONNECTOR_LIVE_STREAM_OPENCTI_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | URL of the OpenCTI instance whose live stream to consume. Defaults to `OPENCTI_URL` (the OpenCTI the connector is registered with) when unset. Set this to point at a remote / source OpenCTI different from the one this connector pushes bundles to. |
| CONNECTOR_LIVE_STREAM_OPENCTI_TOKEN | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | API token for the OpenCTI instance whose live stream to consume. Defaults to `OPENCTI_TOKEN` when unset. Required when `live_stream_opencti_url` points to a remote instance with a different auth context. |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `false` | Whether to subscribe to delete events. Disabled by default since this connector only forwards create/update (upsert) events. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `false` | Whether to receive only the event's own object from the stream (without dependent objects). False by default so dependencies are included and forwarded together with each event. |
| STREAM_DEFAULT_APPLICANT_ID | `string` |  | string | `null` | The default applicant ID to use when a stream event does not have an `origin.user_id`. Defaults to `None`, which means the connector will not set an applicant ID in that case. |
| STREAM_INCLUDE_FILES | `boolean` |  | boolean | `false` | Whether to embed the content of the files attached to each object (base64-encoded) in the forwarded bundle, so that the target instance also receives the files. Files are downloaded from the OpenCTI the stream is read from. Disabled by default because it increases the size of every bundle carrying files. |
