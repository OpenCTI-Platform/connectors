# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to connect to. |
| ELASTIC_SECURITY_URL | `string` | ✅ | string |  | Elasticsearch URL, for example `https://host:9200`. |
| ELASTIC_SECURITY_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Elasticsearch API key (Base64 encoded id:api_key). |
| CONNECTOR_NAME | `string` |  | string | `"Elastic Security Intel"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["elastic-security-intel"]` | Not used by this stream connector: the filters of the live stream decide which data is sent to Elastic. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `true` | Whether to listen for delete events on the live stream. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `true` | Whether to replay historical events from the database on first start (recover/backfill). Enabled by default: on its first run the connector replays all existing data (up to 'live_stream_recover_iso_date' if set) before switching to live events. Set to false to only process new events from now on. Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| ELASTIC_SECURITY_CLIENT_CERT | `string` |  | string | `null` | Path to the client certificate file (PEM format). |
| ELASTIC_SECURITY_CLIENT_KEY | `string` |  | string | `null` | Path to the client key file (PEM format). |
| ELASTIC_SECURITY_CA_CERT | `string` |  | string | `null` | Path to the CA certificate file used to verify SSL certificates. |
| ELASTIC_SECURITY_VERIFY_SSL | `boolean` |  | boolean | `true` | Whether to verify SSL certificates. |
| ELASTIC_SECURITY_INDEX_NAME | `string` |  | string | `"logs-ti_custom_opencti.indicator"` | Name of the threat intelligence index (custom index with proper mappings). |
| ELASTIC_SECURITY_KIBANA_URL | `string` |  | string | `null` | Kibana URL for SIEM rules. Auto-detected from the Elasticsearch URL if not set. |
| ELASTIC_SECURITY_OPENCTI_EXTERNAL_URL | `string` |  | string | `null` | Public URL of OpenCTI used for reference links in Elastic documents (not for API calls). Uses the OpenCTI URL if not set. |
| ELASTIC_SECURITY_BATCH_SIZE | `integer` |  | `1 <= x ` | `100` | Number of observables per Elasticsearch bulk request (minimum 1). |
