# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_LIVE_STREAM_ID | `string` | ✅ | string |  | The ID of the live stream to listen to (Data sharing > Live streams). A stream filtered on Incident and Case-Incident created by ThreatMon keeps the traffic low; `live` listens to the global stream. |
| THREATMON_WRITEBACK_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The ThreatMon External API Key (ThreatMon dashboard, Settings > Integrations > Settings). |
| THREATMON_WRITEBACK_IMPORT_USER_IDS | `string` | ✅ | string |  | The ID of the OpenCTI user the ThreatMon import connector runs as (comma-separated if several). Only Incidents and Cases created by this user are written back, and changes made by this user are never sent to ThreatMon. |
| CONNECTOR_NAME | `string` |  | string | `"ThreatMon Writeback"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Incident", "Case-Incident"]` | The entity types this connector reacts to. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `STREAM` | `"STREAM"` |  |
| CONNECTOR_LIVE_STREAM_LISTEN_DELETE | `boolean` |  | boolean | `false` | Listen to delete events. Off: deleting an Incident in OpenCTI never changes the ThreatMon alarm. |
| CONNECTOR_LIVE_STREAM_NO_DEPENDENCIES | `boolean` |  | boolean | `true` | Whether to ignore dependencies when processing events from the live stream. |
| CONNECTOR_LIVE_STREAM_START_TIMESTAMP | `integer` |  | integer | `null` | Stream position to start from, as epoch milliseconds (13 digits). Only applied on the connector's first run (no existing state). |
| CONNECTOR_LIVE_STREAM_RECOVER | `boolean` |  | boolean | `false` | Replay the stream history on the first start. Off, so that only new analyst changes are written back. |
| CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE | `string` |  | Format: [`date-time`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | ISO 8601 date up to which historical events are replayed when recover is enabled. Leave empty to replay all existing data. Ignored when recover is disabled. Only applied on the connector's first run (no existing state). |
| THREATMON_WRITEBACK_API_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://external.threatmonit.io/api/threatmon/external"` | The ThreatMon External API base URL (without `/v1`). |
| THREATMON_WRITEBACK_CUSTOMER_NAME | `string` |  | string | `""` | MSSP accounts only: the sub company the alarms belong to (exactly as in the ThreatMon dashboard, case-sensitive). Use the same value as the import connector. |
| THREATMON_WRITEBACK_STATUS_MAPPING | `string` |  | string | `"NEW:Open,OPEN:Open,IN_PROGRESS:In Progress,CLOSED:Resolved,RESOLVED:Resolved,DONE:Resolved,DECLINED:Ignore,REJECTED:Ignore,CANCELED:Ignore,CANCELLED:Ignore,IGNORED:Ignore,FALSE_POSITIVE:False Positive"` | OpenCTI workflow status names and the ThreatMon status each one sets, as `NAME:Status` pairs separated by commas. Names are matched without case, and spaces or dashes count as underscores. ThreatMon accepts Open, In Progress, Ignore, Resolved and False Positive. A workflow status that is not listed is not written back. |
