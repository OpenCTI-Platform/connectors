# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| GOOGLE_DRIVE_PRIVATE_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Private key of the Google service account (the 'private_key' value of the JSON key). In the OpenCTI catalog, paste the JSON value without its surrounding quotes, with its escaped '\n' sequences: they are converted back to line breaks. |
| GOOGLE_DRIVE_CLIENT_EMAIL | `string` | ✅ | Length: `string >= 1` |  |  | Client email of the Google service account. |
| GOOGLE_DRIVE_FOLDER_NAME | `string` | ✅ | Length: `string >= 1` |  |  | Exact name of the Google Drive folder to import files from (not its ID). If several folders share this name, the first one returned by Google Drive is used. |
| GOOGLE_DRIVE_REPORT_AUTHOR | `string` | ✅ | Length: `string >= 1` |  |  | Name of the organization set as author of the reports. |
| CONNECTOR_NAME | `string` |  | string |  | `"Google Drive"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["google-drive"]` | Connector scope, comma-separated. It is informational for this connector, which does not filter on it. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"PT5M"` | Period of time to await between two runs of the connector, as an ISO-8601 duration of at least one second (for example 'PT5M' for 5 minutes). |
| CONNECTOR_RUN_AND_TERMINATE | `boolean` |  | boolean |  | `false` | If `true`, the connector runs a single import pass and then exits. If `false`, it keeps running every `duration_period`. |
| GOOGLE_DRIVE_PROJECT_ID | `string` |  | string |  | `null` | Project ID of the Google service account (optional). |
| GOOGLE_DRIVE_PRIVATE_KEY_ID | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | Private key ID of the Google service account (optional). |
| GOOGLE_DRIVE_CLIENT_ID | `string` |  | string |  | `null` | Client ID of the Google service account (optional). |
| GOOGLE_DRIVE_CLIENT_X509_CERT_URL | `string` |  | string |  | `null` | Client X509 certificate URL of the Google service account (optional). |
| GOOGLE_DRIVE_TYPES | `array` |  | string |  | `["application/pdf", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"]` | MIME types of the files to import, comma-separated. Files of any other type found in the folder are ignored. |
| GOOGLE_DRIVE_REPORT_TYPE | `string` |  | string |  | `"threat-report"` | Report type of the created reports. |
| GOOGLE_DRIVE_REPORT_MARKING | `string` |  | `TLP:CLEAR` `TLP:WHITE` `TLP:GREEN` `TLP:AMBER` `TLP:RED` |  | `"TLP:AMBER"` | TLP marking of the created reports, case-insensitive ('TLP:CLEAR' is mapped to the white marking). |
| GOOGLE_DRIVE_REPORT_LABELS | `array` |  | string |  | `[]` | Labels added to the created reports, comma-separated. |
| GOOGLE_DRIVE_INTERVAL | `integer` |  | integer | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. |
