# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"Diode Import"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["diode-import"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_RUN_AND_TERMINATE | `boolean` |  | boolean | `false` | Run once and exit if `true`. |
| DIODE_IMPORT_GET_FROM_DIRECTORY | `boolean` |  | boolean | `true` | Enable directory consumption mode. |
| DIODE_IMPORT_GET_FROM_DIRECTORY_PATH | `string` |  | string | `null` | Path to the directory containing the exported bundles. Required when directory consumption is enabled. |
| DIODE_IMPORT_GET_FROM_DIRECTORY_RETENTION | `integer` |  | integer | `7` | Days to retain files before deletion (0 = disable). |
| DIODE_IMPORT_GET_FROM_S3 | `boolean` |  | boolean | `false` | Enable S3 consumption mode. |
| DIODE_IMPORT_GET_FROM_S3_BUCKET | `string` |  | string | `null` | S3 bucket name. If empty, uses the OpenCTI bucket. |
| DIODE_IMPORT_GET_FROM_S3_FOLDER | `string` |  | string | `"connectors"` | Folder/prefix in the bucket. Use '/' or '.' for the root. |
| DIODE_IMPORT_GET_FROM_S3_RETENTION | `integer` |  | integer | `7` | Days to retain objects before deletion (0 = disable). |
| DIODE_IMPORT_S3_ENDPOINT | `string` |  | string | `null` | S3 endpoint. If empty, uses the OpenCTI S3 configuration. |
| DIODE_IMPORT_S3_PORT | `integer` |  | integer | `null` | S3 port. If empty, uses the OpenCTI S3 configuration. |
| DIODE_IMPORT_S3_ACCESS_KEY | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | S3 access key. If empty, uses the OpenCTI S3 configuration. |
| DIODE_IMPORT_S3_SECRET_KEY | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | S3 secret key. If empty, uses the OpenCTI S3 configuration. |
| DIODE_IMPORT_S3_USE_SSL | `boolean` |  | boolean | `null` | Use SSL for the S3 connection. If not set, uses the OpenCTI S3 setting. |
| DIODE_IMPORT_S3_BUCKET_REGION | `string` |  | string | `null` | S3 bucket region. If empty, uses the OpenCTI S3 configuration. |
| DIODE_IMPORT_DELETE_AFTER_IMPORT | `boolean` |  | boolean | `true` | Delete files/objects immediately after successful processing. |
| DIODE_IMPORT_APPLICANT_MAPPINGS | `array` |  | string | `[]` | Mapping of source applicant IDs to target applicant IDs, as `source_id:target_id` pairs separated by commas. |
