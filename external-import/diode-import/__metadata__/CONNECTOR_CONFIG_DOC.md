# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"Diode Import"` | Name of the connector, as displayed in the OpenCTI connectors list. |
| CONNECTOR_SCOPE | `array` |  | string | `["diode-import"]` | Comma-separated list of scopes under which the connector is registered in OpenCTI. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_RUN_AND_TERMINATE | `boolean` |  | boolean | `false` | If `true`, the connector runs a single import pass and then exits. If `false`, it keeps polling the configured sources. |
| DIODE_IMPORT_GET_FROM_DIRECTORY | `boolean` |  | boolean | `true` | Enable consumption of bundle files from a local directory. This is enabled by default, but without `get_from_directory_path` nothing is imported from the directory and a warning is logged. |
| DIODE_IMPORT_GET_FROM_DIRECTORY_PATH | `string` |  | string | `null` | Absolute path of the directory containing the exported bundle files (JSON). Only used when `get_from_directory` is `true`. If it is not set, nothing is imported from the directory and a warning is logged. |
| DIODE_IMPORT_GET_FROM_DIRECTORY_RETENTION | `integer` |  | `0 <= x ` | `7` | Number of days to keep files in the directory before they are deleted by the cleanup. `0` disables the retention cleanup. |
| DIODE_IMPORT_GET_FROM_S3 | `boolean` |  | boolean | `false` | Enable consumption of bundle objects from an S3 bucket. The bucket and credentials default to the OpenCTI S3 configuration unless overridden. |
| DIODE_IMPORT_GET_FROM_S3_BUCKET | `string` |  | string | `null` | Name of the S3 bucket to read bundles from. If not set, the bucket of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_GET_FROM_S3_FOLDER | `string` |  | string | `"connectors"` | Folder (key prefix) of the bucket containing the bundles. Use `/` or `.` to read from the bucket root. |
| DIODE_IMPORT_GET_FROM_S3_RETENTION | `integer` |  | `0 <= x ` | `7` | Number of days to keep objects in the S3 folder before they are deleted by the cleanup. `0` disables the retention cleanup. |
| DIODE_IMPORT_S3_ENDPOINT | `string` |  | string | `null` | Hostname of the S3 endpoint, without scheme or port. If not set, the endpoint of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_S3_PORT | `integer` |  | `1 <= x <= 65535` | `null` | TCP port of the S3 endpoint (1-65535). If not set, the port of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_S3_ACCESS_KEY | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | Access key used to authenticate against S3. If not set, the access key of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_S3_SECRET_KEY | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | Secret key used to authenticate against S3. If not set, the secret key of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_S3_USE_SSL | `boolean` |  | boolean | `null` | Use HTTPS for the S3 connection if `true`, HTTP if `false`. If not set, the SSL setting of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_S3_BUCKET_REGION | `string` |  | string | `null` | AWS region of the S3 bucket (for example `us-east-1`). If not set, the region of the OpenCTI S3 configuration is used. |
| DIODE_IMPORT_DELETE_AFTER_IMPORT | `boolean` |  | boolean | `true` | Delete each file or S3 object right after it has been imported successfully. If `false`, processed items are kept until the retention cleanup removes them. |
| DIODE_IMPORT_APPLICANT_MAPPINGS | `array` |  | string | `[]` | Comma-separated `source_id:target_id` pairs mapping the applicant ID found in the bundles to the OpenCTI user ID used as applicant for the import. Malformed entries are ignored with a warning. |
