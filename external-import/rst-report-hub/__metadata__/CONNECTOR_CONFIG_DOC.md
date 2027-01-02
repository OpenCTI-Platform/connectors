# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description | Examples |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- | -------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |  |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |  |
| RST_REPORT_HUB_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Your API Key for accessing RST Cloud. |  |
| CONNECTOR_NAME | `string` |  | string |  | `"RST Report Hub"` | The name of the connector. |  |
| CONNECTOR_SCOPE | `array` |  | string |  | `["application/json", "application/pdf"]` | The scope of the connector. |  |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |  |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"PT5M"` | The period of time to await between two runs of the connector. |  |
| RST_REPORT_HUB_BASE_URL | `string` |  | string |  | `"https://api.rstcloud.net/v1"` | RST Cloud API base URL. In some cases, you may want to use a local API endpoint. |  |
| RST_REPORT_HUB_CONNECTION_TIMEOUT | `integer` |  | `0 < x ` |  | `30` | Connection timeout to the API in seconds. |  |
| RST_REPORT_HUB_READ_TIMEOUT | `integer` |  | `0 < x ` |  | `60` | Read timeout of one API request in seconds. |  |
| RST_REPORT_HUB_RETRY_DELAY | `integer` |  | `0 <= x ` |  | `30` | How long to wait in seconds before next attempt to connect to the API. |  |
| RST_REPORT_HUB_RETRY_ATTEMPTS | `integer` |  | `1 <= x ` |  | `5` | How many times to try to get the list of reports, including the first try. |  |
| RST_REPORT_HUB_PROXY | `string` |  | string |  | `null` | Proxy URL for the requests to RST Cloud only. When empty, the standard `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables are used. | ```http://proxy.example.com:8080``` |
| RST_REPORT_HUB_IMPORT_START_DATE | `string` |  | string |  | `""` | Date from which you want to retrieve the reports in the format "%Y%m%d" (for example, 20240527). By default, this start date is calculated as 7 days ago. |  |
| RST_REPORT_HUB_LANGUAGE | `string` |  | string |  | `"eng"` | Language of the RST Report Hub content. Reach out to support@rstcloud.com if you want to update this parameter. |  |
| RST_REPORT_HUB_CREATE_OBSERVABLES | `boolean` |  | boolean |  | `false` | Whether observables are to be created in addition to indicators. |  |
| RST_REPORT_HUB_CREATE_RELATED_TO | `boolean` |  | boolean |  | `true` | Whether `related-to` relationships are to be created or not. |  |
| RST_REPORT_HUB_CREATE_CUSTOM_TTPS | `boolean` |  | boolean |  | `true` | Whether `attack-pattern` objects with custom names (not present in MITRE ATT&CK) are to be created or not. |  |
| RST_REPORT_HUB_REPORT_LABELS_DISABLED | `string` |  | string |  | `""` | Comma-separated list of labels to ignore when creating Report objects. It does not prevent reports from being created. |  |
| RST_REPORT_HUB_SET_DETECTION_FLAG | `boolean` |  | boolean |  | `false` | Whether indicators from reports should be set for detection or not. |  |
| RST_REPORT_HUB_REPORT_FILES | `array` |  | string |  | `["pdf"]` | Versions of the report to attach: `pdf`, `md` (Markdown), or both as `pdf,md`. A missing file is skipped with a log message. |  |
| RST_REPORT_HUB_NO_FILE_TRIGGER_IMPORT | `boolean` |  | boolean |  | `true` | Whether the files attached to imported reports should not trigger file import connectors. Set to false to trigger them. |  |
| RST_REPORT_HUB_FETCH_INTERVAL | `integer` |  | integer | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. |  |
