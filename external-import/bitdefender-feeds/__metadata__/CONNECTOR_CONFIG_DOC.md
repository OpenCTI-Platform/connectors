# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| BITDEFENDER_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Bitdefender Threat Intelligence API key. |
| CONNECTOR_NAME | `string` |  | string | `"Bitdefender"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Bitdefender"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1H"` | The time to await between next run. |
| BITDEFENDER_HTTP_TIMEOUT_SECONDS | `integer` |  | integer | `600` | HTTP timeout in seconds for requesting feeds. |
| BITDEFENDER_VERIFY_TLS | `boolean` |  | boolean | `true` | Whether to verify the TLS certificate when downloading the feeds. |
| BITDEFENDER_FEEDS | `array` |  | string | `[]` | Comma-separated list of feeds to download and import. |
| BITDEFENDER_MIN_CONFIDENCE | `integer` |  | `1 <= x <= 99` | `75` | Minimum confidence value for the feed entry to be imported (1-99). |
| BITDEFENDER_MIN_SEVERITY | `integer` |  | `1 <= x <= 99` | `1` | Minimum severity value for the feed entry to be imported (1-99). |
| BITDEFENDER_MAX_LOOKBACK_INTERVAL | `integer` |  | `60 <= x <= 86400` | `86400` | Maximum lookback interval in seconds for feed retrieval (60-86400). |
| BITDEFENDER_EXCLUDE_RELATED_INDICATORS | `boolean` |  | boolean | `false` | Whether to exclude related indicators from import. |
| BITDEFENDER_EXCLUDE_SIMILAR_FILES | `boolean` |  | boolean | `false` | Whether to exclude similar files indicators from import (only for file feed). |
| BITDEFENDER_INCLUDE_SUSPICIOUS | `string` |  | `true` `false` `only` | `"false"` | Whether to import suspicious entries from a file feed (true - yes, false - no, only - only suspicious). |
| BITDEFENDER_INCLUDE_REVOKED | `string` |  | `true` `false` `only` | `"false"` | Whether to import revoked indicators (true - import, false - do not import, only - import only revoked). |
| BITDEFENDER_DETECTION | `boolean` |  | boolean | `false` | Value to pass for x_opencti_detection value. |
| BITDEFENDER_CREATE_MALWARE_OBJECTS | `boolean` |  | boolean | `true` | Create Malware object for each malware indicator (True) or only for malware families (False). |
| BITDEFENDER_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber+strict"` | Default TLP level of the imported entities. |
