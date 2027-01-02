# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| RST_THREAT_LIBRARY_APIKEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | RST Cloud Threat Library API key. |
| CONNECTOR_NAME | `string` |  | string | `"RST Threat Library"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["intrusion-set", "malware", "tool", "campaign"]` | The scope of the connector, e.g. the type of entities it imports. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1H"` | Time to wait between two runs of the connector, as an ISO 8601 duration (e.g. `PT1H` for one hour). |
| CONNECTOR_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"clear"` | TLP marking applied to every object imported by this connector. |
| RST_THREAT_LIBRARY_BASEURL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.rstcloud.net/v1"` | RST Cloud API base URL. |
| RST_THREAT_LIBRARY_AUTH_HEADER | `string` |  | string | `"x-api-key"` | Name of the HTTP header used to send the API key. |
| RST_THREAT_LIBRARY_OBJECT_TYPES | `array` |  | string | `["intrusion-sets", "malware", "tools", "campaigns"]` | Threat object types to import. Allowed values: intrusion-sets, malware, tools, campaigns. |
| RST_THREAT_LIBRARY_IMPORT_SINCE | `string` |  | [`^(?:(?!0000\|0001\|9999)(?:\d{4}-(?:0[13578]\|1[02])-(?:0[1-9]\|[12]\d\|3[01])\|\d{4}-(?:0[469]\|11)-(?:0[1-9]\|[12]\d\|30)\|\d{4}-02-(?:0[1-9]\|1\d\|2[0-8])\|(?:\d\d(?:0[48]\|[2468][048]\|[13579][26])\|(?:[02468][048]\|[13579][26])00)-02-29)(?:[T ](?:[01]\d\|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z\|[+-](?:[01]\d\|2[0-3])(?::?[0-5]\d)?)?)?\|P(?!$)(?:\d{1,3}Y)?(?:\d{1,3}M)?(?:\d{1,3}W)?(?:\d{1,4}D)?(?:T(?=\d)(?:\d{1,4}H)?(?:\d{1,4}M)?(?:\d{1,4}(?:\.\d+)?S)?)?)$`](https://regex101.com/?regex=%5E%28%3F%3A%28%3F%210000%7C0001%7C9999%29%28%3F%3A%5Cd%7B4%7D-%28%3F%3A0%5B13578%5D%7C1%5B02%5D%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C3%5B01%5D%29%7C%5Cd%7B4%7D-%28%3F%3A0%5B469%5D%7C11%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C30%29%7C%5Cd%7B4%7D-02-%28%3F%3A0%5B1-9%5D%7C1%5Cd%7C2%5B0-8%5D%29%7C%28%3F%3A%5Cd%5Cd%28%3F%3A0%5B48%5D%7C%5B2468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%29%7C%28%3F%3A%5B02468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%2900%29-02-29%29%28%3F%3A%5BT+%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%3A%5B0-5%5D%5Cd%28%3F%3A%3A%5B0-5%5D%5Cd%28%3F%3A%5C.%5Cd%2B%29%3F%29%3F%28%3F%3AZ%7C%5B%2B-%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%28%3F%3A%3A%3F%5B0-5%5D%5Cd%29%3F%29%3F%29%3F%7CP%28%3F%21%24%29%28%3F%3A%5Cd%7B1%2C3%7DY%29%3F%28%3F%3A%5Cd%7B1%2C3%7DM%29%3F%28%3F%3A%5Cd%7B1%2C3%7DW%29%3F%28%3F%3A%5Cd%7B1%2C4%7DD%29%3F%28%3F%3AT%28%3F%3D%5Cd%29%28%3F%3A%5Cd%7B1%2C4%7DH%29%3F%28%3F%3A%5Cd%7B1%2C4%7DM%29%3F%28%3F%3A%5Cd%7B1%2C4%7D%28%3F%3A%5C.%5Cd%2B%29%3FS%29%3F%29%3F%29%24) | `null` | The start date (ISO 8601 format) for importing data. Can be either absolute e.g., a given date like '2023-01-01T00:00:00Z' or relative e.g., a given period of time like 'P30D' (meaning '30 days ago'). Used on the first run of each object type only; later runs resume from the connector state. By default the whole catalogue is imported, because names can only be compared when all of them are known. |
| RST_THREAT_LIBRARY_PAGE_SIZE | `integer` |  | `0 < x <= 1000` | `20` | Number of objects asked per API request. It is also the maximum size of a bundle. Malware objects have many references, so large pages can be refused by the API. |
| RST_THREAT_LIBRARY_TIMEOUT | `integer` |  | `0 < x ` | `120` | Timeout of one API request, in seconds. |
| RST_THREAT_LIBRARY_RETRY | `integer` |  | `0 <= x ` | `3` | Number of retries of an API request on a temporary error (HTTP 408, 429 and 5xx). |
| RST_THREAT_LIBRARY_SSL_VERIFY | `boolean` |  | boolean | `true` | Verify the TLS certificate of the API. |
| RST_THREAT_LIBRARY_PROXY | `string` |  | string | `null` | Optional HTTP proxy URL used for the API requests. |
| RST_THREAT_LIBRARY_SYNC_LABELS | `array` |  | string | `["RST Threat Library"]` | Labels added to every imported object. |
| RST_THREAT_LIBRARY_MERGE_SPLIT | `boolean` |  | boolean | `false` | Merge duplicates and split wrongly grouped threats when RST Cloud changes its naming. A merge cannot be undone in OpenCTI and can change entities created by other sources. The protections are the max confidence of the connector user and the two `reconcile_*` settings. |
| RST_THREAT_LIBRARY_RECONCILE_EXCLUDE_LABELS | `array` |  | string | `[]` | Entities with one of these labels are never merged or split. |
| RST_THREAT_LIBRARY_RECONCILE_ALLOW_CREATED_BY | `array` |  | string | `[]` | If set, only entities created by one of these authors are merged or split. Values are identity STIX ids (`identity--...`). |
