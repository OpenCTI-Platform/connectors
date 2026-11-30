# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| MISP_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | MISP instance URL |
| MISP_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | MISP instance API key. |
| CONNECTOR_NAME | `string` |  | string | `"MISP"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["misp"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT5M"` | The period of time to await between two runs of the connector. |
| MISP_SSL_VERIFY | `boolean` |  | boolean | `false` | Whether to check if the SSL certificate is valid when using `HTTPS` protocol or not. |
| MISP_CLIENT_CERT | `string` |  | string | `null` | Filepath to the client certificate to use for MISP API calls. Required if `ssl_verify` is enabled. |
| MISP_REFERENCE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | MISP base URL used for External References |
| MISP_CREATE_REPORTS | `boolean` |  | boolean | `true` | Whether to create reports for each imported MISP event or not. |
| MISP_CREATE_INDICATORS | `boolean` |  | boolean | `true` | Whether to create an indicator for each imported MISP attribute or not. |
| MISP_CREATE_OBSERVABLES | `boolean` |  | boolean | `true` | Whether to create an observable for each imported MISP attribute or not. |
| MISP_CREATE_OBJECT_OBSERVABLES | `boolean` |  | boolean | `false` | Whether to create a text observable for each MISP Event's object or not. |
| MISP_DATETIME_ATTRIBUTE | `string` |  | `date` `timestamp` `publish_timestamp` `sighting_timestamp` | `"timestamp"` | The attribute to use as MISP events date. |
| MISP_DATE_FILTER_FIELD | `string` |  | `date_from` `timestamp` `publish_timestamp` | `"timestamp"` | The attribute to use as filter to query new MISP events by date. |
| MISP_REPORT_DESCRIPTION_ATTRIBUTE_FILTERS | `string` |  | string | `""` | Filter to use to find the attribute that will be used for report description (example: 'type=comment,category=Internal reference') |
| MISP_CREATE_TAGS_AS_LABELS | `boolean` |  | boolean | `true` | Whether to create labels from MISP tags or not. |
| MISP_GUESS_THREATS_FROM_TAGS | `boolean` |  | boolean | `false` | Whether to **guess** and create Threats from MISP tags or not. |
| MISP_AUTHOR_FROM_TAGS | `boolean` |  | boolean | `false` | Whether to create Authors from MISP tags or not. |
| MISP_MARKINGS_FROM_TAGS | `boolean` |  | boolean | `false` | Whether to create Markings from MISP tags or not. |
| MISP_KEEP_ORIGINAL_TAGS_AS_LABEL | `array` |  | string | `[]` | List of original MISP tags to keep as labels. |
| MISP_ENFORCE_WARNING_LIST | `boolean` |  | boolean | `false` | Whether to enforce the warning list for MISP events or not. |
| MISP_REPORT_TYPE | `string` |  | string | `"misp-event"` | The type of report to create on OpenCTI from MISP events. |
| MISP_IMPORT_FROM_DATE | `string` |  | [`^(?:(?!0000\|0001\|9999)(?:\d{4}-(?:0[13578]\|1[02])-(?:0[1-9]\|[12]\d\|3[01])\|\d{4}-(?:0[469]\|11)-(?:0[1-9]\|[12]\d\|30)\|\d{4}-02-(?:0[1-9]\|1\d\|2[0-8])\|(?:\d\d(?:0[48]\|[2468][048]\|[13579][26])\|(?:[02468][048]\|[13579][26])00)-02-29)(?:[T ](?:[01]\d\|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z\|[+-](?:[01]\d\|2[0-3])(?::?[0-5]\d)?)?)?\|P(?!$)(?:\d{1,3}Y)?(?:\d{1,3}M)?(?:\d{1,3}W)?(?:\d{1,4}D)?(?:T(?=\d)(?:\d{1,4}H)?(?:\d{1,4}M)?(?:\d{1,4}(?:\.\d+)?S)?)?)$`](https://regex101.com/?regex=%5E%28%3F%3A%28%3F%210000%7C0001%7C9999%29%28%3F%3A%5Cd%7B4%7D-%28%3F%3A0%5B13578%5D%7C1%5B02%5D%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C3%5B01%5D%29%7C%5Cd%7B4%7D-%28%3F%3A0%5B469%5D%7C11%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C30%29%7C%5Cd%7B4%7D-02-%28%3F%3A0%5B1-9%5D%7C1%5Cd%7C2%5B0-8%5D%29%7C%28%3F%3A%5Cd%5Cd%28%3F%3A0%5B48%5D%7C%5B2468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%29%7C%28%3F%3A%5B02468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%2900%29-02-29%29%28%3F%3A%5BT+%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%3A%5B0-5%5D%5Cd%28%3F%3A%3A%5B0-5%5D%5Cd%28%3F%3A%5C.%5Cd%2B%29%3F%29%3F%28%3F%3AZ%7C%5B%2B-%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%28%3F%3A%3A%3F%5B0-5%5D%5Cd%29%3F%29%3F%29%3F%7CP%28%3F%21%24%29%28%3F%3A%5Cd%7B1%2C3%7DY%29%3F%28%3F%3A%5Cd%7B1%2C3%7DM%29%3F%28%3F%3A%5Cd%7B1%2C3%7DW%29%3F%28%3F%3A%5Cd%7B1%2C4%7DD%29%3F%28%3F%3AT%28%3F%3D%5Cd%29%28%3F%3A%5Cd%7B1%2C4%7DH%29%3F%28%3F%3A%5Cd%7B1%2C4%7DM%29%3F%28%3F%3A%5Cd%7B1%2C4%7D%28%3F%3A%5C.%5Cd%2B%29%3FS%29%3F%29%3F%29%24) | `null` | The date from which to start importing MISP events (based on events creation date), as an ISO-8601 datetime (e.g. '2025-01-01T00:00:00Z') or duration relative to now (e.g. 'P30D' for 30 days ago). |
| MISP_IMPORT_TAGS | `array` |  | string | `[]` | List of tags to filter MISP events to import, **including** only events with these tags. |
| MISP_IMPORT_TAGS_NOT | `array` |  | string | `[]` | List of tags to filter MISP events to import, **excluding** events with these tags. |
| MISP_IMPORT_CREATOR_ORGS | `array` |  | string | `[]` | List of organization identifiers to filter MISP events to import, **including** only events created by these organizations. |
| MISP_IMPORT_CREATOR_ORGS_NOT | `array` |  | string | `[]` | List of organization identifiers to filter MISP events to import, **excluding** events created by these organizations. |
| MISP_IMPORT_OWNER_ORGS | `array` |  | string | `[]` | List of organization identifiers to filter MISP events to import, **including** only events owned by these organizations. |
| MISP_IMPORT_OWNER_ORGS_NOT | `array` |  | string | `[]` | List of organization identifiers to filter MISP events to import, **excluding** events owned by these organizations. |
| MISP_IMPORT_KEYWORD | `string` |  | string | `null` | Keyword to use as filter to import MISP events. |
| MISP_IMPORT_DISTRIBUTION_LEVELS | `array` |  | string | `[]` | List of distribution levels to filter MISP events to import, **including** only events with these distribution levels. |
| MISP_IMPORT_THREAT_LEVELS | `array` |  | string | `[]` | List of threat levels to filter MISP events to import, **including** only events with these threat levels. |
| MISP_THREAT_LEVEL_SCORE_MAPPING | `string` |  | string | `"1:90;2:60;3:30;4:50"` | Mapping of MISP threat levels (1=High, 2=Medium, 3=Low, 4=Undefined) to OpenCTI scores. Format: '<level>:<score>;<level>:<score>'. Each score must be an integer between 0 and 100; level '4' must be defined and is also used as the fallback score for events with an unrecognized threat level. |
| MISP_IMPORT_ONLY_PUBLISHED | `boolean` |  | boolean | `false` | Whether to only import published MISP events or not. |
| MISP_IMPORT_WITH_ATTACHMENTS | `boolean` |  | boolean | `false` | Whether to import attachment attribute content as a file (works only with PDF). |
| MISP_IMPORT_TO_IDS_NO_SCORE | `integer` |  | integer | `null` | A score value for the indicator/observable if the attribute `to_ids` value is no. |
| MISP_IMPORT_UNSUPPORTED_OBSERVABLES_AS_TEXT | `boolean` |  | boolean | `false` | Whether to import unsupported observable as x_opencti_text or not. |
| MISP_IMPORT_UNSUPPORTED_OBSERVABLES_AS_TEXT_TRANSPARENT | `boolean` |  | boolean | `true` | Whether to import unsupported observable as x_opencti_text or not (just with the value). |
| MISP_PROPAGATE_LABELS | `boolean` |  | boolean | `false` | Whether to apply labels from MISP events to OpenCTI observables on top of MISP Attribute labels or not. |
| MISP_BATCH_COUNT | `integer` |  | integer | `9999` | The max number of items per batch when splitting STIX bundles. |
| MISP_BATCH_SIZE_LIMIT | `string` |  | string | `null` | Max size of batches (in human-readable file size, e.g., '10MB', '500KB', '1.5GB') when splitting STIX bundles. `None` means no limit. |
| MISP_REQUEST_TIMEOUT | `number` |  | number | `300.0` | The timeout for the requests to the MISP API in seconds: how long to wait for the connection and for each part of the response. A page fetch that times out is retried, then the run fails. None means no timeout. |
| MISP_ATTRIBUTE_TIMESTAMP_FILTERING | `boolean` |  | boolean | `false` | When enabled, the connector tracks the last attribute timestamp and only processes attributes that have been created or modified since the previous run. This dramatically reduces processing volume for long-lived MISP events with many attributes. |
| MISP_SEARCH_LIMIT | `integer` |  | integer | `10` | Limit the number of results returned per page request to MISP server. |
