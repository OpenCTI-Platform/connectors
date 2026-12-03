# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description | Examples |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- | -------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |  |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |  |
| CONNECTOR_SCOPE | `array` | ✅ | string |  |  | The scope of the connector, e.g. 'indicator, vulnerability'. |  |
| RST_THREAT_FEED_APIKEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | RST Cloud Threat Feed API key. | ```ChangeMe``` |
| CONNECTOR_NAME | `string` |  | string |  | `"RST Threat Feed"` | The name of the connector. | ```RST Threat Feed```, ```RST Threat Feed - Domain``` |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |  |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"P1D"` | The period of time to await between two runs of the connector. Prefer ISO-8601 (e.g. PT24H). Legacy RST_THREAT_FEED_INTERVAL (seconds) is still accepted and mapped here. | ```PT24H```, ```PT1H```, ```PT12H``` |
| CONNECTOR_QUEUE_THRESHOLD | `number` |  | `0 < x ` |  | `500.0` | Server capacity: max RabbitMQ queue size (in MB) before the connector pauses ingestion. Surfaced in the OpenCTI UI. | ```500.0``` |
| CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT | `boolean` |  | boolean |  | `false` | Create a dedicated Connectors-group service account for this connector on first start and run subsequent API calls as that user. | ```True```, ```False``` |
| CONNECTOR_AUTO_CREATE_SERVICE_ACCOUNT_CONFIDENCE_LEVEL | `integer` |  | `0 <= x <= 100` |  | `50` | Max confidence level for the auto-created connector service account. | ```50```, ```80``` |
| RST_THREAT_FEED_BASEURL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"https://api.rstcloud.net/v1"` | RST Cloud API base URL. | ```https://api.rstcloud.net/v1``` |
| RST_THREAT_FEED_CONTIMEOUT | `integer` |  | `0 < x ` |  | `30` | HTTP connect timeout in seconds. | ```30``` |
| RST_THREAT_FEED_READTIMEOUT | `integer` |  | `0 < x ` |  | `120` | HTTP read timeout in seconds for feed downloads. | ```120```, ```600``` |
| RST_THREAT_FEED_RETRY | `integer` |  | `0 <= x ` |  | `2` | Per-request HTTP retry count for feed downloads. | ```2``` |
| RST_THREAT_FEED_SSL_VERIFY | `boolean` |  | boolean |  | `true` | Verify TLS certificates for API requests. | ```True```, ```False``` |
| RST_THREAT_FEED_PROXY | `string` |  | string |  | `""` | Optional explicit forward proxy URL for feed downloads. When empty (default), requests honor standard HTTP_PROXY, HTTPS_PROXY, and NO_PROXY environment variables. | ``````, ```http://proxy.example.com:8080``` |
| RST_THREAT_FEED_LATEST | `string` |  | `day` `1h` `4h` `12h` |  | `"day"` | Which feed snapshot window to download. | ```day```, ```1h```, ```4h```, ```12h``` |
| RST_THREAT_FEED_IP | `boolean` |  | boolean |  | `true` | Import the IP indicator feed. | ```True```, ```False``` |
| RST_THREAT_FEED_DOMAIN | `boolean` |  | boolean |  | `true` | Import the Domain indicator feed. | ```True```, ```False``` |
| RST_THREAT_FEED_URL | `boolean` |  | boolean |  | `true` | Import the URL indicator feed. | ```True```, ```False``` |
| RST_THREAT_FEED_HASH | `boolean` |  | boolean |  | `true` | Import the Hash (file) indicator feed. | ```True```, ```False``` |
| RST_THREAT_FEED_MIN_SCORE_IMPORT | `integer` |  | `0 <= x <= 100` |  | `20` | Import only indicators with total score at or above this value. | ```20```, ```40``` |
| RST_THREAT_FEED_MIN_SCORE_DETECTION_IP | `integer` |  | `0 <= x <= 100` |  | `45` | Score threshold for x_opencti_detection on IPv4 indicators. | ```45``` |
| RST_THREAT_FEED_MIN_SCORE_DETECTION_DOMAIN | `integer` |  | `0 <= x <= 100` |  | `45` | Score threshold for x_opencti_detection on Domain indicators. | ```45``` |
| RST_THREAT_FEED_MIN_SCORE_DETECTION_URL | `integer` |  | `0 <= x <= 100` |  | `45` | Score threshold for x_opencti_detection on URL indicators. | ```45``` |
| RST_THREAT_FEED_MIN_SCORE_DETECTION_HASH | `integer` |  | `0 <= x <= 100` |  | `45` | Score threshold for x_opencti_detection on Hash indicators. | ```45``` |
| RST_THREAT_FEED_ONLY_NEW | `boolean` |  | boolean |  | `true` | Skip indicators whose last-seen is older than the collect window. | ```True```, ```False``` |
| RST_THREAT_FEED_ONLY_ATTRIBUTED | `boolean` |  | boolean |  | `false` | Import only indicators attributed to known threats. | ```False```, ```True``` |
| RST_THREAT_FEED_KEEP_NAMED_VULNS | `boolean` |  | boolean |  | `true` | Create named vulnerability objects (e.g. printnightmare). | ```True```, ```False``` |
| RST_THREAT_FEED_CREATE_MITRE_TTPS | `boolean` |  | boolean |  | `false` | Create Attack-Pattern objects for MITRE TTP IDs and relate them to indicators. Can produce a large number of relationships. | ```False```, ```True``` |
| RST_THREAT_FEED_CREATE_CUSTOM_TTPS | `boolean` |  | boolean |  | `true` | Create custom Attack-Pattern objects for named techniques not yet covered by MITRE ATT&CK. | ```True```, ```False``` |
| RST_THREAT_FEED_CREATE_NETWORK_TRAFFIC_PATTERNS | `string` |  | `skip` `add` `replace` |  | `"skip"` | How to model IP indicators that include ports. skip (default): create only the ipv4-addr indicator. add: also create one network-traffic indicator whose pattern ORs every listed port. replace: create only that network-traffic indicator when ports are present; IPs without ports stay ipv4-addr indicators. Network-traffic indicators use the IP detection score threshold. | ```skip```, ```add```, ```replace``` |
| RST_THREAT_FEED_MAX_RETRIES | `integer` |  | `1 <= x ` |  | `3` | Maximum attempts when pushing bundles to OpenCTI. | ```3``` |
| RST_THREAT_FEED_RETRY_DELAY | `integer` |  | `0 <= x ` |  | `10` | Initial retry delay in seconds for OpenCTI push failures. The connector sleeps at least 1 second between retries. | ```10``` |
| RST_THREAT_FEED_RETRY_BACKOFF_MULTIPLIER | `number` |  | `0 < x ` |  | `2.0` | Exponential backoff multiplier for OpenCTI push retries. | ```2.0``` |
| RST_THREAT_FEED_INTERVAL | `integer` |  | `0 < x ` | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. | ```86400```, ```3600``` |
| RST_THREAT_FEED_CREATE_MITRE_TTP | `boolean` |  | boolean | ⛔️ | `null` | Use RST_THREAT_FEED_CREATE_MITRE_TTPS instead. |  |
