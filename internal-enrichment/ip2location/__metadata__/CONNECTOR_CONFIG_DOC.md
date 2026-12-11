# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| IP2LOCATION_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | IP2Location.io API key, sent in the `Authorization` header. A Free plan key works; paid plans return more fields. |
| CONNECTOR_NAME | `string` |  | string | `"IP2Location.io"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["IPv4-Addr", "IPv6-Addr"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Enrich new IP addresses automatically. Every lookup counts against the IP2Location.io plan quota, so this is off by default. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to IP2Location.io. |
| IP2LOCATION_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.ip2location.io/"` | IP2Location.io API base URL. |
| IP2LOCATION_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"clear"` | TLP marking applied to the relationships and the note the connector creates. Shared entities (countries, cities, autonomous systems, organizations) are never marked. |
| IP2LOCATION_CREATE_LABELS | `boolean` |  | boolean | `true` | Add labels to the IP address for the proxy, VPN, Tor, hosting and threat flags returned by the API (the flags returned depend on the plan). |
| IP2LOCATION_CREATE_NOTE | `boolean` |  | boolean | `true` | Attach a note to the IP address with the other details returned by the API (region, time zone, usage type, proxy details, fraud score). |
