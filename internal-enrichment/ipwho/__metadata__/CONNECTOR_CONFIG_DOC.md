# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| IPWHO_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | IPWho.org API key, sent in the `X-API-Key` header. A Free plan key returns the fields the connector uses. |
| CONNECTOR_NAME | `string` |  | string | `"IPWho.org"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["IPv4-Addr", "IPv6-Addr"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Enrich new IP addresses automatically. Every lookup counts against the IPWho.org plan quota, so this is off by default. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"green"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to IPWho.org. |
| IPWHO_API_BASE_URL | `string` |  | [`^https://[^?#]+$`](https://regex101.com/?regex=%5Ehttps%3A%2F%2F%5B%5E%3F%23%5D%2B%24) | `"https://api.ipwho.org/"` | IPWho.org API base URL. It must start with `https://` and have no query string and no fragment. |
| IPWHO_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"clear"` | TLP marking applied to the relationships and the note the connector creates. If the enriched IP address has a stricter TLP, that one is used instead. Shared entities (countries, cities, autonomous systems, organizations) are never marked. |
| IPWHO_CREATE_NOTE | `boolean` |  | boolean | `true` | Attach a note to the IP address with the details that have no object of their own (region, postal code, coordinates, accuracy radius, ISP, organization). |
