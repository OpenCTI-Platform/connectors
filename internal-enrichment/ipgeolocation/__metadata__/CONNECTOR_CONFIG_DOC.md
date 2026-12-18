# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| IPGEOLOCATION_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | IPGeolocation.io API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"IPGeolocation.io"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "IPv6-Addr"]` | The observable types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Enrich new observables automatically. Every lookup spends API credits, so this is off by default. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber+strict"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| IPGEOLOCATION_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"https://api.ipgeolocation.io"` | IPGeolocation.io API base URL. |
| IPGEOLOCATION_TIMEOUT | `integer` |  | `1 <= x ` |  | `30` | HTTP request timeout in seconds. |
| IPGEOLOCATION_INCLUDE_SECURITY | `boolean` |  | boolean |  | `true` | Request the security module: threat score and VPN, proxy, Tor, relay, bot, spam and attacker flags (paid plans, 2 extra credits). |
| IPGEOLOCATION_INCLUDE_ABUSE | `boolean` |  | boolean |  | `true` | Request the abuse contact module (paid plans, 1 extra credit). |
| IPGEOLOCATION_INCLUDE_HOSTNAME | `boolean` |  | boolean |  | `true` | Request the hostname of the IP address (paid plans, no extra credit). |
| IPGEOLOCATION_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"clear"` | TLP marking applied to the objects the connector creates. |
| IPGEOLOCATION_CREATE_LABELS | `boolean` |  | boolean |  | `true` | Add labels to the observable, such as `vpn`, `tor` or `risk:high`. |
| IPGEOLOCATION_CREATE_RELATIONSHIPS | `boolean` |  | boolean |  | `true` | Link the observable to its country, city, autonomous system and organizations. |
| IPGEOLOCATION_CREATE_INDICATOR | `boolean` |  | boolean |  | `false` | Create a STIX indicator when the risk score reaches `indicator_threshold`. Off by default: indicators often feed detection tools. |
| IPGEOLOCATION_INDICATOR_THRESHOLD | `integer` |  | `0 <= x <= 100` |  | `50` | Risk score (0-100) from which an indicator is created. |
| IPGEOLOCATION_CREATE_NOTE | `boolean` |  | boolean |  | `true` | Attach a note with the full enrichment report to the observable. |
| IPGEOLOCATION_MAX_TLP_LEVEL | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
