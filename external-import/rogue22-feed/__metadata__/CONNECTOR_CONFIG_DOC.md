# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| ROGUE22_FEED_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Rogue22 API key with realtime data (create one on https://rogue22.com/account). |
| CONNECTOR_NAME | `string` |  | string | `"Rogue22 Feed"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Indicator", "IPv4-Addr", "IPv6-Addr"]` | The scope of the connector: the types of entities it imports. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1H"` | Time to wait between two runs of the connector, as an ISO 8601 duration (e.g. `PT1H` for one hour). |
| ROGUE22_FEED_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.rogue22.net/v1"` | Rogue22 API base URL. |
| ROGUE22_FEED_WINDOW_DAYS | `integer` |  | `1 <= x <= 90` | `1` | How many days back the list looks. |
| ROGUE22_FEED_MIN_ATTEMPTS | `integer` |  | `1 <= x ` | `3` | Minimum login attempts for an address to be imported. |
| ROGUE22_FEED_MIN_SENSORS | `integer` |  | `1 <= x ` | `3` | Minimum number of independent Rogue22 sensors that must have seen the address. 3 or more is a strong sign of a real scanner. |
| ROGUE22_FEED_MIN_CONFIDENCE | `integer` |  | `0 <= x <= 100` | `80` | Minimum Rogue22 confidence (0 to 100) for an address to be imported. 80 or more is high. |
| ROGUE22_FEED_MAX_INDICATORS | `integer` |  | `1 <= x ` | `5000` | Most addresses imported in one run, highest confidence first. A guard against flooding the platform. |
| ROGUE22_FEED_INDICATOR_TTL_HOURS | `integer` |  | `1 <= x <= 720` | `48` | How long, in hours, each indicator is valid (OpenCTI decay rules can shorten or replace it). |
| ROGUE22_FEED_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber+strict"` | TLP marking applied to every object the connector creates. Rogue22 data is for the customer's own organisation, hence amber+strict. |
