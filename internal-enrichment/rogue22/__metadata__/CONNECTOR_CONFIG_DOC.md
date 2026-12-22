# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| ROGUE22_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Rogue22 API key (create one on https://rogue22.com/account). |
| CONNECTOR_NAME | `string` |  | string | `"Rogue22"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["IPv4-Addr", "IPv6-Addr"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber+strict"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and their address is never sent to Rogue22. Defaults to amber+strict because Rogue22's own data is marked amber+strict: with a lower limit, an address that Rogue22 already enriched (or imported) could not be enriched again. |
| ROGUE22_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.rogue22.net/v1"` | Rogue22 API base URL. |
| ROGUE22_INDICATOR_TTL_HOURS | `integer` |  | `1 <= x <= 720` | `48` | How long, in hours, the indicator created for a listed address is valid (OpenCTI decay rules can shorten or replace it). |
| ROGUE22_CREATE_AUTONOMOUS_SYSTEM | `boolean` |  | boolean | `true` | Create the autonomous system (network operator) of the address, with a `belongs-to` relationship from the address. |
| ROGUE22_CREATE_COUNTRY | `boolean` |  | boolean | `true` | Create the country of the address, with a `located-at` relationship. |
| ROGUE22_CREATE_ATTACK_PATTERN | `boolean` |  | boolean | `true` | Link the indicator to the MITRE ATT&CK technique T1110 (Brute Force) with an `indicates` relationship. |
| ROGUE22_CREATE_NOTE | `boolean` |  | boolean | `true` | Add a note summarising the evidence: attempts, sensors, first and last seen, public lists and regions. |
