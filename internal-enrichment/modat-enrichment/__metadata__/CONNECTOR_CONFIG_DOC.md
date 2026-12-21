# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| MODAT_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Modat API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"Modat Enrichment"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["ipv4-addr"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| MODAT_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"https://api.magnify.modat.io"` | Modat API base URL. |
| MODAT_DEFAULT_SCORE | `integer` |  | integer |  | `50` | Score to apply on the enriched observable. |
| MODAT_CREATE_NOTE | `boolean` |  | boolean |  | `true` | Create a note with raw Modat response summary. |
| MODAT_INCLUDE_CVES | `boolean` |  | boolean |  | `false` | Include CVE data from Modat (top-level and per-service) in the summary note and create STIX Vulnerability objects. Disabled by default because Modat-reported CVEs are not validated. |
| MODAT_MAX_SERVICES_IN_SUMMARY | `integer` |  | integer |  | `25` | Maximum number of services rendered in the summary note. |
| MODAT_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
