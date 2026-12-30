# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string |  | `"Hygiene"` | Name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "IPv6-Addr", "Artifact", "Domain-Name", "StixFile", "Indicator"]` | The scope defines the set of entity types that the enrichment connector is allowed to process. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `true` | Enables or disables automatic enrichment of observables for OpenCTI. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| HYGIENE_WARNINGLISTS_SLOW_SEARCH | `boolean` |  | boolean |  | `false` | Enable slow search mode for the warning lists. If true, uses the most appropriate search method. Can be slower. Default: exact match. |
| HYGIENE_LABEL_NAME | `string` |  | Length: `string >= 1` |  | `"hygiene"` | Set the label name. |
| HYGIENE_LABEL_COLOR | `string` |  | Length: `string >= 1` |  | `"#fc0341"` | Color to use for the label. |
| HYGIENE_LABEL_PARENT_NAME | `string` |  | Length: `string >= 1` |  | `"hygiene_parent"` | Label name to be used when enriching sub-domains. |
| HYGIENE_LABEL_PARENT_COLOR | `string` |  | Length: `string >= 1` |  | `"#fc0341"` | Color to use for the label when enriching subdomains. |
| HYGIENE_LISTS_INCLUDE | `array` |  | string |  | `[]` | Comma-separated list or JSON array of list names ("name" attribute in pymispwarninglists) to include in search results. If specified, any match not in these lists will be ignored. |
| HYGIENE_LISTS_EXCLUDE | `array` |  | string |  | `[]` | Comma-separated list or JSON array of list names ("name" attribute in pymispwarninglists) to exclude from search results. If specified, any match in these lists will be ignored. Note that an indicator or an array might still be matched if it appears in a list not included here. |
| HYGIENE_ENRICH_SUBDOMAINS | `boolean` |  | boolean |  | `false` | Enable enrichment of sub-domains, This option will add 'hygiene_parent' label and ext refs of the parent domain to the subdomain, if sub-domain is not found but parent is. |
| HYGIENE_MAX_WORKERS | `integer` |  | integer | ⛔️ | `null` | Deprecated and ignored. Messages are processed one at a time, so that their errors are reported in OpenCTI. |
