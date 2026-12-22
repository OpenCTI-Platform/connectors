# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| BREACHSPIDER_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | BreachSpider API key (https://breachspider.com/developers), sent as a Bearer token. |
| CONNECTOR_NAME | `string` |  | string | `"BreachSpider"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Software"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"green"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to BreachSpider. |
| BREACHSPIDER_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://breachspider.com/"` | BreachSpider API base URL. |
| BREACHSPIDER_INCLUDE_UNCONFIRMED | `boolean` |  | boolean | `false` | Also link CVEs that BreachSpider lists for the product but could not confirm for this exact version (possibly affected, product-wide, needs review). Their relationship says so. |
| BREACHSPIDER_MAX_CVES | `integer` |  | `1 <= x <= 1000` | `250` | The most CVEs read for one software (highest priority first). |
| BREACHSPIDER_CREATE_REVIEW_NOTE | `boolean` |  | boolean | `true` | Add a note to the software when BreachSpider could not resolve it or marks the result as needing review, so an incomplete check is never read as 'no vulnerabilities'. |
