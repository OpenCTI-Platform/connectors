# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| WHATOBLOCK_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | whatoblock API key, from your whatoblock profile. Every lookup counts against the daily allowance of the key, also when the answer is `not_seen`. |
| CONNECTOR_NAME | `string` |  | string | `"whatoblock IP Intelligence"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["IPv4-Addr", "IPv6-Addr"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to whatoblock. |
| WHATOBLOCK_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://api.whatoblock.com/"` | whatoblock IP Intelligence API base URL. Only `https` is accepted, except for a local test server on a loopback address. |
| WHATOBLOCK_SUSPICIOUS_INDICATORS | `boolean` |  | boolean | `false` | Also create an indicator for a `suspicious` answer while its `valid_until` lies ahead (`anomalous-activity`, detection off). By default only `malicious` answers become indicators. |
| WHATOBLOCK_UPDATE_EARLIER_RESULTS | `boolean` |  | boolean | `true` | On each enrichment, remove the `whatoblock:` labels the new answer no longer gives, and revoke or reactivate the indicator this connector created, through the OpenCTI API. A bundle cannot remove a label, reactivate a revoked indicator or move its `valid_until`. |
