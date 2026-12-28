# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| HC_INTELLAB_API_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The Data API URL shown in HC IntelLab, e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>`. The Data API's format must be STIX 2.1. |
| HC_INTELLAB_EXPORT_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The Data API's auth code (sent in the `X-Export-Key` header). |
| CONNECTOR_NAME | `string` |  | string | `"HC IntelLab"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Threat-Actor", "Intrusion-Set", "Malware", "Tool", "Infrastructure", "Identity", "Attack-Pattern", "Note", "Stix-Cyber-Observable"]` | The scope of the connector e.g., the type of entities the connector imports. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT1H"` | Time to wait between two runs of the connector, as an ISO 8601 duration (e.g. `PT1H` for one hour) |
| HC_INTELLAB_PAGE_SIZE | `integer` |  | `1 <= x <= 500` | `100` | Entities read per request (1 to 500). |
| HC_INTELLAB_FULL_SYNC_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"P7D"` | How often to read every entity again instead of only what changed, as an ISO 8601 duration. It catches anything an incremental sync could miss. |
| HC_INTELLAB_DELETIONS | `string` |  | `ignore` `revoke` `delete` | `"ignore"` | What to do in OpenCTI when an entity is deleted in HC IntelLab: `ignore` (keep it), `revoke` (mark it revoked) or `delete` (delete it). |
| HC_INTELLAB_AUTHOR_NAME | `string` |  | string | `"HC IntelLab"` | Name of the organization set as author of the imported objects. |
| HC_INTELLAB_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber"` | TLP marking applied to the imported objects (not to MITRE ATT&CK objects). |
