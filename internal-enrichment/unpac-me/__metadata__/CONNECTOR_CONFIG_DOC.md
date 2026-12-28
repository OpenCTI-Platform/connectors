# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| UNPAC_ME_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | UnpacMe API key (see https://www.unpac.me/account). |
| CONNECTOR_NAME | `string` |  | string |  | `"UnpacMe"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Artifact"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| UNPAC_ME_USER_AGENT | `string` |  | string |  | `"UnpacMe OpenCTI Connector v1.0.0"` | User agent sent to the UnpacMe API. |
| UNPAC_ME_PRIVATE | `boolean` |  | boolean |  | `false` | Mark the submitted samples as private (only available to PRO users). |
| UNPAC_ME_LESS_NOISE | `boolean` |  | boolean |  | `false` | Only upload the unpacked samples that matched a malware family. |
| UNPAC_ME_FAMILY_COLOR | `string` |  | string |  | `"#0059f7"` | Color of the labels created for the malware families. |
| UNPAC_ME_TAG_COLOR | `string` |  | string |  | `"#54483b"` | Color of all the other labels (e.g. 'extracted'). |
| UNPAC_ME_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
