# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"Athar"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Indicator"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"P1D"` | Time to wait between two runs, as an ISO 8601 duration. |
| ATHAR_GIT_REF | `string` |  | Length: `string >= 1` | `"main"` | Branch, tag or commit of Athar-HQ/Athar to import rules from. Set a commit SHA to freeze the rules. |
| ATHAR_CATEGORIES | `array` |  | string | `["c2", "malware-panel", "phishing-kit", "offensive-tool"]` | Rule categories to import, comma-separated. Possible values: c2, offensive-tool, phishing-kit, malware-panel, remote-access, ai-infrastructure, network-appliance, ics, iot, cms, web-server, database. |
| ATHAR_IMPORT_ATTACK_PATTERNS | `boolean` |  | boolean | `true` | Link indicators to the ATT&CK techniques tagged on their rule. |
| ATHAR_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"clear"` | TLP marking applied to every imported object. |
