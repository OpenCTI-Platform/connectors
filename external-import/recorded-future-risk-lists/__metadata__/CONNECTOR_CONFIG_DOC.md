# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| RECORDED_FUTURE_RISK_LISTS_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Recorded Future API token (`X-RFToken`). |
| CONNECTOR_NAME | `string` |  | string | `"Recorded Future Risk Lists"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["indicator", "ipv4-addr", "ipv6-addr", "domain-name", "url", "stixfile", "vulnerability"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT6H"` | Time to wait between two runs of the connector, as an ISO 8601 duration (e.g. `PT6H` for six hours). A risk list whose file did not change since the last run is skipped. |
| RECORDED_FUTURE_RISK_LISTS_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber+strict"` | TLP marking applied to every imported object. |
| RECORDED_FUTURE_RISK_LISTS_RISK_LISTS | `array` |  | `ip` `domain` `url` `hash` `vulnerability` | `["ip", "domain", "url", "hash", "vulnerability"]` | Comma-separated risk lists to import. Available: ip, domain, url, hash, vulnerability. |
| RECORDED_FUTURE_RISK_LISTS_RISK_LIST_THRESHOLD | `integer` |  | `0 <= x <= 100` | `70` | Minimum risk score (0-100) of an imported entry. Leave empty to import every entry. |
| RECORDED_FUTURE_RISK_LISTS_RISKRULES_AS_LABEL | `boolean` |  | boolean | `false` | Add the triggered risk rules as labels. |
| RECORDED_FUTURE_RISK_LISTS_RISKLIST_AS_LABEL | `boolean` |  | boolean | `false` | Add the name of the risk list as a label, for example `risk-list:ip`. |
| RECORDED_FUTURE_RISK_LISTS_RISKLIST_RELATED_ENTITIES | `array` |  | `Malware` `Threat Actor` `MitreAttackIdentifier` `Hash` `URL` | `["Malware", "Threat Actor", "MitreAttackIdentifier"]` | Comma-separated related entity types to import. Available: Malware, Threat Actor, MitreAttackIdentifier. Hash and URL, accepted by the `recorded-future` connector, are ignored. |
