# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| ASSEMBLYLINE_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Base URL of the AssemblyLine 4 instance. |
| ASSEMBLYLINE_USER | `string` | ✅ | string |  |  | AssemblyLine user name owning the API key. |
| ASSEMBLYLINE_APIKEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | AssemblyLine API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"AssemblyLine"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Artifact", "StixFile"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| ASSEMBLYLINE_VERIFY_SSL | `boolean` |  | boolean |  | `true` | Verify the AssemblyLine TLS certificate (set to false for self-signed certificates). |
| ASSEMBLYLINE_SUBMISSION_PROFILE | `string` |  | `static` `dynamic` `static_with_dynamic` |  | `"static_with_dynamic"` | AssemblyLine submission profile used for every submission. |
| ASSEMBLYLINE_CLASSIFICATION | `string` |  | string |  | `"TLP:C"` | AssemblyLine classification marker attached to every submission. |
| ASSEMBLYLINE_TIMEOUT | `integer` |  | `1 <= x ` |  | `600` | Maximum wait time for an AssemblyLine analysis, in seconds. |
| ASSEMBLYLINE_FORCE_RESUBMIT | `boolean` |  | boolean |  | `false` | Force a new analysis even if the file was already analyzed. |
| ASSEMBLYLINE_MAX_FILE_SIZE_MB | `number` |  | `0 <= x ` |  | `1` | Skip files larger than this size, in MB. |
| ASSEMBLYLINE_INCLUDE_SUSPICIOUS | `boolean` |  | boolean |  | `false` | Include suspicious IOCs (not only malicious ones). |
| ASSEMBLYLINE_CREATE_ATTACK_PATTERNS | `boolean` |  | boolean |  | `true` | Create MITRE ATT&CK Attack Patterns observed during the analysis. |
| ASSEMBLYLINE_CREATE_MALWARE_ANALYSIS | `boolean` |  | boolean |  | `true` | Create a Malware-Analysis SDO for each analysis. |
| ASSEMBLYLINE_CREATE_OBSERVABLES | `boolean` |  | boolean |  | `true` | Create observables from the extracted indicators. |
| ASSEMBLYLINE_SEQUENTIAL_MODE | `boolean` |  | boolean |  | `true` | Wait for AssemblyLine to be idle before submitting (bounded by `ASSEMBLYLINE_TIMEOUT`). |
| ASSEMBLYLINE_POLL_INTERVAL | `integer` |  | `1 <= x ` |  | `30` | Seconds between checks when AssemblyLine is busy (sequential mode). |
| ASSEMBLYLINE_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
