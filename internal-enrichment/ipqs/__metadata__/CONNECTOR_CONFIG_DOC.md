# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| IPQS_PRIVATE_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | IPQualityScore API key (used for every IPQS API family). |
| CONNECTOR_NAME | `string` |  | string |  | `"IPQS Fraud and Risk Scoring"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["IPv4-Addr", "Email-Addr", "Phone-Number", "Domain-Name", "Url", "User-Account", "Artifact"]` | The scope of the connector. `User-Account` activates the Darkweb-Leak branch, `Artifact` activates the malware-file-scanner branch. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to IPQS (enforced on every enrichment branch). |
| IPQS_BASE_URL | `string` |  | string |  | `"https://ipqualityscore.com/api/json"` | IPQS API base URL. |
| IPQS_IP_ADD_RELATIONSHIPS | `boolean` |  | boolean |  | `false` | Whether to add ASN relationships when enriching IP addresses. |
| IPQS_DOMAIN_ADD_RELATIONSHIPS | `boolean` |  | boolean |  | `false` | Whether to add IP resolution relationships when enriching domain names and URLs. |
| IPQS_DEFAULT_TLP | `string` |  | string |  | `"TLP:CLEAR"` | TLP marking applied to the STIX objects emitted by the malware-file-scanner and failure-note branches when the observable carries no marking, one of TLP:CLEAR, TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED. |
| IPQS_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
