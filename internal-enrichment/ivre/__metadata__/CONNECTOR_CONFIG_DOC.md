# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string |  | `"IVRE"` | The name of the connector. It is also used as the name of the Organization representing the IVRE instance in OpenCTI. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["autonomous-system", "domain-name", "ipv4-addr", "ipv6-addr", "mac-addr", "x509-certificate"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| IVRE_DB_URL | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | IVRE database URL (e.g. 'mongodb://host/ivre' or 'http://user:password@host/cgi'). Defaults to the DB setting of the IVRE configuration, if any. |
| IVRE_DB_URL_DATA | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | IVRE data (MaxMind) database URL (e.g. 'maxmind:///usr/share/ivre/geoip'). Defaults to the DB_DATA setting of the IVRE configuration, if any. |
| IVRE_DB_URL_PASSIVE | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | IVRE passive database URL. Defaults to the DB_PASSIVE setting of the IVRE configuration, if any. |
| IVRE_DB_URL_SCANS | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | IVRE scans (Nmap) database URL. Defaults to the DB_NMAP setting of the IVRE configuration, if any. |
| IVRE_USE_DATA | `boolean` |  | boolean |  | `true` | Enrich observables with the IVRE data (MaxMind) database. |
| IVRE_USE_PASSIVE | `boolean` |  | boolean |  | `true` | Enrich observables with the IVRE passive database. |
| IVRE_USE_PASSIVE_AS | `boolean` |  | boolean |  | `true` | Use the IVRE passive database to enrich Autonomous-System observables. |
| IVRE_USE_PASSIVE_DOMAIN | `boolean` |  | boolean |  | `true` | Use the IVRE passive database to enrich Domain-Name observables. |
| IVRE_USE_SCANS | `boolean` |  | boolean |  | `true` | Enrich observables with the IVRE scans (Nmap) database. |
| IVRE_USE_SCANS_AS | `boolean` |  | boolean |  | `false` | Use the IVRE scans database to enrich Autonomous-System observables. |
| IVRE_USE_SCANS_DOMAIN | `boolean` |  | boolean |  | `false` | Use the IVRE scans database to enrich Domain-Name observables. |
| IVRE_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
