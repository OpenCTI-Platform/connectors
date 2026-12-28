# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"X509 Quantum Readiness"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["X509-Certificate"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `true` | Whether the connector enriches every certificate when it is created. The connector makes no external call, so automatic enrichment costs no quota. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"red"` | The highest TLP of the entities the connector is allowed to enrich. The connector never sends data outside OpenCTI, so every TLP is allowed by default. |
| CONNECTOR_AUTO_UPDATE | `boolean` |  | boolean | `true` | Whether the connector enriches a certificate again when it is updated. A certificate often gets its algorithms after its creation, from another enrichment. |
