# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"attribution-tools"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Incident"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"red"` | The highest TLP of the incidents the connector is allowed to enrich. Incidents marked with a higher TLP are skipped. |
| ATTRIBUTIONTOOLS_MODEL_TRAINING_CRON_UTC | `string` |  | string | `"0 0 * * *"` | Schedule of the automatic model retraining, in cron format (UTC). |
| ATTRIBUTIONTOOLS_N_TRAINING_QUERY_THREADS | `integer` |  | `0 < x ` | `4` | Number of threads used to fetch data from the platform in parallel for training. |
| ATTRIBUTIONTOOLS_DEFAULT_RELATION_CONFIDENCE | `integer` |  | `0 <= x <= 100` | `50` | Confidence (0-100) of the automatically created relationships. |
| ATTRIBUTIONTOOLS_AUTOMATIC_RELATION_CREATION | `boolean` |  | boolean | `false` | Whether to automatically create `attributed-to` relationships. |
| ATTRIBUTIONTOOLS_RELATION_CREATION_PROBABILITY_TRESHOLD | `number` |  | `0.0 <= x <= 1.0` | `0.95` | Minimum prediction probability (0.0-1.0) required for the automatic relationship creation. |
| ATTRIBUTIONTOOLS_CREATOR_ORG_IDENTITY_ID | `string` |  | [`^identity--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`](https://regex101.com/?regex=%5Eidentity--%5B0-9a-fA-F%5D%7B8%7D-%5B0-9a-fA-F%5D%7B4%7D-%5B0-9a-fA-F%5D%7B4%7D-%5B0-9a-fA-F%5D%7B4%7D-%5B0-9a-fA-F%5D%7B12%7D%24) | `"identity--b0963901-cb74-56b2-9add-92c6d1a10332"` | STIX id of the identity set as the creator of the generated notes and relationships. |
