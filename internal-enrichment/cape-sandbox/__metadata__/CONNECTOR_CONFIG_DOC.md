# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CAPE_SANDBOX_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Base URL of the CAPEv2 API (e.g. `https://cape.example.com/apiv2`). |
| CONNECTOR_NAME | `string` |  | string |  | `"CAPEv2 Sandbox"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["StixFile", "Artifact"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` |  | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean |  | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` |  | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| CAPE_SANDBOX_TOKEN | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `null` | API token used to authenticate to CAPEv2 (only if token authentication is enabled on CAPEv2). |
| CAPE_SANDBOX_ROUTE | `string` |  | string |  | `"tor"` | Network routing for the analysis (e.g. `none`, `internet`, `tor`, `vpn0`). |
| CAPE_SANDBOX_TIMEOUT | `integer` |  | `0 < x ` |  | `300` | Maximum amount of seconds to run the analysis for. |
| CAPE_SANDBOX_ENFORCE_TIMEOUT | `boolean` |  | boolean |  | `false` | Enforce the analysis to run for the full timeout period. |
| CAPE_SANDBOX_PRIORITY | `integer` |  | `1 <= x <= 3` |  | `1` | Priority of the submitted samples, from 1 to 3 (3 is the highest). |
| CAPE_SANDBOX_TRY_EXTRACT | `boolean` |  | boolean |  | `false` | Try to extract configs statically, without a VM, before the dynamic analysis. |
| CAPE_SANDBOX_OPTIONS | `string` |  | string |  | `"procmemdump=1,import_reconstruction=1,fake-rdtsc=1"` | Comma-separated options passed to the analysis package. |
| CAPE_SANDBOX_LESS_NOISE | `boolean` |  | boolean |  | `true` | Only upload the Artifacts associated with YARA rule matches. |
| CAPE_SANDBOX_COOLDOWN_TIME | `integer` |  | `0 <= x ` |  | `20` | Amount of seconds to wait between retries of the CAPEv2 API. |
| CAPE_SANDBOX_MAX_RETRIES | `integer` |  | `0 < x ` |  | `10` | Maximum number of retries of the CAPEv2 API before failing. |
| CAPE_SANDBOX_MAX_TLP | `string` |  | string | ⛔️ | `null` | Use CONNECTOR_MAX_TLP instead. |
