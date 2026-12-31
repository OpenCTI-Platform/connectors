# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CONNECTOR_NAME | `string` |  | string | `"NIST NVD Software"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Software"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"green"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| NVD_SOFTWARE_API_BASE_URL | `string` |  | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"https://services.nvd.nist.gov/rest/json"` | The base URL of the NVD API. |
| NVD_SOFTWARE_API_KEY | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | The key of the NVD API. Optional, but strongly recommended: without key, the connector waits 6 seconds between two requests instead of 1. Free, on request at https://nvd.nist.gov/developers/request-an-api-key |
| NVD_SOFTWARE_MODIFIED_WITHIN_DAYS | `integer` |  | `0 <= x <= 120` | `30` | Only import the vulnerabilities published or modified in NVD during the last X days (120 at most, a limit of NVD). Older vulnerabilities are not imported, even for a software that was never enriched. Set 0 to import all the vulnerabilities, which is recommended for the first enrichment. |
| NVD_SOFTWARE_MAX_PRODUCTS | `integer` |  | `0 < x ` | `15` | The maximum number of NVD products to search when the name of the software matches a family of products, such as `Microsoft SharePoint`. |
| NVD_SOFTWARE_MAX_VULNERABILITIES | `integer` |  | `0 < x ` | `2000` | The maximum number of vulnerabilities to import per software. Above it, the known exploited ones are kept first, then the highest CVSS scores. |
| NVD_SOFTWARE_MAX_REFERENCES | `integer` |  | `0 <= x ` | `5` | The maximum number of external references per vulnerability, in addition to the NVD and CISA KEV ones. Only the most useful ones are kept: vendor advisories, then patches, mitigations, exploits and government resources. |
| NVD_SOFTWARE_INCLUDE_UNBOUNDED_MATCHES | `boolean` |  | boolean | `true` | When the version of the software is known, whether to also import the vulnerabilities for which NVD declares all the versions affected. They are often old vulnerabilities whose affected versions were never detailed. |
| NVD_SOFTWARE_CREATE_COURSES_OF_ACTION | `boolean` |  | boolean | `true` | Whether to create a course of action with the action required by CISA, for each known exploited vulnerability. |
| NVD_SOFTWARE_CREATE_NOTE | `boolean` |  | boolean | `false` | Whether to add a note to the software, with a summary of the enrichment. A new note is added each time the result changes. When only the recent vulnerabilities are imported, this is each day of enrichment, as the note gives the dates searched. |
