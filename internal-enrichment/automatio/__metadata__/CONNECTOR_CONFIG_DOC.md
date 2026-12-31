# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| AUTOMATIO_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | Automatio API key, created in Automatio under Integrations > API Keys. It is sent in the `Authorization` header. |
| CONNECTOR_NAME | `string` |  | string | `"Automatio"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["Url", "Domain-Name", "Hostname"]` | The OpenCTI entity types the connector enriches. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Enrich new observables automatically. Every page costs credits of the Automatio account, so this is off by default. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"green"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to Automatio. |
| AUTOMATIO_API_BASE_URL | `string` |  | [`^https://[^?#]+$`](https://regex101.com/?regex=%5Ehttps%3A%2F%2F%5B%5E%3F%23%5D%2B%24) | `"https://automatio.ai/"` | Automatio base URL. It must start with `https://` and have no query string and no fragment. |
| AUTOMATIO_TLP_LEVEL | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"clear"` | TLP marking applied to the note and the screenshot the connector creates. If the enriched observable has a stricter TLP, that one is used instead. Above `clear`, no screenshot is taken. |
| AUTOMATIO_TAKE_SCREENSHOT | `boolean` |  | boolean | `true` | Take a screenshot of the page and attach it to the observable. Automatio also keeps the picture for 30 days at a public address that is hard to guess, so no screenshot is taken when the observable or `AUTOMATIO_TLP_LEVEL` is above TLP:CLEAR. |
| AUTOMATIO_SCREENSHOT_HOSTS | `array` |  | string | `["ue3kcebnzhso5m0y.public.blob.vercel-storage.com"]` | The only hosts a screenshot is downloaded from. Names, with no scheme and no wildcard. The default is the storage of Automatio. |
| AUTOMATIO_MAX_TEXT_LENGTH | `integer` |  | `100 <= x <= 50000` | `5000` | The number of characters of the page text kept in the note. |
