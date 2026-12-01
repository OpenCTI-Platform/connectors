# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| ANYRUN_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | ANY.RUN Sandbox API-KEY. See 'Generate API-KEY' section in the README file. |
| CONNECTOR_NAME | `string` |  | string | `"ANY.RUN task"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["StixFile", "Url"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_ENRICHMENT` | `"INTERNAL_ENRICHMENT"` |  |
| CONNECTOR_AUTO | `boolean` |  | boolean | `false` | Whether the connector should run automatically when an entity is created or updated. |
| CONNECTOR_MAX_TLP | `string` |  | `clear` `white` `green` `amber` `amber+strict` `red` | `"amber"` | The highest TLP of the entities the connector is allowed to enrich. Entities marked with a higher TLP are skipped and never sent to the external source. |
| ANYRUN_ENABLE_IOC | `boolean` |  | boolean | `true` | Add found indicators to the OpenCTI Indicators and Observables tab. |
| ANYRUN_OPT_TIMEOUT | `integer` |  | integer | `null` | Select analysis completion time. Size range: 10-660 seconds. |
| ANYRUN_OPT_NETWORK_CONNECT | `boolean` |  | boolean | `true` | Enable network connection. |
| ANYRUN_OPT_NETWORK_FAKENET | `boolean` |  | boolean | `false` | Enable FakeNet feature. |
| ANYRUN_TOR | `boolean` |  | boolean | `false` | Enable TOR using. |
| ANYRUN_GEO | `string` |  | string | `"fastest"` | TOR geolocation option. Example: US, AU. |
| ANYRUN_MITM | `boolean` |  | boolean | `false` | Enable HTTPS MITM Proxy using. |
| ANYRUN_RESIDENTIAL_PROXY | `boolean` |  | boolean | `false` | Residential proxy using. |
| ANYRUN_RESIDENTIAL_PROXY_GEO | `string` |  | string | `"fastest"` | Residential proxy geolocation option. Example: US, AU. |
| ANYRUN_PRIVACY_TYPE | `string` |  | string | `"bylink"` | Privacy settings. Supports: public, bylink, owner, byteam. |
| ANYRUN_OBJ_EXT_EXTENSION | `boolean` |  | boolean | `true` | Automatically change file extension to valid. |
| ANYRUN_ENV_LOCALE | `string` |  | string | `"en-US"` | Operation system's language. Use locale identifier or country name (Ex: 'en-US' or 'Brazil'). Case-insensitive. |
| ANYRUN_OS_TYPE | `string` |  | `windows` `linux` `android` | `"windows"` | Operating system of the analysis environment. Supports: windows, linux, android. |
| ANYRUN_ENV_VERSION | `string` |  | string | `"10"` | Windows only. Version of OS. Supports: 7, 10, 11. |
| ANYRUN_ENV_BITNESS | `integer` |  | integer | `64` | Windows only. Bitness of Operation System. Supports 32, 64. |
| ANYRUN_ENV_TYPE | `string` |  | string | `"complete"` | Windows only. Environment preset type. You can select development env for OS Windows 10 x64. For all other cases, complete env is required. |
| ANYRUN_OBJ_FORCE_ELEVATION | `boolean` |  | boolean | `true` | Windows only. Forces the file to execute with elevated privileges and an elevated token (for PE32, PE32+, PE64 files only). |
| ANYRUN_OBJ_EXT_STARTFOLDER | `string` |  | string | `"temp"` | Windows and Linux only. Start object from. Windows supports: desktop, home, downloads, appdata, temp, windows, root. Linux supports: desktop, home, downloads, temp. |
| ANYRUN_OBJ_EXT_BROWSER | `string` |  | string | `"Google Chrome"` | Windows and Linux only, for the Url analysis. Browser name. Windows supports: Google Chrome, Mozilla Firefox, Internet Explorer, Microsoft Edge. Linux supports: Google Chrome, Mozilla Firefox. |
| ANYRUN_RUN_AS_ROOT | `boolean` |  | boolean | `true` | Linux only. Run file with superuser privileges. |
| ANYRUN_OBJ_EXT_CMD | `string` |  | string | `""` | Windows, Linux and Android only. Optional command-line arguments for the analyzed object. Leave it empty to apply the default behavior. |
