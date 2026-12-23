# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Deprecated | Default | Description |
| -------- | ---- | -------- | --------------- | ---------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | The API token to connect to OpenCTI. |
| CISCO_SMA_API_KEY | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  |  | Your Cisco SMA API key. |
| CONNECTOR_NAME | `string` |  | string |  | `"CISCO-SMA"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string |  | `["Cisco sma"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` |  | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` |  | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | `"P1D"` | The period of time to await between two runs of the connector. |
| CISCO_SMA_URL | `string` |  | string |  | `"https://panacea.threatgrid.eu/api/v3/feeds/"` | Base URL for the Cisco SMA feeds. |
| CISCO_SMA_IOC_SCORE | `integer` |  | `0 <= x <= 100` |  | `50` | The score to be set on Indicators and Observables (0 to 100). |
| CISCO_SMA_MARKING | `string` |  | string |  | `"TLP:AMBER+STRICT"` | TLP marking of the created entities. Available values: `TLP:WHITE`, `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED`. |
| CISCO_SMA_AUTORUN_REGISTRY | `boolean` |  | boolean |  | `false` | Registry entry data derived from querying registry changes known for persistence. |
| CISCO_SMA_BANKING_DNS | `boolean` |  | boolean |  | `false` | Banking Trojan Network Communications. |
| CISCO_SMA_DGA_DNS | `boolean` |  | boolean |  | `false` | DGA Domains with pseudo-randomly generated names. |
| CISCO_SMA_DLL_HIJACKING_DNS | `boolean` |  | boolean |  | `false` | Domains communicated to by samples leveraging DLL Sideloading and/or hijacking techniques. |
| CISCO_SMA_DOC_NET_COM_DNS | `boolean` |  | boolean |  | `false` | Document (PDF, Office) Network Communications. |
| CISCO_SMA_DOWNLOADED_PE_DNS | `boolean` |  | boolean |  | `false` | Samples Downloading Executables Network Communications. |
| CISCO_SMA_DYNAMIC_DNS | `boolean` |  | boolean |  | `false` | Samples Leveraging Dynamic DNS Providers. |
| CISCO_SMA_IRC_DNS | `boolean` |  | boolean |  | `false` | Internet Relay Chat (IRC) Network Communications. |
| CISCO_SMA_MODIFIED_HOSTS_DNS | `boolean` |  | boolean |  | `false` | Modified Windows Hosts File Network Communications. |
| CISCO_SMA_PARKED_DNS | `boolean` |  | boolean |  | `false` | Parked Domains resolving to RFC1918, Localhost and Broadcast Addresses. |
| CISCO_SMA_PUBLIC_IP_CHECK_DNS | `boolean` |  | boolean |  | `false` | Check For Public IP Address Network Communications. |
| CISCO_SMA_RANSOMWARE_DNS | `boolean` |  | boolean |  | `true` | Samples Communicating with Ransomware Servers. |
| CISCO_SMA_RAT_DNS | `boolean` |  | boolean |  | `true` | Remote Access Trojan (RAT) Network Communications. |
| CISCO_SMA_SCHEDULED_TASKS | `boolean` |  | boolean |  | `false` | Scheduled task data observed during sample execution. |
| CISCO_SMA_SINKHOLED_IP_DNS | `boolean` |  | boolean |  | `false` | DNS entries for samples communicating with a known dns sinkhole. |
| CISCO_SMA_STOLEN_CERT_DNS | `boolean` |  | boolean |  | `false` | DNS Entries observed from samples signed with a stolen certificate. |
| CISCO_SMA_INTERVAL | `integer` |  | integer | ⛔️ | `null` | Use CONNECTOR_DURATION_PERIOD instead. |
| CISCO_SMA_MARKING_DEFINITION | `string` |  | string | ⛔️ | `null` | Use CISCO_SMA_MARKING instead. |
