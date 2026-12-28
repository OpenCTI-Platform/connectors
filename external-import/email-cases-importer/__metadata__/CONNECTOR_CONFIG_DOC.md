# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| EMAIL_CASES_SENDER_ADDRESS | `string` | ✅ | string |  | Sender email address to monitor. |
| EMAIL_CASES_SUBJECT_FILTERS | `string` | ✅ | string |  | JSON array of subject filters. An empty array ("[]") means "accept any subject" (no subject-level filtering). Example: [{"type":"exact","value":"Security Alert"},{"type":"regex","value":"INC-\\d+"}] |
| CONNECTOR_NAME | `string` |  | string | `"Email Cases Importer"` | The name of the connector. |
| CONNECTOR_SCOPE | `array` |  | string | `["email-cases-importer"]` | The scope of the connector. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `EXTERNAL_IMPORT` | `"EXTERNAL_IMPORT"` |  |
| CONNECTOR_DURATION_PERIOD | `string` |  | Format: [`duration`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `"PT5M"` | The period of time to await between two runs of the connector. |
| EMAIL_CASES_PROTOCOL | `string` |  | `imap` `microsoft_graph` `gmail` `ews` | `"imap"` | Email protocol to use. |
| EMAIL_CASES_IMAP_HOST | `string` |  | string | `null` | IMAP server hostname. |
| EMAIL_CASES_IMAP_PORT | `integer` |  | integer | `993` | IMAP server port. |
| EMAIL_CASES_IMAP_USERNAME | `string` |  | string | `null` | IMAP username. |
| EMAIL_CASES_IMAP_PASSWORD | `string` |  | string | `null` | IMAP password. |
| EMAIL_CASES_IMAP_FOLDER | `string` |  | string | `"INBOX"` | IMAP folder to monitor. |
| EMAIL_CASES_IMAP_USE_SSL | `boolean` |  | boolean | `true` | Use SSL/TLS for IMAP. |
| EMAIL_CASES_GRAPH_TENANT_ID | `string` |  | string | `null` | Azure AD tenant ID. |
| EMAIL_CASES_GRAPH_CLIENT_ID | `string` |  | string | `null` | Azure AD client ID. |
| EMAIL_CASES_GRAPH_CLIENT_SECRET | `string` |  | string | `null` | Azure AD client secret. |
| EMAIL_CASES_GRAPH_USER_ID | `string` |  | string | `null` | Mailbox user ID or UPN. |
| EMAIL_CASES_GMAIL_CREDENTIALS_FILE | `string` |  | string | `null` | Path to Google service account credentials JSON. |
| EMAIL_CASES_GMAIL_USER_ID | `string` |  | string | `"me"` | Gmail user ID (default: 'me'). |
| EMAIL_CASES_EWS_SERVER | `string` |  | string | `null` | Exchange server URL. Leave empty to use Autodiscover. |
| EMAIL_CASES_EWS_USERNAME | `string` |  | string | `null` | Exchange username. |
| EMAIL_CASES_EWS_PASSWORD | `string` |  | string | `null` | Exchange password. |
| EMAIL_CASES_EWS_AUTH_TYPE | `string` |  | `NTLM` `OAuth2` | `"NTLM"` | EWS auth type. |
| EMAIL_CASES_THREAD_TRACKING_STRATEGY | `string` |  | `provider_thread_id` `message_headers` `subject_matching` | `"provider_thread_id"` | Thread tracking strategy. |
| EMAIL_CASES_START_DATE | `string` |  | [`^(?:(?!0000\|0001\|9999)(?:\d{4}-(?:0[13578]\|1[02])-(?:0[1-9]\|[12]\d\|3[01])\|\d{4}-(?:0[469]\|11)-(?:0[1-9]\|[12]\d\|30)\|\d{4}-02-(?:0[1-9]\|1\d\|2[0-8])\|(?:\d\d(?:0[48]\|[2468][048]\|[13579][26])\|(?:[02468][048]\|[13579][26])00)-02-29)(?:[T ](?:[01]\d\|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z\|[+-](?:[01]\d\|2[0-3])(?::?[0-5]\d)?)?)?\|P(?!$)(?:\d{1,3}Y)?(?:\d{1,3}M)?(?:\d{1,3}W)?(?:\d{1,4}D)?(?:T(?=\d)(?:\d{1,4}H)?(?:\d{1,4}M)?(?:\d{1,4}(?:\.\d+)?S)?)?)$`](https://regex101.com/?regex=%5E%28%3F%3A%28%3F%210000%7C0001%7C9999%29%28%3F%3A%5Cd%7B4%7D-%28%3F%3A0%5B13578%5D%7C1%5B02%5D%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C3%5B01%5D%29%7C%5Cd%7B4%7D-%28%3F%3A0%5B469%5D%7C11%29-%28%3F%3A0%5B1-9%5D%7C%5B12%5D%5Cd%7C30%29%7C%5Cd%7B4%7D-02-%28%3F%3A0%5B1-9%5D%7C1%5Cd%7C2%5B0-8%5D%29%7C%28%3F%3A%5Cd%5Cd%28%3F%3A0%5B48%5D%7C%5B2468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%29%7C%28%3F%3A%5B02468%5D%5B048%5D%7C%5B13579%5D%5B26%5D%2900%29-02-29%29%28%3F%3A%5BT+%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%3A%5B0-5%5D%5Cd%28%3F%3A%3A%5B0-5%5D%5Cd%28%3F%3A%5C.%5Cd%2B%29%3F%29%3F%28%3F%3AZ%7C%5B%2B-%5D%28%3F%3A%5B01%5D%5Cd%7C2%5B0-3%5D%29%28%3F%3A%3A%3F%5B0-5%5D%5Cd%29%3F%29%3F%29%3F%7CP%28%3F%21%24%29%28%3F%3A%5Cd%7B1%2C3%7DY%29%3F%28%3F%3A%5Cd%7B1%2C3%7DM%29%3F%28%3F%3A%5Cd%7B1%2C3%7DW%29%3F%28%3F%3A%5Cd%7B1%2C4%7DD%29%3F%28%3F%3AT%28%3F%3D%5Cd%29%28%3F%3A%5Cd%7B1%2C4%7DH%29%3F%28%3F%3A%5Cd%7B1%2C4%7DM%29%3F%28%3F%3A%5Cd%7B1%2C4%7D%28%3F%3A%5C.%5Cd%2B%29%3FS%29%3F%29%3F%29%24) | `null` | Optional starting date used ONLY on the first fetch cycle (when no prior state exists), as an ISO-8601 date (e.g. '2026-04-01') or duration relative to now (e.g. 'P30D' for 30 days ago). Later cycles resume from the last run timestamp stored in state. Leave empty to let the email server return the most recent N emails on first run. |
| EMAIL_CASES_PASSWORD_PREFIX | `string` |  | string | `"---BEGIN PASSWORD---"` | Prefix marker for password in email body. |
| EMAIL_CASES_PASSWORD_SUFFIX | `string` |  | string | `"---END PASSWORD---"` | Suffix marker for password in email body. |
| EMAIL_CASES_PASSWORD_STRIP_WHITESPACE | `boolean` |  | boolean | `false` | Strip all spaces, tabs, and newlines from extracted passwords. Useful when HTML rendering or email line wrapping inserts whitespace within the password between the prefix and suffix markers. |
| EMAIL_CASES_DISPLAY_SENDER_NAMES | `boolean` |  | boolean | `true` | Show sender and recipient display names in case content (e.g. 'NCSC UK <contact@ncsc.gov.uk>' instead of just 'contact@ncsc.gov.uk'). |
| EMAIL_CASES_EMAIL_FETCH_TIMEOUT | `integer` |  | integer | `120` | Timeout in seconds for a single email fetch cycle. Prevents the connector from hanging on unresponsive mail servers. |
| EMAIL_CASES_DEFAULT_SEVERITY | `string` |  | `low` `medium` `high` `critical` | `"medium"` | Default severity for created cases. |
| EMAIL_CASES_DEFAULT_PRIORITY | `string` |  | `P1` `P2` `P3` `P4` | `"P3"` | Default priority for created cases. |
| EMAIL_CASES_CASE_PREFIX | `string` |  | string | `null` | Optional prefix for case names. |
| EMAIL_CASES_LABELS | `array` |  | string | `[]` | Comma-separated labels always added to cases (e.g. 'NCSC UK,Email Alert'). |
| EMAIL_CASES_SUBJECT_RULES | `string` |  | string | `"[]"` | JSON array of subject-based rules. Each rule can add labels, set response_types, severity, priority, and apply a case_template. Example: [{"match_type":"contains","value":"Threat Alert","labels":["Threat Alert"],"response_types":["ransomware"],"severity":"critical","priority":"P1","case_template":"My Template"}] |
| EMAIL_CASES_SENDER_RULES | `string` |  | string | `"[]"` | JSON array of sender-based rules. Each rule matches on sender email and can set author, marking, assignees, and participants. Example: [{"sender":"alerts@ncsc.gov.uk","author":"NCSC UK","marking":"TLP:AMBER","assignees":["analyst@company.com"],"participants":["soc-team@company.com"]}] |
| EMAIL_CASES_MAX_EMAILS_PER_CYCLE | `integer` |  | integer | `50` | Maximum emails to process per import cycle. |
| EMAIL_CASES_TLS_VERIFY | `boolean` |  | boolean | `true` | Verify TLS certificates. |
| EMAIL_CASES_MAX_ATTACHMENT_SIZE_MB | `integer` |  | integer | `25` | Maximum attachment size in MB. |
| EMAIL_CASES_ATTACHMENT_STORE_IN_OPENCTI | `boolean` |  | boolean | `true` | Upload attachments as Artifacts to OpenCTI. |
