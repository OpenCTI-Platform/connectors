# Connector Configurations

Below is an exhaustive enumeration of all configurable parameters available, each accompanied by detailed explanations of their purposes, default behaviors, and usage guidelines to help you understand and utilize them effectively.

### Type: `object`

| Property | Type | Required | Possible values | Default | Description |
| -------- | ---- | -------- | --------------- | ------- | ----------- |
| OPENCTI_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The base URL of the OpenCTI instance. |
| OPENCTI_TOKEN | `string` | ✅ | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | The API token to connect to OpenCTI. |
| CROWDSTRIKE_LOGSCALE_HUNT_RETENTION_DAYS | `integer` | ✅ | `0 < x ` |  | How many days of events the platform keeps: the shortest retention of the data searched. A hunt over a longer period is reported as incomplete, never as not seen. |
| CROWDSTRIKE_LOGSCALE_HUNT_BASE_URL | `string` | ✅ | Format: [`uri`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) |  | URL of the CrowdStrike API of your cloud, e.g. https://api.us-2.crowdstrike.com, or of the LogScale cluster. |
| CONNECTOR_NAME | `string` |  | string | `"CrowdStrike LogScale"` | The name of the source, as analysts see it when they launch a hunt. |
| CONNECTOR_SCOPE | `array` |  | string | `["ipv4", "ipv6", "domain", "md5", "sha256", "sigma", "logscale"]` | What the connector searches: ipv4, ipv6, domain, url, md5, sha1, sha256, sigma, logscale. The Falcon sensor records no URL and no SHA-1: add `url` and `sha1` only if you also ingest logs that hold them, else they would be reported as not seen. |
| CONNECTOR_LOG_LEVEL | `string` |  | `debug` `info` `warn` `warning` `error` | `"error"` | The minimum level of logs to display. |
| CONNECTOR_TYPE | `const` |  | `INTERNAL_HUNT` | `"INTERNAL_HUNT"` |  |
| CROWDSTRIKE_LOGSCALE_HUNT_SIGMA_MAPPING | `string` |  | Format: [`path`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | Path of a pySigma pipeline (YAML) that maps Sigma fields to yours. It is applied after the default pipeline of the platform. |
| CROWDSTRIKE_LOGSCALE_HUNT_DEPLOYMENT | `string` |  | `falcon` `logscale` | `"falcon"` | `falcon` for Falcon Next-Gen SIEM, through the CrowdStrike API. `logscale` for a LogScale cluster, self-hosted or cloud. |
| CROWDSTRIKE_LOGSCALE_HUNT_CLIENT_ID | `string` |  | string | `null` | Client ID of the CrowdStrike API (deployment `falcon`). |
| CROWDSTRIKE_LOGSCALE_HUNT_CLIENT_SECRET | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | Client secret of the CrowdStrike API (deployment `falcon`). |
| CROWDSTRIKE_LOGSCALE_HUNT_API_TOKEN | `string` |  | Format: [`password`](https://json-schema.org/understanding-json-schema/reference/string#built-in-formats) | `null` | API token of the LogScale cluster (deployment `logscale`). |
| CROWDSTRIKE_LOGSCALE_HUNT_REPOSITORY | `string` |  | Length: `string >= 1` | `"search-all"` | The repository or view to search. On Falcon, `search-all` holds the sensor events and the third-party logs. |
| CROWDSTRIKE_LOGSCALE_HUNT_VERIFY_SSL | `boolean` |  | boolean | `true` | Verify the TLS certificate. |
| CROWDSTRIKE_LOGSCALE_HUNT_SIGMA_PIPELINE | `string` |  | `crowdstrike_falcon` `crowdstrike_fdr` `none` | `"crowdstrike_falcon"` | The default pySigma pipeline: `crowdstrike_falcon` for the events of the Falcon sensor, `crowdstrike_fdr` for Falcon Data Replicator, `none` to use only your own mapping. |
| CROWDSTRIKE_LOGSCALE_HUNT_HOST_FIELDS | `array` |  | string | `["ComputerName", "host.name", "host.hostname"]` | The fields holding the host of an event, the first one present is used. |
| CROWDSTRIKE_LOGSCALE_HUNT_IPV4_FIELDS | `array` |  | string | `["RemoteAddressIP4", "source.ip", "destination.ip"]` | The fields searched for an IPv4 address. |
| CROWDSTRIKE_LOGSCALE_HUNT_IPV6_FIELDS | `array` |  | string | `["RemoteAddressIP6", "source.ip", "destination.ip"]` | The fields searched for an IPv6 address. |
| CROWDSTRIKE_LOGSCALE_HUNT_DOMAIN_FIELDS | `array` |  | string | `["DomainName", "dns.question.name", "destination.domain", "url.domain"]` | The fields searched for a domain name. |
| CROWDSTRIKE_LOGSCALE_HUNT_URL_FIELDS | `array` |  | string | `["url.full", "url.original"]` | The fields searched for a URL. |
| CROWDSTRIKE_LOGSCALE_HUNT_MD5_FIELDS | `array` |  | string | `["MD5HashData", "file.hash.md5", "process.hash.md5"]` | The fields searched for an MD5 hash. |
| CROWDSTRIKE_LOGSCALE_HUNT_SHA1_FIELDS | `array` |  | string | `["file.hash.sha1", "process.hash.sha1"]` | The fields searched for a SHA-1 hash. |
| CROWDSTRIKE_LOGSCALE_HUNT_SHA256_FIELDS | `array` |  | string | `["SHA256HashData", "file.hash.sha256", "process.hash.sha256"]` | The fields searched for a SHA-256 hash. |
