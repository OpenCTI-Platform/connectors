# v2.4.2

  + Upgrade `verity471[stix]` to version [1.3.2](https://github.com/intel471/verity471-python/releases/tag/v1.3.2), which maps report locations and sectors ([#5037](https://github.com/OpenCTI-Platform/connectors/issues/5037)): victims' countries, regions and sectors, and the countries and regions a report is about, are ingested as `Location` (countries with ISO codes) and sector `Identity` entities named as in OpenCTI's reference datasets, so they merge with them. Victims are linked to their country (`located-at`) and sector (`part-of`), and in breach alerts the actor `targets` each victim and its country and sector, which feeds the targeted countries and sectors views
  + With the same upgrade, an indicator Intel 471 revokes is now revoked in OpenCTI, also when OpenCTI already has it
  + Fix proxy authentication failing when the proxy username or password contains a character that must be percent-encoded in `INTEL471_PROXY` (`@`, `:`, `/`, `#`, `%`): the credentials are now decoded before they are sent
  + Skip indicators that have already expired during the initial import ([#9006](https://github.com/OpenCTI-Platform/connectors/issues/9006)) (a run that starts without a stored cursor). Later runs send every indicator, so updates and revocations still get through

# v2.4.1

  + Upgrade `verity471[stix]` to version [1.3.1](https://github.com/intel471/verity471-python/releases/tag/v1.3.1), which adds the Marketplaces API: watcher alerts on marketplaces and their products, resources and vendors are now resolved and mapped instead of skipped. Grant the **Marketplaces** API to your Verity471 application to ingest them
  + With the same upgrade, watcher alerts on data-leak-site file listings are now resolved through the file-listing details endpoint and mapped with their file-listing details, instead of the target being dropped and only the generic alert information being ingested

# v2.4.0

  + Add a Verity471 leaked **credentials** stream that ingests from `/credentials/stream` and maps each leaked credential to STIX: a `UserAccount` (an email login is also emitted as an `EmailAddress` linked back to it), related to the affected `DomainName`s and the harvesting infostealer `Malware`. Disabled by default; enable it with a non-zero `INTEL471_INTERVAL_CREDENTIALS`. Restrict what is ingested with the optional `INTEL471_AFFILIATION_GROUP` filter (`my_employees`, `my_customers`, `third_parties`, `vip_emails`); as with the alerts stream, changing the filter discards the Verity471 cursor and re-anchors the from-date to the last processed credential minus a small margin (a filter change re-ingests a small overlapping window)
  + Withhold the cleartext password by default; set `INTEL471_ENABLE_CREDENTIALS_PLAIN_PASSWORD=true` to store it in the `UserAccount` `credential` field. The same setting also governs leaked-credential targets surfaced through the **alerts** stream
  + Fix the alerts and credentials streams moving the from-date to the current time, and so skipping the initial history, when the filters changed after a first request that failed before anything was ingested (for example, before API access was granted). The original from-date is now kept
  + Upgrade `verity471[stix]` to version [1.2.2](https://github.com/intel471/verity471-python/releases/tag/v1.2.2) to pick up the credentials STIX mappings and the plaintext-password gate
  + Upgrade `pycti` to version [7.261019.0](https://pypi.org/project/pycti/7.261019.0/) to match the version pinned by `connectors-sdk`

# v2.3.0

  + Add a Verity471 watcher **alerts** stream that ingests alerts from `/watchers/v1/alerts/stream` and maps them to STIX (each alert target wrapped in an `Incident`). Disabled by default; enable it with a non-zero `INTEL471_INTERVAL_ALERTS`. Restrict what is ingested with the optional `INTEL471_WATCHER_GROUP_IDS`, `INTEL471_WATCHER_IDS`, `INTEL471_STATUSES` and `INTEL471_IS_TRASHED_INCLUDED` filters. Because a Verity471 cursor is only valid for the filter set it was issued against, changing any of these filters discards the cursor and re-anchors the from-date to the last processed alert minus a small margin (a filter change re-ingests a small overlapping window; widening a filter backfills only the margin)
  + Upgrade `verity471[stix]` to version [1.2.1](https://github.com/intel471/verity471-python/releases/tag/v1.2.1) to pick up the alerts STIX mappings, a report inline-images fix, and quieter (non-error) handling of alert targets that no longer exist
  + Upgrade `pycti` to version [7.260921.0](https://pypi.org/project/pycti/7.260921.0/) to match the version pinned by `connectors-sdk`

# v2.2.2

  + Skip report types the account is not entitled to with a one-time warning instead of a recurring error traceback, and keep ingesting the other report types
  + Upgrade `verity471[stix]` to version [1.1.12](https://github.com/intel471/verity471-python/releases/tag/v1.1.12) to pick up the latest Verity471 API changes (optional/required field updates across Intel Reports, Data Leak Sites, Forums, Watchers and Messaging Services, and new default page sizes)
  + Accept `INTEL471_INITIAL_HISTORY_*` in epoch seconds as well as epoch milliseconds. A value given in seconds is detected and converted, instead of being read as a 1970 date and re-ingesting the whole history. An initial history already persisted in seconds in the connector state is repaired on the next run, and a value that is plausible as neither unit is now rejected on startup

# v2.2.1

  + Upgrade `verity471` to version [1.1.7](https://github.com/intel471/verity471-python/releases/tag/v1.1.7)
  + Add support for bulletproof hosting indicators

# v2.2.0

  + Added [Verity471](https://www.intel471.com/verity471) support with full feature and data parity alongside the existing Titan infrastructure.

# v2.1.4

  + Upgrade `Titan-Client` to version [1.20.0.15](https://github.com/intel471/titan-client-python/releases/tag/v1.20.0.15)
  + TLP markings on Relationship objects

# v2.1.3

  + Upgrade `Titan-Client` to version [1.20.0.13](https://github.com/intel471/titan-client-python/releases/tag/v1.20.0.13)
  + Make `rawText` in Reports optional
  + Map reliability in Information Reports (Inforeps)

# v2.1.2

  + Upgrade `Titan-Client` to version [1.20.0.12](https://github.com/intel471/titan-client-python/releases/tag/v1.20.0.12)
  + Improve handling of special characters in URLs
  + Make STIX IDs deterministic in TheatActor, Identity (organization) and in Relationships

# v2.1.1

  + Decrease page number in Reports stream for better performance 

# v2.1.0  

  + Add support for authenticated proxies (header-based proxy authentication)
  + Add inline images in Reports feed
  + Add description for threat actors derived from Actor Profile Reports
  + Add source characterisation for Info Reports
  + Add label `Intel 471 - sensitive source` for Reports derived from sensitive sources
  + Upgrade `Titan-Client` to version `1.20.0.9`

# v2.0.0  

  + Introduce new Reports feed in place of IoC feed
  + Add configuration item for Indicator decay score
  + Improve Vulnerabilities mapper
  + Map Intel 471 [General Intelligence Requirements (GIRs)](https://github.com/intel471/CU-GIR) into OpenCTI labels 
  + Upgrade `Titan-Client` to version `1.20.0.5`
