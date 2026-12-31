# OpenCTI NIST NVD Software Connector

Enriches `Software` observables with the [NIST National Vulnerability Database](https://nvd.nist.gov/) (NVD).

- [Requirements](#requirements)
- [Configuration variables](#configuration-variables)
- [Deployment](#deployment)
- [Usage](#usage)
- [Behavior](#behavior)
- [Limits](#limits)
- [Debugging](#debugging)

## Requirements

- Python 3.11 or 3.12
- OpenCTI Platform matching the `pycti` version of `connectors-sdk`
- An [NVD API key](https://nvd.nist.gov/developers/request-an-api-key): free and optional, but recommended.
  The connector waits 6 seconds between two requests without key, and 1 second with a key.

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

## Deployment

With Docker, set the variables of `docker-compose.yml`, then:

```shell
docker build . -t opencti/connector-nvd-software:latest
docker compose up -d
```

Without Docker, create `config.yml` from `config.yml.sample`, then:

```shell
cd src
pip3 install -r requirements.txt
python3 main.py
```

## Usage

- Manually, from the "Enrichment" button of a software.
- From a playbook, with the "Enrich through connector" step.
- Automatically, with `CONNECTOR_AUTO=true`. Be careful if another connector creates many software
  (such as the NVD CVE connector with `import_software`).

### Only recent vulnerabilities by default

**By default, the connector only imports the vulnerabilities published or modified in NVD during the last 30 days**
(`NVD_SOFTWARE_MODIFIED_WITHIN_DAYS=30`), so that periodic enrichments do not import everything each time. The message
of each enrichment in OpenCTI says so. To also have the older vulnerabilities, we recommend to import everything once:

1. **First run:** set `NVD_SOFTWARE_MODIFIED_WITHIN_DAYS=0`, restart the connector, and enrich all the software.
2. **Next runs:** remove the setting, or set another period, and restart the connector. It then only imports the
   vulnerabilities published **or modified** in NVD during this period.

Use a period longer than the interval between two runs, e.g. 30 days for a weekly run, not to miss anything if a run
fails. The maximum is 120 days, a limit of NVD.

The setting applies to all the software: with a period, a new software, or a software whose version has just changed,
does not get its older vulnerabilities. Enrich it once with `NVD_SOFTWARE_MODIFIED_WITHIN_DAYS=0`, or see the tip below.

The modification date is used because NVD often adds the affected products to a vulnerability long after its
publication: with the publication date, these vulnerabilities would be missed.

### Tip: deploy two connectors

To avoid changing the setting for each new software, deploy the connector twice:

| | Full connector | Periodic connector |
| --- | --- | --- |
| Role | Import all the vulnerabilities | Import the recent changes |
| `NVD_SOFTWARE_MODIFIED_WITHIN_DAYS` | `0` | `30`, for example |
| `NVD_SOFTWARE_CREATE_NOTE` | `true`, to get a summary of the software | `false`, to avoid a new note at each change |
| `CONNECTOR_AUTO` | `true` | `false` |
| Runs | When a software is created, or manually | Periodically, e.g. from a scheduled playbook |

Each connector needs its own `CONNECTOR_ID`, and a distinct name to recognize it in OpenCTI:

```yaml
services:
  connector-nvd-software-full:
    image: opencti/connector-nvd-software:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe_1
      - CONNECTOR_NAME=NIST NVD Software (full)
      - CONNECTOR_AUTO=true
      - NVD_SOFTWARE_API_KEY=ChangeMe
      - NVD_SOFTWARE_MODIFIED_WITHIN_DAYS=0
      - NVD_SOFTWARE_CREATE_NOTE=true
    restart: always

  connector-nvd-software-periodic:
    image: opencti/connector-nvd-software:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe_2
      - CONNECTOR_NAME=NIST NVD Software (periodic)
      - CONNECTOR_AUTO=false
      - NVD_SOFTWARE_API_KEY=ChangeMe
      - NVD_SOFTWARE_MODIFIED_WITHIN_DAYS=30
      - NVD_SOFTWARE_CREATE_NOTE=false
    restart: always
```

Good to know:

- `CONNECTOR_AUTO=true` only runs when a software is created, not when it is updated. After changing the version of a
  software, run the full connector manually.
- Software created before the full connector was deployed must be enriched manually once.
- Each connector applies the rate limit of NVD on its own. When both run at the same time, they can exceed it together,
  and NVD may refuse some requests.

## Behavior

### 1. Find the software in NVD

1. With the CPE of the software, if it has one.
2. Otherwise with its name and its vendor, in the NVD CPE dictionary:
   - an exact name gives one product (`SharePoint Server`);
   - a generic name gives the family of products of the vendor (`Microsoft SharePoint` gives
     `sharepoint_server`, `sharepoint_foundation`...), up to `NVD_SOFTWARE_MAX_PRODUCTS`;
   - a name shared by several vendors gives nothing: set the vendor or the CPE of the software.

NVD sometimes has the same software under several names, each one with its own vulnerabilities (`sharepoint_server` and
`sharepoint_enterprise_server`, `nginx` and `nginx_open_source`...). The connector searches all of them, for the
products listed in [equivalent_products.py](./src/connector/equivalent_products.py).

When nothing is searched (software not found, or several vendors), the enrichment in OpenCTI says why. It also has a
warning when:

- only the recent vulnerabilities are searched (`NVD_SOFTWARE_MODIFIED_WITHIN_DAYS`);
- the CPE of the software is invalid: its name is used instead;
- the version is unknown or incomplete: more versions are searched;
- `NVD_SOFTWARE_MAX_PRODUCTS` or `NVD_SOFTWARE_MAX_VULNERABILITIES` is reached: the result is not complete.

The version is the one of the CPE, or of the software, or the one at the end of the name (`SharePoint Server 2019`).

A version is incomplete when it is not in the NVD CPE dictionary, but more precise ones are: `2.4` for Apache HTTP
Server, which only has `2.4.1`, `2.4.2`... `2019` is complete for SharePoint Server, as NVD knows it.

### 2. Get the vulnerabilities

| Software | Vulnerabilities |
| --- | --- |
| With a version | Only the ones that affect this version, version ranges included |
| With an incomplete version | The ones that affect at least one version of the branch (`2.4.x`). Each relationship (and the note, if enabled) says that the version is incomplete |
| Without version | The ones of all the versions. Each relationship (and the note, if enabled) says that the version is unknown |

A vulnerability is ignored when the software is only the platform of the vulnerable product, or when it only affects
another update, edition or platform than the ones in the CPE of the software (`2013:sp1` for `2013:sp2`).

For some (often old) vulnerabilities, NVD declares all the versions affected, without detail. They also match a
known version. The note counts them, if enabled, and `NVD_SOFTWARE_INCLUDE_UNBOUNDED_MATCHES=false` ignores them.

### 3. Create the objects

| Object | Content |
| --- | --- |
| `Vulnerability` | Description, CVSS v2/v3/v4, SSVC, CWE, CISA KEV status, the most useful references (see below), tags such as `disputed` |
| `Software` `has` `Vulnerability` | Affected versions, version from which the software is no longer affected, other products required |
| `Course-Of-Action` `mitigates` `Vulnerability` | Action that CISA requires from US federal agencies and its due date, for the known exploited vulnerabilities |
| `Software` (updated) | External references: NVD product page and references of the vendor, when the version is in the NVD dictionary |
| `Note` on the software (only with `NVD_SOFTWARE_CREATE_NOTE=true`) | Products, version and period searched, number of vulnerabilities by severity, most important ones, versions known by NVD when the version is unknown or incomplete |

NVD can list more than 50 references for a vulnerability. Besides the NVD and CISA KEV ones, the connector only keeps
`NVD_SOFTWARE_MAX_REFERENCES` of them, in this order: vendor advisories, patches, mitigations, exploits, government
resources. The ones that NVD did not qualify are only used when there is nothing better. Third party advisories, mailing
lists and broken links are ignored. The complete list is on the NVD page of the vulnerability.

The author is `NIST NVD`, as for the NVD CVE connector: both update the same vulnerabilities.

## Limits

- The connector does not set the CPE it finds on the software. The id of a software depends on its CPE, so this
  would create a second software. The CPE is in the note, if enabled.
- The version must be written as in NVD. For SharePoint Server 2019, NVD often uses `2019`, not the build number: with
  `16.0.10399.20005` as version, the connector misses these vulnerabilities.
- Vulnerabilities that NVD has not analyzed yet have no CPE: they cannot be found.
- A vulnerability that no longer applies (e.g. after the version is set) stays linked: enrichment never deletes.
- References already on a vulnerability are never removed, including the ones added by another connector (such as the
  NVD CVE connector, which imports all of them).
- With `NVD_SOFTWARE_CREATE_NOTE=true`, a new note is added when the result changes. The former one is kept.
  With a period (`NVD_SOFTWARE_MODIFIED_WITHIN_DAYS`), the note gives its dates: each day of enrichment adds a note.
- Above `NVD_SOFTWARE_MAX_VULNERABILITIES`, the known exploited vulnerabilities are kept first, then the highest scores.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. When NVD refuses a request, its message is in the log (`nvd_message`).
For example, an invalid API key gives a 404 error with `Invalid apiKey.`

This product uses the NVD API but is not endorsed or certified by the NVD.
