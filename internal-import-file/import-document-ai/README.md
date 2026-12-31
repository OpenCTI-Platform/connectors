# OpenCTI Import Document AI Connector (Powered by Ariane)

| Status            | Date       | Comment |
|-------------------|------------|---------|
| Filigran Verified | -          | -       |

## Table of Contents

- [OpenCTI Import Document AI Connector](#opencti-import-document-ai-connector-powered-by-ariane)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
    - [Processing workflow](#processing-workflow)
    - [Refanging of defanged observables](#refanging-of-defanged-observables)
    - [Binding to existing entities](#binding-to-existing-entities)
    - [Mapping to OpenCTI entities](#mapping-to-opencti-entities)
    - [Contextual import relationships](#contextual-import-relationships)
    - [Extractable entities](#extractable-entities)
    - [Extractable observables](#extractable-observables)
    - [Extractable relationships](#extractable-relationships)
  - [Supported formats](#supported-formats)
  - [Debugging](#debugging)
  - [Development](#development)
  - [Additional information](#additional-information)

## Introduction

This connector allows **Enterprise Edition** organizations to extract threat intelligence from documents using **AI-powered extraction** via Filigran's Ariane ML service. It offers significantly enhanced extraction capabilities compared to the standard Import Document connector.

**Key advantages over Import Document connector:**
- AI/ML-based entity recognition (not regex-based)
- Automatic relationship prediction between extracted entities
- Enhanced entity type extraction (Malware, Intrusion Set, Countries, Individuals, Organizations, Sectors, Channels)
- Better context understanding and accuracy

> ⚠️ **Enterprise Edition Required**: This connector requires a valid Filigran Enterprise Edition license certificate (`licence_key_pem`).

## Installation

### Requirements

- OpenCTI Platform >= 6.6.0
- Filigran Enterprise Edition license certificate (PEM format)
- Network access to the Ariane web service (`https://importdoc.ariane.filigran.io`)
- To bind the extracted entities to the existing ones: an OpenCTI version exposing the `curationResolve` query. On older versions the connector imports the entities as extracted, as before (see [Binding to existing entities](#binding-to-existing-entities)).

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

### Extra Base connector environment variables

|--------------------------|--------------------------|------------------------------------|------------------------------------------------|-----------|------------------------------------------------------------------------------------------------------|
| XTM One Intent           | `xtm_one_intent`         | `CONNECTOR_XTM_ONE_INTENT`         | cti.stix_harvester                             | No        | Intent used by XTM One to bind this connector to specific AI agents. (default to cti.stix_harvester) |


## Deployment

### Docker Deployment

The image installs the pycti version pinned in `src/requirements.txt` (currently `pycti==7.261002.0`), never a newer one. If your OpenCTI platform runs another version, set that pin to the version of your platform before building the Docker container: a pycti that does not match the platform can fail to initialize.

Build a Docker Image using the provided `Dockerfile`.

Example:

```shell
# Replace the IMAGE NAME with the appropriate value
docker build . -t [IMAGE NAME]:latest
```

Make sure to replace the environment variables in `docker-compose.yml` with the appropriate configurations for your environment. Then, start the docker container with the provided `docker-compose.yml`.

```shell
docker compose up -d
# -d for detached
```

### Manual Deployment

Create a file `config.yml` based on the provided `config.yml.sample`.

Replace the configuration variables (especially the "**ChangeMe**" variables) with the appropriate configurations for your environment.

Install the required python dependencies (preferably in a virtual environment):

```shell
pip3 install -r requirements.txt
```

Then, start the connector from the `src` directory:

```shell
python3 main.py
```

## Usage

This is an **Internal Import File** connector. It processes files uploaded to OpenCTI rather than fetching data from external sources.

To use this connector:

1. Navigate to **Data** → **Import** in the OpenCTI platform
2. Upload a document file (PDF, TXT, HTML, or MD)
3. Select this connector to process the file
4. Optionally, select an entity to associate the extracted data with (contextual import)

The connector will:
- Send the document to the Ariane AI service for extraction
- Receive extracted entities, observables, and predicted relationships
- Validate relationships against OpenCTI's schema
- Bind the extracted entities OpenCTI already knows (under another name or alias) to the existing ones
- Create a STIX bundle and import it into OpenCTI

## Behavior

### Processing workflow

```mermaid
flowchart TD
    A[Upload Document] --> B[Download File from OpenCTI]
    B --> C[Send to Ariane AI Service]
    C --> D[Receive Extracted Data]
    D --> E[Deduplicate Entities]
    E --> F[Create STIX Objects]
    F --> R[Refang Defanged Observables]
    R --> X[Bind to Existing Entities]
    X --> G{Context Entity?}
    G -->|Yes| H[Add to Context Entity]
    G -->|No| I[Add file to first extracted Report OR Create New Report]
    H --> J[Validate Relationships]
    I --> J
    J --> K[Build STIX Bundle]
    K --> L[Send to OpenCTI]
```

### Refanging of defanged observables

Reports often defang their indicators so that nobody follows them by mistake (`admin[at]filigran[dot]io`, `hxxps://evil[.]com`, `2001[:]db8[:][:]1`). OpenCTI rejects such domain names, hostnames, email addresses and IP addresses (`INCORRECT_OBSERVABLE_FORMAT`), and with them every object referencing the observable. It does not check URLs: a defanged URL is stored under its defanged value, which no search or enrichment will match. The connector therefore refangs the observables of the extracted bundle before anything else, whether the bundle comes from the web service or from XTM One.

| Notation (case-insensitive) | Refanged to | Observable types |
|-----------------------------|-------------|------------------|
| `[.]` `(.)` `{.}` `[dot]` `(dot)` `{dot}` | `.` | Domain Name, Hostname, Email Address, IPv4, IPv6, URL |
| `dot` between spaces (`filigran dot io`) | `.` | Domain Name, Hostname, Email Address, IPv4 |
| `[at]` `(at)` `{at}` `[@]` `(@)` `{@}` | `@` | Email Address, URL |
| `at` between spaces (`admin at filigran dot io`) | `@` | Email Address |
| `[:]` `(:)` `{:}` | `:` | IPv6, URL |
| `[://]` | `://` | URL |
| `[/]` | `/` | IPv4 and IPv6 (CIDR), URL |
| `hxxp` `hxxps` `fxp` `fxps` schemes | `http` `https` `ftp` `ftps` | URL |

- Only the `value` of these observables is refanged: names, descriptions and any other free text keep their defanged spelling.
- A URL is only refanged when its scheme or its host is defanged (`hxxps://filigran.io/about`, `https://filigran[.]io/about`, `https://filigran.io[:]8443/`, the addresses of `mailto:admin[at]filigran[dot]io`), and it is then refanged as a whole, path and query included. A URL whose scheme and host are clean is sent verbatim, even when its path, query or fragment holds a notation-like token (`https://example.com/search?q=(at)`): that token is part of the resource name.
- Brackets must pair up (`[.]` is refanged, `[.}` is not), and a notation is only refanged in the types listed for it (`[at]` is not refanged in a domain name): a value holding a notation that is not refanged is sent unchanged and logged as a warning.
- A refanged value is only kept when it is a valid value of its type: it must pass the checks OpenCTI applies to domain names, hostnames, email addresses and IP addresses, and a URL must be well-formed (a valid host, or valid addresses for a `mailto:` URL). Otherwise the observable is sent unchanged, as it was before, and logged as a warning.
- Only the notations are refanged, with the whitespace inside and around them (`filigran [ . ] io`): any other whitespace is kept, so a value with stray leading or trailing whitespace does not refang.
- A refanged observable gets the deterministic STIX id derived from its new value and loses its `defanged` flag. Every reference to its former id (report `object_refs`, relationship `source_ref` / `target_ref`, any `*_ref` / `*_refs`) is rewritten, and two spellings of one value, as well as the relationships they end up sharing, are merged. A relationship whose endpoint was refanged takes the deterministic id of its new type, endpoints and time frame. A relationship imported before this behaviour keeps its identity: OpenCTI identifies a relationship by its type, endpoints and time frame, so importing the same document again updates it (its former id stays among its STIX ids) instead of creating a second one.

### Binding to existing entities

A document names an entity its own way ("Clop", "Graceful Spider", "USA"), and the STIX id of an extracted entity derives from that spelling: sent as is, an entity OpenCTI already knows under another name or alias would be created again. Before the bundle is sent, and before the report or the contextual container references the extracted objects, the connector therefore looks every named entity up by name and type with the `curationResolve` query of OpenCTI:

| Extracted entity | Looked up as | Alias property |
|------------------|--------------|----------------|
| Intrusion Set, Malware, Tool, Campaign, Channel, Infrastructure, Narrative, Event | the same type | `aliases` |
| Threat Actor | Threat-Actor-Group or Threat-Actor-Individual (`x_opencti_type`, else `resource_level`) | `aliases` |
| Attack Pattern without MITRE ATT&CK id | Attack-Pattern | `aliases` |
| Vulnerability, Course of Action | the same type | `x_opencti_aliases` |
| Identity | Organization, Individual, Sector or System (`identity_class`) | `x_opencti_aliases` |
| Location | City, Administrative-Area, Country or Region: the type the location declares (`x_opencti_location_type`, `x_opencti_type` or the type of the OpenCTI extension), else the most specific populated field of `city`, `administrative_area`, `country`, `region` (a city naming its country is a city) | `x_opencti_aliases` |

When OpenCTI returns an existing entity of the same type, the extracted object is bound to it:

- It takes the standard id and the canonical name of the existing entity; every other extracted property is kept.
- The spelling of the document is kept as an alias (in the alias property of the type), unless the entity already holds it: its name, the alias that matched, or a spelling another object of the document brings.
- Every reference to its former id follows: relationship `source_ref` / `target_ref`, report and container `object_refs`, any `*_ref` / `*_refs`. The objects and the relationships that end up identical are merged, and a relationship the binding turns into a self-reference ("Cozy Bear related-to APT29") is dropped. A relationship whose endpoint was bound takes the deterministic id of its new type, endpoints and time frame: "Cozy Bear uses WellMess" bound to APT29 is sent as "APT29 uses WellMess", under the id a document naming APT29 directly produces, and the id generated from "Cozy Bear" is not sent.

Nothing is bound when OpenCTI matches nothing, or matches an entity of another type: the entity is imported as extracted. Attack patterns holding a MITRE ATT&CK id keep being reunified by that id.

The lookups:

- Run with the permissions of the user who triggered the import, and in the draft the import targets, so that a document is never bound to an entity this user cannot see there.
- Are sent once per distinct name and type of a document. The names that resolve to nothing are cached across documents for 10 minutes, per user and draft, 1,024 entries at most. A match is never reused for another document: it is looked up again with the current permissions of the user, who may have lost sight of the entity meanwhile.
- Are batched: one request resolves up to 20 names (one aliased `curationResolve` field per name), so a document costs at most 25 requests.
- Are bounded to 500 per document. Beyond, the threat entities (intrusion sets, threat actors, campaigns, malware, tools) are looked up first and the others imported as extracted, with a warning.
- Stop for the rest of a document after 3 consecutive failed requests, the remaining entities being imported as extracted, with a warning.

The `curationResolve` query comes with the autonomous curation of OpenCTI ([OpenCTI-Platform/opencti#18675](https://github.com/OpenCTI-Platform/opencti/issues/18675)). On a platform that does not expose it, the first request fails with a GraphQL validation error: the connector logs it once at info level, then imports every document as extracted, as before, until it restarts. Any other failure of a request (network, HTTP status, permission) is logged as a warning and leaves the entities it carried as extracted; an answer that cannot be read leaves its one entity as extracted.

Set `IMPORT_DOCUMENT_AI_RESOLVE_EXISTING_ENTITIES=false` (`import_document_ai.resolve_existing_entities: false` in `config.yml`) to turn the binding off.

### Mapping to OpenCTI entities

```mermaid
graph LR
    subgraph "Document"
        direction TB
        Document[PDF / TXT / HTML / MD]
    end

    subgraph "Ariane AI Service"
        direction TB
        MLModel[ML Extraction Model]
        EntityExtractor[Entity Extractor]
        RelationPredictor[Relationship Predictor]
    end

    subgraph OpenCTI
        direction TB
        subgraph "STIX Domain Objects"
            OpenCTIReport[Report]
            OpenCTIMalware[Malware]
            OpenCTIIntrusionSet[Intrusion Set]
            OpenCTILocation[Country / Region]
            OpenCTIIdentity[Individual / Organization / Sector]
            OpenCTIAttackPattern[Attack Pattern]
            OpenCTIVulnerability[Vulnerability]
            OpenCTIChannel[Channel]
        end
        subgraph "STIX Cyber Observables"
            OpenCTIObservable[IP / Domain / URL / Hash / etc.]
        end
        subgraph "Relationships"
            OpenCTIRelationship[uses / targets / exploits / etc.]
        end
    end

    Document --> MLModel
    MLModel --> EntityExtractor & RelationPredictor
    EntityExtractor ==> OpenCTIMalware & OpenCTIIntrusionSet & OpenCTILocation & OpenCTIIdentity & OpenCTIAttackPattern & OpenCTIVulnerability & OpenCTIChannel & OpenCTIObservable
    RelationPredictor ==> OpenCTIRelationship
    OpenCTIReport -.->|"object_refs"| OpenCTIMalware & OpenCTIIntrusionSet & OpenCTIObservable
```

### Contextual import relationships

When importing into an existing entity, the connector creates different relationships based on the entity type:

| Context Entity Type | Extracted Element | Action |
|---------------------|-------------------|--------|
| **Containers** (Report, Grouping, Case-Incident, Case-RFI, Case-RFT, Note, Opinion) | All | Added to `object_refs` |
| **Observed Data** | Observables only | Added to `object_refs` |
| **Incident** | Intrusion Set | `attributed-to` relationship |
| **Incident** | Vulnerability | `targets` relationship |
| **Incident** | Attack Pattern | `uses` relationship |
| **Incident** | Observables | `related-to` relationship |
| **Threat Actor** | Vulnerability | `targets` relationship |
| **Threat Actor** | Attack Pattern | `uses` relationship |
| **Other entities** | Observables | `related-to` relationship |
| **No entity selected** | All | Adds file to first extracted Report, or creates new Report containing all extracted data |

### Extractable entities

The AI model can extract the following entity types:

| Entity Type | Example | STIX Type | Notes |
|-------------|---------|-----------|-------|
| Attack Pattern | T1234.001 | `attack-pattern` | MITRE ATT&CK techniques; existing ones are reused |
| Country | France | `location` | x_opencti_location_type = "Country" |
| Region | Europe | `location` | x_opencti_location_type = "Region" |
| Individual | John Doe | `identity` | identity_class = "individual" |
| Organization | Microsoft | `identity` | identity_class = "organization" |
| Sector | Financial Services | `identity` | identity_class = "class" |
| Intrusion Set | APT29 | `intrusion-set` | |
| Malware | BadPatch | `malware` | |
| Vulnerability | CVE-2020-0688 | `vulnerability` | |
| Channel | Twitter | `x-opencti-channel` | Custom Filigran entity |
| Tool | cmd.exe | `tool` | |

### Extractable observables

| Observable Type | STIX Field | Supported | Notes |
|-----------------|------------|-----------|-------|
| Autonomous System | `AutonomousSystem.number` | ✅ | |
| Domain Name | `DomainName.value` | ✅ | |
| Email Address | `EmailAddress.value` | ✅ | |
| File (name) | `File.name` | ⚠️ | Partial |
| File (MD5) | `File.hashes.MD5` | ✅ | |
| File (SHA-1) | `File.hashes.SHA-1` | ✅ | |
| File (SHA-256) | `File.hashes.SHA-256` | ✅ | |
| IPv4 Address | `IPv4Address.value` | ✅ | |
| IPv6 Address | `IPv6Address.value` | ✅ | |
| MAC Address | `MACAddress.value` | ✅ | |
| URL | `URL.value` | ✅ | |
| Windows Registry Key | `WindowsRegistryKey.key` | ⚠️ | Partial |

✅ = Fully implemented | ⚠️ = Partially implemented

### Extractable relationships

The AI model predicts relationships between extracted entities. These are validated against OpenCTI's relationship schema before import.

<details>
<summary><strong>Uses</strong></summary>

- Attack-Pattern → Malware
- Malware → Attack-Pattern
- Intrusion-Set → Malware
- Intrusion-Set → Attack-Pattern
- Channel → Malware
- Channel → Intrusion-Set
- Channel → Attack-Pattern

</details>

<details>
<summary><strong>Targets</strong></summary>

- Attack-Pattern → Country, Region, Individual, Organization, Sector, Vulnerability
- Channel → Country, Region, Individual, Organization, Sector, Vulnerability
- Malware → Organization, Country, Region, Sector, Individual
- Intrusion-Set → Organization, Country, Region, Sector, Individual, Vulnerability

</details>

<details>
<summary><strong>Exploits</strong></summary>

- Malware → Vulnerability

</details>

<details>
<summary><strong>Originates-from</strong></summary>

- Intrusion-Set → Country, Region
- Malware → Country, Region

</details>

<details>
<summary><strong>Located-at</strong></summary>

- Sector → Country, Region
- Individual → Country, Region
- Organization → Country, Region
- IPv4-Addr → Country, Region
- IPv6-Addr → Country, Region

</details>

> **Note**: When `include_relationships` is set to `false`, all ML-predicted relationships are removed from the bundle before import.

## Supported formats

| File Type | MIME Type | Supported |
|-----------|-----------|-----------|
| PDF | `application/pdf` | ✅ |
| Plain Text | `text/plain` | ✅ |
| HTML | `text/html` | ✅ |
| Markdown | `text/markdown` | ✅ |

## Debugging

The connector can be debugged by setting the appropriate log level. Set `CONNECTOR_LOG_LEVEL=debug` for verbose logging.

<details>
<summary>Example debug output</summary>

```json
{"timestamp": "2025-02-21T15:37:26.999378Z", "level": "INFO", "name": "ImportDocumentAI", "message": "Processing new message"}
{"timestamp": "2025-02-21T15:37:32.028339Z", "level": "DEBUG", "name": "ImportDocumentAI", "message": "Results: [{'type': 'entity', 'category': 'Intrusion-Set', 'original_start': 4405, 'original_end': 4413, 'range': [4405, 4413], 'match': 'Andariel'}, {'type': 'entity', 'category': 'Malware', 'original_start': 4421, 'original_end': 4431, 'range': [4421, 4431], 'match': 'SmallTiger'}, {'type': 'observable', 'category': 'IPv4-Addr.value', 'original_start': 3044, 'original_end': 3056, 'range': [3044, 3056], 'match': '20.20.100.32'}]"}
{"timestamp": "2025-02-21T15:37:32.192447Z", "level": "INFO", "name": "ImportDocumentAI", "message": "Message processed, thread terminated", "attributes": {"tag": 1}}
```

</details>

## Development

A dedicated development environment is available in the [dev directory](./dev/README.md) for testing with a fake REST server.

## Additional information

- **Enterprise Edition**: This connector requires a valid Filigran Enterprise Edition license certificate.
- **Deduplication**: The connector automatically deduplicates extracted entities by (label, text, type) - first occurrence wins.
- **Relationship validation**: All ML-predicted relationships are validated against OpenCTI's `schemaRelationsTypesMapping` before import. Invalid relationships are logged and skipped.
- **Attack Pattern reuse**: Existing Attack Patterns are reused when found by `x_mitre_id` or `name`; new ones are created only if not found.
- **Global imports**: When importing via `import/global`, the original file is attached to the first Report extracted by the AI, or a new Report is created to host it as `x_opencti_files`.
- **Deterministic IDs**: STIX objects use deterministic ID generation (e.g., `Malware.generate_id(name)`) to ensure idempotent imports.
- **Refanging**: Defanged observable values (`admin[at]filigran[dot]io`, `hxxps://evil[.]com`) are refanged before import, see [Refanging of defanged observables](#refanging-of-defanged-observables).
- **Binding to existing entities**: An extracted entity OpenCTI already knows under another name or alias is imported as that entity, with the document's spelling as an alias, see [Binding to existing entities](#binding-to-existing-entities).

*Reference: [STIX 2.1 Specification](https://docs.oasis-open.org/cti/stix/v2.1/cs01/stix-v2.1-cs01.html)*
