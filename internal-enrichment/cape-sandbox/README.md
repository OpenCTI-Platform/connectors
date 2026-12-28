# OpenCTI CAPEv2 Sandbox Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The CAPEv2 Sandbox connector enriches File and Artifact observables by submitting them to a CAPEv2 malware analysis sandbox, importing behavioral analysis results, extracted configurations, MITRE ATT&CK mappings, and network IOCs.

## Table of Contents

- [OpenCTI CAPEv2 Sandbox Connector](#opencti-capev2-sandbox-connector)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Installation](#installation)
    - [Requirements](#requirements)
  - [Configuration variables](#configuration-variables)
  - [Deployment](#deployment)
    - [Docker Deployment](#docker-deployment)
    - [Manual Deployment](#manual-deployment)
  - [Usage](#usage)
  - [Behavior](#behavior)
  - [Debugging](#debugging)
  - [Additional information](#additional-information)

## Introduction

CAPEv2 (Config And Payload Extraction) is an open-source malware sandbox derived from Cuckoo Sandbox, specifically designed for extracting malware configurations and payloads. It provides comprehensive behavioral analysis including process monitoring, network traffic capture, API tracing, and automated config extraction.

This connector integrates CAPEv2 with OpenCTI to:
- Submit File and Artifact observables for dynamic analysis
- Import extracted malware configurations
- Create relationships to MITRE ATT&CK techniques
- Extract network IOCs (domains, IP addresses)
- Upload extracted payloads and process dumps as related artifacts

## Installation

### Requirements

- OpenCTI Platform >= 6.x
- CAPEv2 instance with API access enabled
- CAPEv2 API v2 endpoint configured

### CAPEv2 Prerequisites

1. **Enable API endpoints** for procdumps and payloads in `CAPEv2/conf/api.conf`:
   - `[procdumpfiles]` - Enable procdump file downloads
   - `[payloadfiles]` - Enable payload file downloads

2. **Configure API rate limits** (or adjust connector retry settings):
   - `[procdumpfiles]`
   - `[payloadfiles]`
   - `[taskstatus]`
   - `[taskreport]`

3. **(Optional) Enable authentication**:
   - Set `token_auth_enabled = yes` in `api.conf`
   - Configure `auth_only` for relevant endpoints
   - Restart CAPE services

## Configuration variables

There are a number of configuration options, which are set either in `docker-compose.yml` (for Docker) or in `config.yml` (for manual deployment).

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding these variables, please refer to [OpenCTI's documentation on connectors](https://docs.opencti.io/latest/deployment/connectors/)._

> **Note:** `CAPE_SANDBOX_MAX_TLP` (`cape_sandbox.max_tlp`) is deprecated. Use `CONNECTOR_MAX_TLP` (`connector.max_tlp`) instead.

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-cape-sandbox:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-cape-sandbox:
    image: opencti/connector-cape-sandbox:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe_UUID4
      - CAPE_SANDBOX_URL=https://cape.example.com/apiv2
      #- CAPE_SANDBOX_TOKEN=ChangeMe # Only if token authentication is enabled on CAPEv2
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Copy and configure `config.yml` from the provided `config.yml.sample` (in the connector root directory).

2. Install dependencies:

```bash
pip3 install -r src/requirements.txt
```

3. Start the connector from the `src` directory:

```bash
python3 main.py
```

## Usage

The connector enriches File and Artifact observables by submitting them to CAPEv2 for dynamic analysis. Due to analysis time requirements, automatic mode is typically disabled.

**Observations → Observables**

Select a StixFile or Artifact observable, then click the enrichment button and choose CAPEv2 Sandbox.

## Behavior

The connector submits files to CAPEv2 for malware analysis and imports comprehensive results back into OpenCTI.

### Data Flow

```mermaid
graph LR
    subgraph OpenCTI Input
        File[StixFile / Artifact]
    end

    subgraph CAPEv2 Sandbox
        Task[Analysis Task]
        Analysis[Behavioral Analysis]
        Config[Config Extraction]
    end

    subgraph OpenCTI Output
        EnrichedFile[Enriched File Observable]
        Hashes[Updated Hashes]
        Score[Malscore]
        Labels[Detection Labels]
        ExtRef[External References]
        Notes[TrID & Config Notes]
        TTPs[Attack Patterns]
        Procdumps[Procdump Artifacts]
        Payloads[CAPE Payload Artifacts]
        Domains[Domain Observables]
        IPs[IPv4 Observables]
    end

    File --> Task
    Task --> Analysis
    Analysis --> Config
    Analysis --> EnrichedFile
    EnrichedFile --> Hashes
    EnrichedFile --> Score
    EnrichedFile --> Labels
    EnrichedFile --> ExtRef
    Analysis --> Notes
    Analysis --> TTPs
    Analysis --> Procdumps
    Config --> Payloads
    Analysis --> Domains
    Analysis --> IPs
```

### Enrichment Mapping

| CAPEv2 Data                    | OpenCTI Entity/Property     | Description                                              |
|--------------------------------|-----------------------------|----------------------------------------------------------|
| target.md5/sha1/sha256         | File Hashes                 | Updates file observable with computed hashes             |
| malscore                       | Observable Score            | Maliciousness score (0-100, scaled from 0-10)            |
| detections                     | Labels                      | Malware family detection names                           |
| Task URL                       | External Reference          | Link to CAPEv2 analysis page                             |
| JSON Report URL                | External Reference          | Link to full JSON report                                 |
| HTML Report URL                | External Reference          | Link to HTML report                                      |
| trid                           | Note                        | TrID file type identification results                    |
| ttps                           | Attack Pattern              | MITRE ATT&CK techniques with `uses` relationship         |
| procdump                       | Artifact                    | Process memory dumps with YARA matches                   |
| CAPE.payloads                  | Artifact                    | Extracted malware payloads                               |
| CAPE.configs                   | Note                        | Extracted malware configuration                          |
| CAPE.configs.address           | IPv4-Addr / Domain-Name     | C2 server addresses from configs                         |
| network.domains                | Domain-Name                 | Contacted domains during analysis                        |
| network.hosts                  | IPv4-Addr                   | Contacted IP addresses during analysis                   |
| flare_capa.ATTCK               | Attack Pattern              | Flare CAPA MITRE ATT&CK mappings                         |

### Processing Details

1. **File Submission**: Downloads artifact from OpenCTI and submits to CAPEv2
2. **Analysis Monitoring**: Polls task status until `reported` state
3. **Hash Update**: Updates observable with MD5, SHA-1, SHA-256 hashes
4. **Score Assignment**: Sets observable score based on malscore (×10)
5. **Detection Labels**: Creates labels for detected malware families
6. **External References**: Creates links to analysis page, JSON, and HTML reports
7. **TrID Note**: Creates note with file type identification
8. **MITRE ATT&CK**: Creates Attack Pattern entities with `uses` relationships
9. **Procdump Processing** (if enabled):
   - Downloads procdump archive
   - Uploads artifacts with YARA matches (if `less_noise=true`)
   - Applies YARA rule labels
   - Processes Flare CAPA ATT&CK mappings
10. **Payload Processing**: Uploads CAPE-extracted payloads with labels
11. **Config Extraction**: Creates notes with extracted configs and C2 observables
12. **Network IOCs**: Creates Domain-Name and IPv4-Addr observables from network activity

### Generated STIX Objects

| STIX Object Type | Condition                          | Description                                          |
|------------------|------------------------------------|------------------------------------------------------|
| External Reference | Always                           | Links to CAPEv2 analysis, JSON, and HTML reports     |
| Labels           | When detections present            | Malware family names                                 |
| Note             | When TrID/config data present      | TrID results and malware configurations              |
| Attack Pattern   | When TTPs detected                 | MITRE ATT&CK techniques                              |
| Artifact         | When procdumps/payloads extracted  | Process dumps and CAPE payloads                      |
| IPv4-Addr        | When network hosts found           | Contacted IP addresses                               |
| Domain-Name      | When domains contacted             | Contacted domains                                    |
| Relationship     | Various                            | `uses`, `communicates-with`, `related-to`            |

### Relationships Created

- File → `uses` → Attack Pattern (TTPs)
- File → `communicates-with` → IPv4-Addr (network hosts)
- File → `communicates-with` → Domain-Name (network domains)
- File → `communicates-with` → IPv4-Addr/Domain-Name (C2 from configs)
- Procdump Artifact → `related-to` → Original File
- Procdump Artifact → `uses` → Attack Pattern (Flare CAPA)
- CAPE Payload → `related-to` → Original File
- CAPE Payload → `uses` → Attack Pattern (Flare CAPA)

## Debugging

Enable verbose logging by setting:

```env
CONNECTOR_LOG_LEVEL=debug
```

Log output includes:
- Task submission and ID
- Task status polling progress
- Procdump and payload upload status
- API retry attempts
- Bundle creation details

## Additional information

- **Analysis Time**: Dynamic analysis typically takes 5-10 minutes depending on configuration
- **API Rate Limits**: Adjust `COOLDOWN_TIME` and `MAX_RETRIES` if encountering rate limit errors
- **Less Noise Mode**: Enable to reduce noise by only uploading procdumps with YARA matches
- **Network Routing**: Use `tor` for anonymized analysis or `internet` for direct connectivity
- **Try Extract**: Experimental static extraction mode; may be buggy in some CAPEv2 versions
- **TLP Handling**: Files above `MAX_TLP` will not be submitted to the sandbox
- **Organization Identity**: Creates a "CAPEv2 Sandbox" organization identity for attribution
