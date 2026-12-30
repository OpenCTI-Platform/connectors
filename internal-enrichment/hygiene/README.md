# OpenCTI Hygiene Connector

| Status | Date | Comment |
|--------|------|---------|
| Filigran Verified | -    | -       |

## Table of Contents

- [Introduction](#introduction)
- [Installation](#installation)
  - [Requirements](#requirements)
- [Configuration](#configuration)
- [Deployment](#deployment)
  - [Docker Deployment](#docker-deployment)
  - [Manual Deployment](#manual-deployment)
- [Usage](#usage)
- [Behavior](#behavior)
  - [Data Flow](#data-flow)
  - [Warning List](#warning-lists)
  - [Warning List Matching](#warning-lists-matching)
  - [Score Adjustment](#score-adjustment)
  - [Processing Details](#processing-details)
- [Performance](#performance)
- [Debugging](#debugging)
- [Additional Information](#additional-information)

---

## Introduction

The Hygiene connector is an internal enrichment connector that uses external warning lists to identify observable values in OpenCTI that may lead to false positives when used for detection.

This connector utilizes the [MISP Warning Lists](https://github.com/MISP/misp-warninglists) project to check observables against known benign infrastructure, public services, and common false-positive sources.

### Supported Observable Types

- IPv4-Addr
- IPv6-Addr
- Domain-Name
- StixFile
- Artifact

The connector also works for Indicators based on these observable types.

---

## Installation

### Requirements

- OpenCTI Platform >= 6.0.0
- Python packages:
  - tldextract
  - connectors-sdk
  - pycti
  - PyMISPWarningLists

---

## Configuration

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

> **Note:** `CONNECTOR_MAX_TLP` is listed there, but the connector does not check it yet.

---

## Deployment

### Docker Deployment

Build a Docker Image using the provided `Dockerfile`.

Example `docker-compose.yml`:

```yaml
version: '3'
services:
  connector-hygiene:
    image: opencti/connector-hygiene:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
    restart: always
```

### Manual Deployment

1. Clone the repository
2. Copy `src/config.yml.sample` to `src/config.yml` (or `.env.sample` to `.env`, in the connector directory) and configure
3. Install dependencies: `pip install -r requirements.txt`
4. Run: `python -m src`

---

## Usage

The connector automatically processes observables and indicators by:
1. Checking values against MISP warning lists
2. Adding labels to matching entities
3. Adjusting indicator scores based on matches

Trigger enrichment:
- Automatically if `CONNECTOR_AUTO=true`
- Manually via the OpenCTI UI
- Via playbooks

---

## Behavior

### Data Flow

```mermaid
flowchart LR
    A[Observable/Indicator] --> B[Hygiene Connector]
    B --> C[MISP Warning Lists]
    C --> D{Match Found?}
    D -->|Yes| I{"Match passes include/exclude lists?"}
    I -->|Yes| E[Add Label]
    I -->|No| G
    E --> F[Adjust Score]
    D -->|No| G[No Action]
    F --> H[OpenCTI]
```

### Warning Lists

The connector checks observables against various MISP warning lists including:
- Public DNS servers
- Known CDN IP ranges
- Public cloud provider IPs
- Common email domains
- Whitelisted certificates
- Security vendor domains
- And many more...

### Warning Lists Matching

The option "HYGIENE_WARNINGLISTS_SLOW_SEARCH" specifies how the matching will be performed between observables and Warning Lists entries.

#### Exact matching (`HYGIENE_WARNINGLISTS_SLOW_SEARCH=False`)

By default, this option is set to `False`, which implements an **exact matching** strategy between observable values and WarningList entries.

- **Pros:** Fast performance
- **Cons:** No subdomain or CIDR matching

**Examples:**
- Observable: www[.]02bancorp.com
- WarningList: .02bancorp.com
- Result: ❌ No match


- Observable: 1.255.30.45
- WarningList: 1.255.30.0/24
- Result: ❌ No match

#### Smart matching (`HYGIENE_WARNINGLISTS_SLOW_SEARCH=True`)

When this option is set to `true`, it enables **smart matching** with subdomain and CIDR support.

- **Pros:** Detects subdomains and IP ranges
- **Cons:** Slower performance

**Examples:**
- Observable: www[.]02bancorp.com
- WarningList: .02bancorp.com
- Result: ✅ Match found (subdomain detection)


- Observable: 1.255.30.45
- WarningList: 1.255.30.0/24
- Result: ✅ Match found (CIDR matching)

#### List inclusion and exclusion (`HYGIENE_LISTS_INCLUDE` and `HYGIENE_LISTS_EXCLUDE`)

You can use the options `HYGIENE_LISTS_INCLUDE` and `HYGIENE_LISTS_EXCLUDE` to restrict the lists used by PyMISPWarningLists for observable matching.

If `HYGIENE_LISTS_INCLUDE` is specified (either as a comma-separated list or as a JSON array), observables will only get matched if they are included in at least one of the lists specified.

If `HYGIENE_LISTS_EXCLUDE` is specified (either as a comma-separated list or as a JSON array), lists mentioned will not be considered for matching. Note that an observable can still get matched if it is included in another list not mentioned in `HYGIENE_LISTS_EXCLUDE`.

Name to be used is the `name` attribute of the MISP warning list. For example, to include only the list "List of known IPv4 public DNS resolvers", you can specify:

```
'HYGIENE_LISTS_INCLUDE=["List of known IPv4 public DNS resolvers"]'
```

### Score Adjustment

When an observable matches a warning list entry, the connector adjusts related indicator scores:

| Warning List Hits | New Score |
|-------------------|-----------|
| 1 | 15 |
| 3+ | 10 |
| 5+ | 5 |
| Default (no match) | 20 |

### Processing Details

1. **Label Application**:
   - Adds `hygiene` label to observables matching warning list entries
   - Adds `hygiene_parent` label when parent domain matches

2. **Score Modification**:
   - Reduces indicator scores based on the number of warning list matches
   - Lower scores indicate higher likelihood of false positives

3. **Warning List Types**:
   - IP-based lists (CDN, cloud providers, DNS servers)
   - Domain-based lists (public services, security vendors)
   - Hash-based lists (known benign files)

---

## Performance

The connector processes one message at a time, and waits for its result before it takes the next one.

It used to hand each message to a pool of worker threads and return right away. For pycti, a message is then done as soon as it is handed over: the work was marked as successful in OpenCTI before the enrichment ran, and the errors of the workers were never reported. A failure was only visible in the connector logs. Processing the message in the callback lets pycti report an error in OpenCTI, with its reason, and mark the work as failed.

To process more messages in parallel, run several instances of the connector with the same `CONNECTOR_ID`: they consume the same queue, and each message goes to one of them.

`HYGIENE_MAX_WORKERS` is deprecated and ignored. It is still accepted, so existing configurations keep working, and a warning is logged at startup when it is set.

### Performance Metrics

The connector logs statistics every 100 processed messages:
- Total messages processed
- Total warning list hits
- Processing errors
- Average processing time per message

---

## Debugging

Enable debug logging by setting `CONNECTOR_LOG_LEVEL=debug` to see:
- Warning list matches
- Score adjustments
- Label applications
- Processing statistics

Common issues:
- **Slow Processing**: Run several instances of the connector with the same `CONNECTOR_ID`
- **Missing Matches**: Enable `HYGIENE_WARNINGLISTS_SLOW_SEARCH` for thorough matching

---

## Additional Information

- [MISP Warning Lists Repository](https://github.com/MISP/misp-warninglists)
- Warning lists are automatically updated from the MISP project
- Labels and colors are configurable to match your organization's taxonomy
