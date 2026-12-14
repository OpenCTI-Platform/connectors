# OpenCTI Cybersixgill Connector

| Status | Date | Comment |
|--------|------|---------|
| Community | -    | -       |

The Cybersixgill Darkfeed connector imports threat intelligence data from Cybersixgill's underground monitoring platform into OpenCTI.

## Table of Contents

- [OpenCTI Cybersixgill Connector](#opencti-cybersixgill-connector)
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

[Cybersixgill](https://www.cybersixgill.com/) provides real-time threat intelligence from the deep and dark web. The Darkfeed provides IOCs (Indicators of Compromise) automatically extracted from Cybersixgill's comprehensive collection of underground sources.

This connector imports IOCs including file hashes, IP addresses, domains, and URLs, providing early warning of emerging threats from underground sources. The data includes:

- Compromised domains
- Domains sold on dark web
- Malware file links
- Malware hashes
- Malicious C&C IPs

## Installation

### Requirements

- OpenCTI Platform >= 7.261210.0
- Cybersixgill Client ID and Client Secret (contact Cybersixgill for access)

## Configuration variables

Find all the configuration variables available here: [Connector Configurations](./__metadata__/CONNECTOR_CONFIG_DOC.md)

_The `opencti` and `connector` options in the `docker-compose.yml` and `config.yml` are the same as for any other connector.
For more information regarding variables, please refer to [OpenCTI's documentation on connectors](https://filigran.io/docs/deploy/integrations/how-they-run/)._

## Deployment

### Docker Deployment

Build the Docker image:

```bash
docker build -t opencti/connector-cybersixgill:latest .
```

Configure the connector in `docker-compose.yml`:

```yaml
  connector-cybersixgill:
    image: opencti/connector-cybersixgill:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      #- CONNECTOR_ID=ChangeMe # optional (default: 4a843046-945d-4855-94ce-ead2bf5c8710)
      - CONNECTOR_SCOPE=cybersixgill
      - CONNECTOR_LOG_LEVEL=info
      - CONNECTOR_DURATION_PERIOD=PT5M
      - CYBERSIXGILL_CLIENT_ID=ChangeMe
      - CYBERSIXGILL_CLIENT_SECRET=ChangeMe
      - CYBERSIXGILL_CREATE_OBSERVABLES=true
      - CYBERSIXGILL_CREATE_INDICATORS=true
      - CYBERSIXGILL_FETCH_SIZE=2000
      - CYBERSIXGILL_ENABLE_RELATIONSHIPS=true
    restart: always
```

Start the connector:

```bash
docker compose up -d
```

### Manual Deployment

1. Create `config.yml` based on `config.yml.sample`.

2. Install dependencies:

```bash
pip3 install -r requirements.txt
```

3. Start the connector:

```bash
python3 main.py
```

## Usage

The connector runs automatically at the interval defined by `CONNECTOR_DURATION_PERIOD`. To force an immediate run:

**Data Management → Ingestion → Connectors**

Find the connector and click the refresh button to reset the state and trigger a new data fetch.

## Behavior

The connector fetches IOCs from Cybersixgill Darkfeed and imports them as STIX 2.1 objects.

### Data Flow

```mermaid
graph LR
    subgraph Cybersixgill
        direction TB
        API[Darkfeed API]
        Underground[Deep/Dark Web Sources]
    end

    subgraph OpenCTI
        direction LR
        Identity[Identity - Cybersixgill]
        Indicator[Indicator]
        Observable[Observable]
        Relationship[Relationship]
    end

    Underground --> API
    API --> Identity
    API --> Indicator
    API --> Observable
    Indicator -- based-on --> Observable
```

### Entity Mapping

| Cybersixgill Data              | OpenCTI Entity      | Description                                          |
|--------------------------------|---------------------|------------------------------------------------------|
| File Hash (MD5, SHA1, SHA256)  | File Observable     | Malware samples from underground sources             |
| File Hash                      | Indicator           | STIX indicator with pattern                          |
| IP Address                     | IPv4-Addr/IPv6-Addr | C&C servers, malicious infrastructure                |
| Domain                         | Domain-Name         | Compromised/malicious domains                        |
| URL                            | URL                 | Phishing links, malware distribution                 |
| -                              | Identity            | "Cybersixgill" as author                             |
| -                              | Relationship        | `based-on` between Indicator and Observable          |

### Processing Details

1. **Authentication**:
   - Authenticates with Cybersixgill API using Client ID and Client Secret
   - Maintains session for API calls

2. **Indicator Import**:
   - Fetches indicators in configurable batch sizes (`fetch_size`)
   - Processes each indicator based on type (hash, IP, domain, URL)

3. **Observable Creation** (when `create_observables=true`):
   - Creates appropriate STIX Cyber Observable based on indicator type:
     - `file:hashes.*` → File Observable
     - `ipv4-addr:value` → IPv4-Addr Observable
     - `ipv6-addr:value` → IPv6-Addr Observable
     - `domain-name:value` → Domain-Name Observable
     - `url:value` → URL Observable

4. **Indicator Creation** (when `create_indicators=true`):
   - Creates STIX Indicator with:
     - STIX pattern matching the observable
     - Confidence score from Cybersixgill
     - Labels and external references

5. **Relationship Creation** (when `enable_relationships=true`):
   - Creates `based-on` relationships between Indicators and Observables
   - Links related entities from the same intelligence

6. **Author Identity**:
   - All objects created by this connector reference "Cybersixgill" organization identity

## Debugging

Enable verbose logging:

```env
CONNECTOR_LOG_LEVEL=debug
```

Common issues:
- **Authentication failures**: Verify Client ID and Client Secret
- **API rate limits**: Increase `CONNECTOR_DURATION_PERIOD` if hitting limits
- **Large batch sizes**: Reduce `CYBERSIXGILL_FETCH_SIZE` if experiencing timeouts

### Support

For assistance, bug reports, or feature requests:

- **Support Portal**: https://www.cybersixgill.com/contact-us/
- **Email**: support@cybersixgill.com

## Additional information

### Data Sources

Cybersixgill collects intelligence from:
- Deep and dark web forums
- Marketplaces
- Paste sites
- Social media
- Messaging platforms

### Recommended Configuration

| Deployment   | Interval    | Fetch Size | Notes              |
|--------------|-------------|------------|--------------------|
| Production   | 300-600s    | 2000       | Standard setup     |
| High-volume  | 600-900s    | 5000       | For large deployments |
| Testing      | 60s         | 100        | For development    |

### Use Cases

- Automated IOC integration into security infrastructure
- Threat hunting within your network
- Understanding emerging malware trends, tactics, techniques, and procedures
- Machine-to-machine threat blocking with no human involvement

### API Documentation

Refer to Cybersixgill's official API documentation for detailed endpoint specifications (requires customer access).
