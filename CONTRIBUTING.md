---
version: 1.0
category: Documentation
audience: Partners, Customers, Community Contributors, Internal Team Members
maintainers: XTM Integrations Team
last updated: January 2026
status: Accepted
---

# OpenCTI Connector Development Guidelines

## Table of Contents

- [OpenCTI Connector Development Guidelines](#opencti-connector-development-guidelines)
  - [Table of Contents](#table-of-contents)
  - [Introduction](#introduction)
    - [What is a Connector?](#what-is-a-connector)
    - [Connector Types Covered](#connector-types-covered)
    - [What is a verified connector?](#what-is-a-verified-connector)
  - [Prerequisites](#prerequisites)
    - [Technical Requirements](#technical-requirements)
    - [Knowledge Requirements](#knowledge-requirements)
    - [Development Environment](#development-environment)
    - [Mise (Development Tooling \& Task Runner)](#mise-development-tooling--task-runner)
  - [Getting Started](#getting-started)
    - [Quick Start](#quick-start)
    - [Initial Setup](#initial-setup)
    - [Creating a New Connector](#creating-a-new-connector)
      - [Choosing the Right Template](#choosing-the-right-template)
    - [Understanding the Template Structure](#understanding-the-template-structure)
  - [Documentation Structure](#documentation-structure)
    - [Core Documentation](#core-documentation)
    - [Connector-Type Specific Guidelines](#connector-type-specific-guidelines)
  - [Quick Overview](#quick-overview)
    - [Common Implementation Guidelines](#common-implementation-guidelines)
      - [Configuration with Pydantic](#configuration-with-pydantic)
      - [Using the Connectors SDK](#using-the-connectors-sdk)
      - [Logging](#logging)
      - [Sending Data to OpenCTI](#sending-data-to-opencti)
    - [Connector-Type Specific Guidelines](#connector-type-specific-guidelines-1)
    - [Code Quality Standards](#code-quality-standards)
    - [Linting Requirements](#linting-requirements)
    - [STIX 2.1 Compliance](#stix-21-compliance)
    - [Testing Requirements](#testing-requirements)
    - [Docker Standards](#docker-standards)
    - [Documentation Standards](#documentation-standards)
  - [Getting Help](#getting-help)
    - [Resources](#resources)
    - [Community Support](#community-support)
    - [Contributing](#contributing)
  - [Quick Reference](#quick-reference)

## Introduction

Welcome to the OpenCTI Connector Development Guidelines. This documentation provides comprehensive guidance for
developing high-quality connectors that integrate seamlessly with the OpenCTI platform.

OpenCTI connectors enable integration with external threat intelligence sources, enrichment services, and data streaming
platforms. These guidelines ensure consistency, maintainability, and reliability across all connectors in the OpenCTI
ecosystem.

### What is a Connector?

Connectors are standalone Python applications that interact with OpenCTI through the platform's API and messaging
infrastructure. They extend OpenCTI's capabilities by:

- **Importing threat intelligence** from external sources
- **Enriching existing data** with additional context
- **Streaming events** to external platforms in real-time
- **Processing files** for import/export operations

### Connector Types Covered

This documentation covers three primary connector types:

| Type                    | Purpose                                                  | Use Cases                                                       |
|-------------------------|----------------------------------------------------------|-----------------------------------------------------------------|
| **External Import**     | Fetch data from external sources and import into OpenCTI | Threat feeds, OSINT sources, vendor APIs                        |
| **Internal Enrichment** | Enrich entities within OpenCTI with additional data      | IP/domain reputation, vulnerability enrichment, entity analysis |
| **Stream**              | Listen to OpenCTI events and sync to external platforms  | SIEM integration, ticketing systems, real-time synchronization  |

### What is a verified connector?

Verified connectors are connectors that have been reviewed and validated by the Integrations Engineering and Product teams. 
They meet all the requirements described in this document, are available for installation directly from the 
OpenCTI catalog, and are fully operable by Filigran's teams, who can investigate and work on them when needed. 

Verified connectors are also end-to-end tested by the Product team so, if your connector requires specific credentials 
to be tested, please let us know on [Slack](https://filigran-community.slack.com/archives/C06CC3T5Z37) and we will get 
back to you privately to figure out the best way to move forward together.

>To be eligible for Verified status, a connector must comply with every guideline defined in this contributing guide.

## Prerequisites

Before starting connector development, ensure you have:

### Technical Requirements

- **Python 3.11 or 3.12** installed
- [**Docker**](https://docs.docker.com/engine/install/) and [**Docker Compose**](https://docs.docker.com/compose/install/) for containerization
- **Git** for version control
- Access to a **running OpenCTI instance** (v6.8.12 or higher)
- **API credentials** for the external service you're integrating

### Knowledge Requirements

- Proficiency in **Python programming**
- Understanding of **STIX 2.1 specification** ([OASIS STIX 2.1 Spec](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html))
- Familiarity with **Docker** and containerization concepts
- Basic understanding of **message queues** (RabbitMQ)
- Experience with **RESTful APIs**

### Development Environment

You can develop connectors using either:

1. **Docker Environment** (Recommended for production-like testing)
    - Requires Docker Compose knowledge
    - Best for integration testing
    - See [Docker Setup Guide](./docs/01-common-implementation.md#docker-environment)

2. **Local Environment** (Recommended for development)
    - Faster iteration cycle
    - Easier debugging
    - See [Local Setup Guide](./docs/01-common-implementation.md#local-environment)

### Mise (Development Tooling & Task Runner)

This repository uses [mise](https://mise.jdx.dev/) as a polyglot tool version manager and task runner. Mise
automatically installs the required development tools (Python, uv, ruff, pre-commit, etc.) and provides shared tasks
for common workflows like building Docker images and generating config schemas.

#### Installation

```bash
# macOS
brew install mise

# or via the official installer (Linux/macOS)
curl https://mise.run | sh
```

Then activate mise in your shell (add to `~/.zshrc` or `~/.bashrc`):

```bash
eval "$(mise activate zsh)"  # or bash/fish
```

#### Setup

Once installed, navigate to the repository root and let mise install all required tools:

```bash
cd connectors
mise install
```

This reads `.mise/config.toml` and installs the declared tools (uv, ruff, pre-commit, gh, etc.) at the correct
versions.

#### Available Tasks

List all available tasks:

```bash
mise tasks
```

Key tasks included:

| Task | Alias | Description |
|------|-------|-------------|
| `build_docker` | `build`, `b` | Build the connector Docker image |
| `push_docker` | `push`, `p` | Push the image to the local registry |
| `generate_config_schema` | `gs` | Generate JSON schema from connector settings |
| `global_manifest` | — | Regenerate the global manifest file |

Run a task from inside a connector directory:

```bash
cd external-import/misp
mise run build        # or: mise run b
mise run gs
```

On your machine, `gs` installs the `connectors-sdk/` of your checkout, so schemas
include SDK changes that are not merged yet. CI does the same: the Config Schema
check of your pull request and the manifest build both use the `connectors-sdk/` of
the commit they run on. Run `SDK_SOURCE=git mise run gs` to generate the schema
against the SDK of GitHub `master` instead.

> **Note:** Docker-related tasks (`build_docker`, `push_docker`) are designed for a local
> development setup based on [OpenCTI-Platform/docker](https://github.com/OpenCTI-Platform/docker) (Docker Compose)
> with a **local registry service** included in the stack (default: `registry:5000`). The build task tags images for
> this registry, and push sends them there.
> If your registry address differs, override it via the `DOCKER_REGISTRY` environment variable.

#### Local Configuration

User-specific settings (paths, registries, env vars) should go in `.mise/config.local.toml`, which is git-ignored:

```toml
# .mise/config.local.toml (not committed)
[env]
DOCKER_REGISTRY = "localhost:5000"  # override if your registry differs
```

You can also add personal tasks in `.mise/tasks/local/` (also git-ignored).

#### Adding New Tasks

Shared tasks live in `.mise/tasks/` as shell scripts with `#MISE` directives at the top:

```bash
#!/usr/bin/env bash
#MISE description="My new task"
#MISE alias=["mytask"]
#MISE dir="{{cwd}}"

set -euo pipefail
# task logic here
```

See the [mise task documentation](https://mise.jdx.dev/tasks/) for the full directive reference.

## Getting Started

### Quick Start

1. **Identify your connector type** based on your use case
2. **Set up your development environment** (Docker or local)
3. **Use the connector creation script** to generate boilerplate code
4. **Review the appropriate specification document** for your connector type
5. **Implement your connector logic**
6. **Test thoroughly** following testing guidelines
7. **Submit a pull request** for review

### Initial Setup

```bash
# Fork and clone the repository
git clone https://github.com/YOUR-USERNAME/connectors.git
cd connectors
git remote add upstream https://github.com/OpenCTI-Platform/connectors.git

# Create a branch for your connector
git checkout -b feature/my-connector-name
```

### Creating a New Connector

#### Choosing the Right Template

The fastest way to start is using the provided script:

```bash
cd templates
sh create_connector_dir.sh -t <TYPE> -n <NAME>
```

Where:

- `<TYPE>` is one of: external-import, internal-enrichment, stream
- `<NAME>` is your connector's name (e.g., my-threat-feed)

This creates a complete connector structure with:

- Pre-configured settings and configuration files
- Standardized directory structure
- Template implementation code
- Testing framework setup
- Docker deployment files
- Metadata files for documentation

The othrer option is to manually copy the template folder for your connector type:

- Navigate to the `templates/` folder and copy the appropriate template for your connector type:

- Or you can use command lines

```bash
# For External Import connector
cp -r templates/external-import external-import/my-connector

# For Internal Enrichment connector
cp -r templates/internal-enrichment internal-enrichment/my-connector

# For Stream connector
cp -r templates/stream stream/my-connector
```


### Understanding the Template Structure

All connectors follow this standardized structure:

```
my-connector/
├── __metadata__/                 # Connector metadata for catalog
│   ├── connector_manifest.json   # Connector information
│   └── logo.png                  # Connector logo (optional)
├── src/                          # Source code
│   ├── connector/                # Main connector logic
│   │   ├── __init__.py
│   │   ├── settings.py           # Configuration and validation (Pydantic)
│   │   ├── state.py              # Persisted checkpoints (ExternalImportConnectorState)
│   │   └── data_processors/      # One processor per data type (collect + transform)
│   │       ├── __init__.py
│   │       ├── reports_processor.py
│   │       └── vulnerabilities_processor.py
│   ├── template_client/          # External API client
│   │   ├── __init__.py
│   │   ├── api_client.py         # API interaction logic
│   │   └── models.py             # Raw API response models
│   ├── main.py                   # Entry point (wires settings/state/processors)
│   └── requirements.txt          # Python dependencies
├── tests/                        # Test suite
│   ├── tests_connector/
│   │   ├── data_processors/
│   │   ├── test_settings.py
│   │   └── test_state.py
│   ├── conftest.py
│   └── test-requirements.txt
├── .dockerignore             
├── config.yml.sample             # Sample configuration
├── docker-compose.yml            # Docker Compose configuration
├── Dockerfile                    # Container definition
├── entrypoint.sh                 # Container entry point
└── README.md                     # Connector documentation
```

## Documentation Structure

This guide is organized into multiple documents:

### Core Documentation

**[Common Implementation Guidelines](./docs/01-common-implementation.md)** (Start here!)
- Environment setup (Docker & Local)
- Directory structure and file organization
- Using the connectors-sdk
- Configuration management with Pydantic
- STIX 2.1 object creation
- Logging best practices
- Connector scopes and entity handling
- State management
- Error handling patterns
- Working with the OpenCTI helper

### Connector-Type Specific Guidelines

**[External Import Connector Specifications](./docs/02-external-import-specifications.md)**
- Connector architecture
- Auto backpressure, Scheduling and Execution
- Work initialization and tracking
- State management for incremental imports
- Data deduplication strategies
- Import history and dates
- Rate limiting and API quotas
- Incremental import strategies
- Connector Run and Terminate
- Best practices for data mapping and transformation

**[Internal Enrichment Connector Specifications](./docs/03-internal-enrichment-specifications.md)**
- Event-driven architecture
- Entity scope validation
- TLP marking handling
- Playbook compatibility requirements
- Enrichment patterns and best practices
- Bundle handling for enrichment

**[Stream Connector Specifications](./docs/04-stream-specifications.md)**
- Live stream listening
- Event type handling (create/update/delete)
- Stream ID configuration
- Real-time synchronization patterns
- Error recovery and reconnection
- Backpressure handling

**[Code Quality & Standards](./docs/05-code-quality-standards.md)**
- Code style requirements
- Pylint configuration and custom plugins
- STIX 2.1 compliance validation
- Testing requirements and frameworks
- Docker and deployment standards
- Documentation requirements
- Security best practices
- Performance guidelines

## Quick Overview

### Common Implementation Guidelines

All connector types share common implementation patterns:

#### Configuration with Pydantic

All connectors use **Pydantic models** for configuration validation:

```python
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
)
from pydantic import Field, HttpUrl, SecretStr


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    id: str = Field(
        description="The unique identifier of the connector.",
        default="my-connector-uuid",  # replace with a valid UUIDv4
    )
    name: str = Field(default="My Connector")


class MyConnectorConfig(BaseConfigModel):
    api_base_url: HttpUrl = Field(description="API base URL.")
    api_key: SecretStr = Field(description="API key for authentication.")


class ConnectorSettings(BaseExternalImportConnectorSettings):
    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    my_connector: MyConnectorConfig = Field(default_factory=MyConnectorConfig)
```

The example inherits the external import settings base. For another connector type, use the
`Base<Type>ConnectorSettings` matching it (for example `BaseInternalEnrichmentConnectorSettings`).

#### Using the Connectors SDK

The connectors-sdk project is a toolkit designed to simplify the development of connectors for various integrations on the OpenCTI platform. It provides models, exceptions, and utilities to streamline the process of building robust connectors.

> [!NOTE]
> Note that not all OpenCTI models are available in the connectors-sdk and some may be missing. We recommend using the connectors-sdk models whenever possible for models that are available. 
>We do our best to complete the connectors-sdk with missing models.

Example of creating a STIX indicator object using the connectors-sdk:

```python
from connectors_sdk.models import Indicator, OrganizationAuthor, TLPMarking

author = OrganizationAuthor(name="My Source")
tlp_marking = TLPMarking(level="green")

indicator = Indicator(
    name="Malicious IP",
    pattern="[ipv4-addr:value = '192.0.2.1']",
    pattern_type="stix",
    valid_from="2026-01-01T00:00:00Z",
    markings=[tlp_marking],
    author=author,
    score=75,
)
stix_indicator = indicator.to_stix2_object()
```

#### Logging

Always use the helper's logger:

```python
self.helper.connector_logger.info("Processing started", {"entity_id": entity_id})
self.helper.connector_logger.error("Failed to connect", {"error": str(e)})
```

#### Sending Data to OpenCTI

Standard pattern for sending STIX bundles:

```python
# Create bundle
stix_objects_bundle = self.helper.stix2_create_bundle(stix_objects)

# Send to OpenCTI
bundles_sent = self.helper.send_stix2_bundle(
    stix_objects_bundle,
    work_id=work_id,
    cleanup_inconsistent_bundle=True,
)
```

### Connector-Type Specific Guidelines

Each connector type has specific requirements and patterns. See the dedicated documentation:

- **External Import**: Focus on scheduled execution, state persistence, and incremental imports
- **Internal Enrichment**: Focus on event handling, scope validation, and playbook compatibility
- **Stream**: Focus on real-time event processing and external platform synchronization

### Code Quality Standards

All connectors must meet these quality standards:

### Linting Requirements

- **Pass pylint** with repository `.pylintrc` configuration
- **Use custom STIX plugin** to ensure proper STIX ID generation
- **Format with black** and **isort** before committing
- **Flake8 Basic Linting** for only fatal/convention errors are enforced (all E and W codes are ignored).

```bash
# Install dependencies
cd shared/pylint_plugins/check_stix_plugin
pip install -r requirements.txt

# Run pylint with custom plugin
cd shared/pylint_plugins/check_stix_plugin
PYTHONPATH=. python -m pylint <path_to_connector> --load-plugins linter_stix_id_generator

# Format code
black <path_to_connector>
isort --profile black <path_to_connector>

# Basic linting with flake8
flake8 --ignore=E,W .
```
> [!IMPORTANT]  
> Ensure that you are at the root of the repository when running pylint to ensure the custom plugin is correctly loaded and applied to your connector code or when running the formatting tools to ensure they apply the correct configuration.

### STIX 2.1 Compliance

- Use **connectors-sdk models** for STIX object creation or using STIX 2.1 Python library
- Never create STIX objects without deterministic IDs
- Validate all STIX objects comply with STIX 2.1 specification
- Include proper relationships between objects

### Testing Requirements

- **Unit tests** for all core functionality
- Test configuration validation
- Test error handling paths

### Docker Standards

- Use **python:3.12-alpine** base image
- Minimize layer count and image size
- Include health checks where applicable
- Follow security best practices (non-root user, minimal packages)
- Document all environment variables

### Documentation Standards

- Complete **README.md** with:
    - Connector description and use cases
    - Setup and deployment instructions
    - Prerequisites and dependencies
    - Troubleshooting guide
- **Metadata file** (`connector_manifest.json`) with accurate information:
  - Name: 250 characters maximum 
  - Short Description: 250 characters maximum 
  - Description: No size limit 
  - Logo: Must be a square PNG or JPEG file, minimum 96x96 pixels
  - Use cases: Choose 1-3 values from
    - Adversary & Campaign Insights
    - Vulnerability & Exploit Awareness
    - Infrastructure & Attack Surface Visibility
    - Detection & Response Enablement
    - Fraud, Financial Crime & Cryptocurrency Monitoring
    - Brand, Digital Risk & Underground Exposure
    - Third-Party & Supply Chain Oversight
    - Cloud, SaaS & Platform Security
    - Geopolitical, Physical & Hybrid Risk Analysis
    - Market Vertical & Mission-Specific Intelligence
    - FIMI & Disinformation
    - Other
  - Solution categories: Choose 1-3 values from
    - Threat Intelligence Feed
    - Endpoint Detection & Response
    - SIEM & Security Analytics
    - Malware Analysis & Sandbox
    - SOAR & Security Automation
    - Vulnerability & Exposure Management
    - Attack Surface Management
    - Network Security
    - Email Security
    - AI Security
    - Incident Response & Case Management
    - Digital Risk Protection
    - Governance, Risk & Compliance
    - Cloud Security
    - Enrichment & Reputation
    - Import, Export & Sharing
    - Other
  - License type:
    - Free
    - Commercial
  - Contact: Email address or GitHub profile URL of the maintainer
  - The remaining fields are optional and will be completed by the Integrations team during the verification process.
- **Configuration parameters with examples**
  - By using the template, settings is defined with Pydantic models, which allows you to include descriptions and examples for each configuration parameter. This information will be used to automatically generate documentation and provide clear guidance to users when configuring the connector.
  - To generate documentation, simply run `make connector_config_schema` in the root of the repository if you have `make` installed, or run the following command: `sh ./shared/tools/composer/generate_connectors_config_schemas/generate_connector_config_json_schema.sh`. These install `connectors-sdk` from GitHub `master`: if your change also touches `connectors-sdk/`, run `mise run gs` from the connector directory instead, which uses the SDK of your checkout.

   This will create a JSON schema file for your connector's configuration, which will be used to generate documentation and provide clear guidance to users when configuring the connector.
- **Inline code documentation** for complex logic
- **Type hints** for all function signatures

## Getting Help

### Resources

- **OpenCTI Documentation**: [https://filigran.io/docs/opencti/](https://filigran.io/docs/opencti/)
- **Connector Development Docs**: [https://filigran.io/docs/develop/build/connector/](https://filigran.io/docs/develop/build/connector/)
- **STIX 2.1 Specification**: [https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html)
- **OpenCTI Ecosystem**: [https://hub.filigran.io/cybersecurity-solutions/open-cti-integrations](https://hub.filigran.io/cybersecurity-solutions/open-cti-integrations)
- **Connectors SDK Documentation**: [connectors-sdk README](./connectors-sdk/README.md)

### Community Support

For questions and community help:

- **Slack Community**: [https://community.filigran.io](https://community.filigran.io)
- **GitHub Issues**: [https://github.com/OpenCTI-Platform/connectors/issues](https://github.com/OpenCTI-Platform/connectors/issues)
- **Open a documentation request**: [pre-filled documentation issue](https://github.com/OpenCTI-Platform/connectors/issues/new?template=3-documentation.yaml&title=docs%20%28contributing%20guide%29%3A%20)

### Contributing

When your connector is ready:

1. **Ensure all quality checks pass** (linting, tests, documentation)
2. **Test in a production-like environment**
3. **Follow the commit message convention** — individual commit messages should use the same [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) format as PR titles:
   ```
   type(scope?)!?: description (#123)
   ```
4. **Create a Pull Request** on the [connectors repository](https://github.com/OpenCTI-Platform/connectors)
   - PR titles **must** follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) format, enforced automatically by CI:
     ```
     type(scope?)!?: description (#123)
     ```
     - **type**: one of `feat`, `fix`, `chore`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `revert`
     - **scope**: optional — use the connector name or affected area (e.g. `alienvault`)
     - **description**: must start with a lowercase letter
     - **`(#123)`**: required — the linked issue number at the end
   - Examples:
     - `feat(alienvault): add pagination support (#42)`
     - `fix: resolve config loading issue (#99)`
     - `feat(misp)!: remove deprecated feed endpoint (#150)`
   - Describe the changes introduced by the PR
   - Reference any issues that will be closed upon merging, using the _Close_ keyword followed by the GitHub issue link
5. **Respond to review feedback** from maintainers
6. **Update documentation** as needed

> [!IMPORTANT]  
> When creating a Pull Request on this repository, ALWAYS create along with an associated GitHub issue describing the purpose of your contribution (what problem it fixes, what improvement it brings, or what new integration it provides).

Connectors that meet quality standards will be:

- Integrated into CI/CD pipelines
- Added to the OpenCTI Ecosystem catalog
- Available to the community via Docker Hub

---

## Quick Reference

| Need to...                     | See Document                                                           | Section              |
|--------------------------------|------------------------------------------------------------------------|----------------------|
| Set up development environment | [Common Implementation](./docs/01-common-implementation.md)            | Environment Setup    |
| Create STIX objects            | [Common Implementation](./docs/01-common-implementation.md)            | STIX Object Creation |
| Schedule periodic imports      | [External Import](./docs/02-external-import-specifications.md)         | Scheduling           |
| Handle enrichment events       | [Internal Enrichment](./docs/03-internal-enrichment-specifications.md) | Event Processing     |
| Listen to platform streams     | [Stream](./docs/04-stream-specifications.md)                           | Stream Listening     |
| Fix linting errors             | [Code Quality](./docs/05-code-quality-standards.md)                    | Linting              |
| Write tests                    | [Code Quality](./docs/05-code-quality-standards.md)                    | Testing              |
| Deploy with Docker             | [Code Quality](./docs/05-code-quality-standards.md)                    | Docker Standards     |

---

**Ready to start?** Proceed to [Common Implementation Guidelines](./docs/01-common-implementation.md) to begin developing
your connector.
