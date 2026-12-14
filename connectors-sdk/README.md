# Connectors SDK

The `connectors-sdk` project is a toolkit designed to simplify the development of connectors for various integrations on the OpenCTI platform. It provides models, exceptions, and utilities to streamline the process of building robust connectors.

## Quick Start

This section demonstrates how to quickly get started with the `connectors-sdk`. More complex examples and usage patterns can be found later in the documentation.

### Installation

To get started with the `connectors-sdk`, install it directly from the GitHub repository.  
Replace `<branch_or_tag>` with the branch or tag you wish to use. If you omit it, the main branch will be used.

``` bash
python -m pip install "connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git@<branch_or_tag>#subdirectory=connectors-sdk"
```

### Using Models

The SDK provides predefined models to represent data structures commonly used in connectors. These models help ensure consistency and reduce boilerplate code.  
You can use the models in your connector code as follows:

```python
from connectors_sdk.models import (
    IPV4Address,
    Organization,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)

# Create an IOC provider (Author)
author = OrganizationAuthor(name="Example Author")
# Create knowledge and activity objects and link them together
ip = IPV4Address(value="127.0.0.1", author=author, markings=[TLPMarking(level="amber+strict")])
org = Organization(name="Example Corp", author=author)
rel = Relationship(type="related-to", source=ip, target=org)
# Convert to OCTI extended STIX2 objects
for obj in [author, ip, org, rel]:
    stix_object = obj.to_stix2_object()
    print(stix_object)
```

### Using Exceptions

The SDK includes custom exceptions to handle errors gracefully. Use these exceptions to manage edge cases and improve the reliability of your connector.

See [docs/HOW-TO-Handle-errors-in-connectors.md](https://github.com/OpenCTI-Platform/connectors/blob/master/connectors-sdk/docs/HOW-TO-Handle-errors-in-connectors.md) for more details.

### Using Connector Base Classes

The SDK provides base classes that own the infrastructure of a connector (OpenCTI helper, run loop or
message listening, bundle sending, error handling). A connector only implements processors that fetch
data (`collect()`) and convert it to STIX (`transform()`).

| Connector type      | Base classes                                                           | Documentation |
| ------------------- | ---------------------------------------------------------------------- | ------------- |
| External import     | `ExternalImportConnector`, `BaseDataProcessor`                         | [External Import Specifications](../docs/02-external-import-specifications.md) |
| Internal enrichment | `InternalEnrichmentConnector`, `BaseEnrichmentProcessor`, `EnrichmentMessage` | [Internal Enrichment Specifications](../docs/03-internal-enrichment-specifications.md), [how to write an enrichment processor](docs/HOW_TO_Write_an_enrichment_processor.md), [how to migrate an enrichment connector](docs/HOW_TO_Migrate_an_enrichment_connector.md) |

### Documentation

You can generate full Read the Docs-style documentation using Sphinx. This will provide comprehensive information about the SDK's features, usage, and API.  
See [How to generate documentation](https://github.com/OpenCTI-Platform/connectors/blob/master/connectors-sdk/docs/HOW_TO_Generate_sphinx_doc.md) for more details on how to set up and use Sphinx for this project.

## Using the Connectors SDK in Your Connector

### Dependency Management

To use the `connectors-sdk`, add it as a dependency in your project.

You can add it to your `requirements.txt` or `pyproject.toml` file:

```text
    connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git@<octi_version>#subdirectory=connectors-sdk
```

#### Developing with the SDK Locally

To develop both the SDK and your connector at the same time, you can install the SDK in editable mode. This allows you to make changes to the SDK and see them reflected in your connector code without reinstalling.

Use a `pyproject.toml` file and install your connector using `pip install -e .`:

```toml
[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
# Poetry allows relative path dependencies.

[project]
name = "connector-using-sdk"
dynamic = ["version"]
description = "demo"
requires-python = ">=3.11, <3.13"

[tool.poetry]
version = "0.0.0"
packages = [{include = "connector_using_sdk"}]

[tool.poetry.dependencies]
connectors-sdk = {path = "../../connectors-sdk/", develop = true}
# NOTE: The 'develop' option is ignored by pip, but the relative path will work.
# For concurrent local development, you may use:
# pip install -e . && pip install -e ../../connectors-sdk/
# or use Poetry: pip install poetry && poetry install
```

### Unit Testing

When using the `connectors-sdk`, it is recommended to write unit tests for your code. Since the project is still under development, automated testing ensures stability and compatibility with future updates.

## How to Contribute

Contributions are welcome! To get started, refer to:

- [Contributing guidelines](https://github.com/OpenCTI-Platform/connectors/blob/master/connectors-sdk/docs/CONTRIBUTING.md)
- [TDRs](https://github.com/OpenCTI-Platform/connectors/tree/master/connectors-sdk/TDRs) to understand the technical decisions made in this project
- Documentation and HOW TO guides in the `docs` directory

These resources will help you understand the contribution process and coding standards.

### TO DO

- Implement all OpenCTI models.
- Implement factories to convert OpenCTI bundle payloads (e.g., OpenCTI-extended STIX2) to connectors-sdk models.
