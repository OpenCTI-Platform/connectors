"""Offer a package to develop OpenCTI Connectors."""

import importlib.metadata

from connectors_sdk.client.base_client_api import BaseClientApi
from connectors_sdk.client.exceptions import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
)
from connectors_sdk.client.rate_limit import RateLimit
from connectors_sdk.connectors.external_import.base_data_processor import (
    BaseDataProcessor,
)
from connectors_sdk.connectors.external_import.external_import_connector import (
    ExternalImportConnector,
)
from connectors_sdk.connectors.external_import.report_connector_errors import (
    report_connector_errors,
)
from connectors_sdk.connectors.internal_enrichment.base_enrichment_processor import (
    BaseEnrichmentProcessor,
)
from connectors_sdk.connectors.internal_enrichment.enrichment_message import (
    EnrichmentMessage,
)
from connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector import (
    InternalEnrichmentConnector,
)
from connectors_sdk.connectors.internal_hunt.internal_hunt_connector import (
    InternalHuntConnector,
)
from connectors_sdk.exceptions.connector_errors import (
    ConnectorError,
    Criticity,
    DataConversionError,
    DataError,
    DataNotFoundError,
    OctiError,
    OctiUnreachableError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
    UnknownError,
)
from connectors_sdk.exceptions.error_store import ErrorStore
from connectors_sdk.logger import (
    ConnectorLoggerAdapter,
    configure_logging,
    get_logger,
)
from connectors_sdk.settings.annotated_types import (
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.settings.base_settings import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    BaseInternalExportFileConnectorConfig,
    BaseInternalExportFileConnectorSettings,
    BaseInternalHuntConnectorConfig,
    BaseInternalHuntConnectorSettings,
    BaseInternalHuntPlatformConfig,
    BaseInternalImportFileConnectorConfig,
    BaseInternalImportFileConnectorSettings,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
)
from connectors_sdk.settings.deprecations import (
    Deprecate,
    DeprecatedField,
)
from connectors_sdk.settings.exceptions import (
    ConfigError,
    ConfigValidationError,
)
from connectors_sdk.states.states import ExternalImportConnectorState


def _read_version() -> str:
    """Return the version of the installed `connectors-sdk` distribution.

    The version is only set at release time, in the package metadata, so it
    is read from there rather than hard-coded.

    Returns:
        The installed version, or `0.0.0` when the SDK is imported from a
        source tree that is not installed.
    """
    try:
        return importlib.metadata.version("connectors-sdk")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"


__version__ = _read_version()

__all__ = [
    # Logger
    "ConnectorLoggerAdapter",
    "configure_logging",
    "get_logger",
    # HTTP Client
    "BaseClientApi",
    "RateLimit",
    "ApiClientError",
    "ApiForbiddenError",
    "ApiNotFoundError",
    "ApiRateLimitError",
    "ApiServerError",
    "ApiUnauthorizedError",
    # Base Settings
    "BaseConnectorSettings",
    "BaseExternalImportConnectorSettings",
    "BaseInternalEnrichmentConnectorSettings",
    "BaseInternalExportFileConnectorSettings",
    "BaseInternalImportFileConnectorSettings",
    "BaseInternalHuntConnectorSettings",
    "BaseStreamConnectorSettings",
    # Base Configs
    "BaseConfigModel",
    "BaseExternalImportConnectorConfig",
    "BaseInternalEnrichmentConnectorConfig",
    "BaseInternalExportFileConnectorConfig",
    "BaseInternalImportFileConnectorConfig",
    "BaseInternalHuntConnectorConfig",
    "BaseInternalHuntPlatformConfig",
    "BaseStreamConnectorConfig",
    # Exceptions
    "ConfigError",
    "ConfigValidationError",
    # Standardized connector errors
    "Criticity",
    "ConnectorError",
    "UnknownError",
    "ProviderApiError",
    "ProviderApiAuthenticationError",
    "ProviderApiAuthorizationError",
    "ProviderApiNotFoundError",
    "ProviderApiRateLimitError",
    "ProviderApiServerError",
    "ProviderApiTimeoutError",
    "ProviderApiConnectionError",
    "ProviderApiInvalidResponseError",
    "ProviderApiUnknownError",
    "OctiError",
    "OctiUnreachableError",
    "DataError",
    "DataNotFoundError",
    "DataConversionError",
    "ErrorStore",
    # Annotated types
    "DatetimeFromIsoString",
    "ListFromString",
    # Deprecations
    "Deprecate",
    "DeprecatedField",
    # Connector States
    "ExternalImportConnectorState",
    # Connector base classes
    "ExternalImportConnector",
    "BaseDataProcessor",
    "InternalEnrichmentConnector",
    "BaseEnrichmentProcessor",
    "EnrichmentMessage",
    "InternalHuntConnector",
    # Connector decorators
    "report_connector_errors",
]
