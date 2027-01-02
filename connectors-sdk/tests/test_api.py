# pragma: no cover # Do not compute coverage on test files
"""Offer tests for the root public API."""

import connectors_sdk as root_api


def test_root_public_api_is_valid():
    """Test that features are not removed by mistake."""
    # Given the feature name
    # Then it should all be present
    imports = {
        "BaseConnectorSettings",
        "BaseExternalImportConnectorSettings",
        "BaseInternalEnrichmentConnectorSettings",
        "BaseInternalExportFileConnectorSettings",
        "BaseInternalImportFileConnectorSettings",
        "BaseInternalHuntConnectorSettings",
        "BaseStreamConnectorSettings",
        "BaseConfigModel",
        "BaseExternalImportConnectorConfig",
        "BaseInternalEnrichmentConnectorConfig",
        "BaseInternalExportFileConnectorConfig",
        "BaseInternalImportFileConnectorConfig",
        "BaseInternalHuntConnectorConfig",
        "BaseInternalHuntPlatformConfig",
        "BaseStreamConnectorConfig",
        "ConfigError",
        "ConfigValidationError",
        "ExternalImportConnectorState",
        "DatetimeFromIsoString",
        "Deprecate",
        "DeprecatedField",
        "ExternalImportConnector",
        "ConnectorLoggerAdapter",
        "get_logger",
        "configure_logging",
        "BaseDataProcessor",
        "InternalEnrichmentConnector",
        "BaseEnrichmentProcessor",
        "EnrichmentMessage",
        "InternalHuntConnector",
        "ListFromString",
        "BaseClientApi",
        "RateLimit",
        "ApiClientError",
        "ApiForbiddenError",
        "ApiUnauthorizedError",
        "ApiNotFoundError",
        "ApiRateLimitError",
        "ApiServerError",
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
        "report_connector_errors",
    }
    missing = imports - set(root_api.__all__)
    extra = set(root_api.__all__) - imports
    assert not missing, f"Missing features in root public api: {missing}"
    assert not extra, f"Unexpected features in root public api: {extra}"
