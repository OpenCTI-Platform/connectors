"""Label domain names and hostnames that were registered recently."""

from urllib.error import HTTPError

from connector.settings import ConnectorSettings
from connectors_sdk import (
    BaseEnrichmentProcessor,
    EnrichmentMessage,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiUnknownError,
)
from connectors_sdk.models import BaseIdentifiedObject, DomainName, Hostname
from nrd_table import (
    CONNECTION_ERRORS,
    DOWNLOAD_ERRORS,
    NrdTables,
    registered_domain,
)


def to_provider_error(err: Exception) -> ProviderApiError:
    """Pick the standard error for a failed download of the tables."""
    if isinstance(err, HTTPError):
        if err.code == 429:
            return ProviderApiRateLimitError(
                "The daily download limit of the NRD Lookup Table is reached"
            )
        if err.code >= 500:
            return ProviderApiServerError("The NRD Lookup Table server failed")
        return ProviderApiUnknownError("The NRD Lookup Table download was refused")
    if isinstance(err, CONNECTION_ERRORS):
        return ProviderApiConnectionError("The NRD Lookup Table is not available")
    return ProviderApiInvalidResponseError("The NRD Lookup Table files are not valid")


class DomainProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a domain name or a hostname from the NRD Lookup Table."""

    handled_entity_types = frozenset({"Domain-Name", "Hostname"})

    def post_init(self) -> None:
        self.tables = NrdTables()

    def collect(self, message: EnrichmentMessage) -> int | None:
        """Return the window the domain was registered in: 7, 30, 60 or `None`.

        Raises:
            ProviderApiError: If the tables cannot be downloaded or are not valid.
        """
        domain = registered_domain(message.stix_entity.value)
        if not domain:
            return None
        try:
            days = self.tables.window(domain)
        except DOWNLOAD_ERRORS as err:
            raise to_provider_error(err) from err
        if self.tables.error:
            self.logger.warning(
                "Table refresh failed, using the previous copy",
                meta={"error": str(self.tables.error)},
            )
        return days

    def transform(
        self, data: int | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Put the label on the entity."""
        if data is None:
            return []
        entity_class = (
            Hostname if message.stix_entity.type == "hostname" else DomainName
        )
        return [
            entity_class(
                value=message.stix_entity.value,
                labels=[f"newly-registered-{data}d"],
            )
        ]
