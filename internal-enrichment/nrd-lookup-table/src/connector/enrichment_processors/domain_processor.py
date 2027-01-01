"""Label domain names and hostnames that were registered recently."""

from connector.settings import ConnectorSettings
from connectors_sdk import (
    BaseEnrichmentProcessor,
    EnrichmentMessage,
    ProviderApiConnectionError,
)
from connectors_sdk.models import BaseIdentifiedObject, DomainName, Hostname
from nrd_table import DOWNLOAD_ERRORS, NrdTables, registered_domain


class DomainProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a domain name or a hostname from the NRD Lookup Table."""

    handled_entity_types = frozenset({"Domain-Name", "Hostname"})

    def post_init(self) -> None:
        self.tables = NrdTables()

    def collect(self, message: EnrichmentMessage) -> int | None:
        """Return the window the domain was registered in: 7, 30, 60 or `None`.

        Raises:
            ProviderApiConnectionError: If the tables cannot be downloaded.
        """
        domain = registered_domain(message.stix_entity.value)
        if not domain:
            return None
        try:
            days = self.tables.window(domain)
        except DOWNLOAD_ERRORS as err:
            raise ProviderApiConnectionError(
                "The NRD Lookup Table is not available"
            ) from err
        if self.tables.error:
            self.logger.warning(
                "Table refresh failed, using the previous copy",
                meta={"error": self.tables.error},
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
