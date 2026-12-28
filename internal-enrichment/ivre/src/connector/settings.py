from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `INTERNAL_ENRICHMENT`.
    """

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="694c152a-6bfa-4444-9986-5171a691a26b",
    )
    name: str = Field(
        description=(
            "The name of the connector. It is also used as the name of the "
            "Organization representing the IVRE instance in OpenCTI."
        ),
        default="IVRE",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=[
            "autonomous-system",
            "domain-name",
            "ipv4-addr",
            "ipv6-addr",
            "mac-addr",
            "x509-certificate",
        ],
    )


class IvreConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the `IvreConnector`.
    """

    db_url: SecretStr | None = Field(
        description=(
            "IVRE database URL (e.g. 'mongodb://host/ivre' or 'http://user:password@host/cgi'). "
            "Defaults to the DB setting of the IVRE configuration, if any."
        ),
        default=None,
    )
    db_url_data: SecretStr | None = Field(
        description=(
            "IVRE data (MaxMind) database URL (e.g. 'maxmind:///usr/share/ivre/geoip'). "
            "Defaults to the DB_DATA setting of the IVRE configuration, if any."
        ),
        default=None,
    )
    db_url_passive: SecretStr | None = Field(
        description=(
            "IVRE passive database URL. "
            "Defaults to the DB_PASSIVE setting of the IVRE configuration, if any."
        ),
        default=None,
    )
    db_url_scans: SecretStr | None = Field(
        description=(
            "IVRE scans (Nmap) database URL. "
            "Defaults to the DB_NMAP setting of the IVRE configuration, if any."
        ),
        default=None,
    )
    use_data: bool = Field(
        description="Enrich observables with the IVRE data (MaxMind) database.",
        default=True,
    )
    use_passive: bool = Field(
        description="Enrich observables with the IVRE passive database.",
        default=True,
    )
    use_passive_as: bool = Field(
        description="Use the IVRE passive database to enrich Autonomous-System observables.",
        default=True,
    )
    use_passive_domain: bool = Field(
        description="Use the IVRE passive database to enrich Domain-Name observables.",
        default=True,
    )
    use_scans: bool = Field(
        description="Enrich observables with the IVRE scans (Nmap) database.",
        default=True,
    )
    use_scans_as: bool = Field(
        description="Use the IVRE scans database to enrich Autonomous-System observables.",
        default=False,
    )
    use_scans_domain: bool = Field(
        description="Use the IVRE scans database to enrich Domain-Name observables.",
        default=False,
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="The maximal TLP of the observable being enriched.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include `InternalEnrichmentConnectorConfig` and `IvreConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    ivre: IvreConfig = Field(default_factory=IvreConfig)
