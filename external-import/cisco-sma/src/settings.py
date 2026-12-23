"""OpenCTI Cisco SMA connector settings module."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class CiscoSmaConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Cisco SMA connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="0985ecc3-28f3-4183-be8e-62adfcca46e3",
    )
    name: str = Field(
        description="The name of the connector.",
        default="CISCO-SMA",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Cisco sma"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=24),
    )


class CiscoSmaConfig(BaseConfigModel):
    """Settings specific to the Cisco SMA connector."""

    api_key: SecretStr = Field(description="Your Cisco SMA API key.")
    url: str = Field(
        description="Base URL for the Cisco SMA feeds.",
        default="https://panacea.threatgrid.eu/api/v3/feeds/",
    )
    interval: int | None = DeprecatedField(
        description="Run interval in hours.",
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=lambda hours: timedelta(hours=int(hours)),
    )
    ioc_score: int = Field(
        description="The score to be set on Indicators and Observables.",
        default=50,
    )
    marking: str = Field(
        description=(
            "TLP marking of the created entities. Available values: "
            "`TLP:WHITE`, `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, "
            "`TLP:AMBER+STRICT`, `TLP:RED`."
        ),
        default="TLP:AMBER+STRICT",
    )
    autorun_registry: bool = Field(
        description="Registry entry data derived from querying registry changes known for persistence.",
        default=False,
    )
    banking_dns: bool = Field(
        description="Banking Trojan Network Communications.",
        default=False,
    )
    dga_dns: bool = Field(
        description="DGA Domains with pseudo-randomly generated names.",
        default=False,
    )
    dll_hijacking_dns: bool = Field(
        description="Domains communicated to by samples leveraging DLL Sideloading and/or hijacking techniques.",
        default=False,
    )
    doc_net_com_dns: bool = Field(
        description="Document (PDF, Office) Network Communications.",
        default=False,
    )
    downloaded_pe_dns: bool = Field(
        description="Samples Downloading Executables Network Communications.",
        default=False,
    )
    dynamic_dns: bool = Field(
        description="Samples Leveraging Dynamic DNS Providers.",
        default=False,
    )
    irc_dns: bool = Field(
        description="Internet Relay Chat (IRC) Network Communications.",
        default=False,
    )
    modified_hosts_dns: bool = Field(
        description="Modified Windows Hosts File Network Communications.",
        default=False,
    )
    parked_dns: bool = Field(
        description="Parked Domains resolving to RFC1918, Localhost and Broadcast Addresses.",
        default=False,
    )
    public_ip_check_dns: bool = Field(
        description="Check For Public IP Address Network Communications.",
        default=False,
    )
    ransomware_dns: bool = Field(
        description="Samples Communicating with Ransomware Servers.",
        default=True,
    )
    rat_dns: bool = Field(
        description="Remote Access Trojan (RAT) Network Communications.",
        default=True,
    )
    scheduled_tasks: bool = Field(
        description="Scheduled task data observed during sample execution.",
        default=False,
    )
    sinkholed_ip_dns: bool = Field(
        description="DNS entries for samples communicating with a known dns sinkhole.",
        default=False,
    )
    stolen_cert_dns: bool = Field(
        description="DNS Entries observed from samples signed with a stolen certificate.",
        default=False,
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Cisco SMA connector."""

    connector: CiscoSmaConnectorConfig = Field(default_factory=CiscoSmaConnectorConfig)
    cisco_sma: CiscoSmaConfig = Field(default_factory=CiscoSmaConfig)
