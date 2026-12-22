"""Configuration of the whatoblock IP Intelligence enrichment connector.

The values are read from environment variables or from `config.yml` (see
`config.yml.sample`), and validated when the connector starts.
"""

import ipaddress

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr, field_validator


def _is_loopback(host: str) -> bool:
    """Whether `host` names this machine (`localhost`, 127.0.0.0/8, `::1`)."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """The options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="5960aa56-dbe4-4a6e-8d50-c6923028db9a",
    )
    name: str = Field(
        description="The name of the connector.",
        default="whatoblock IP Intelligence",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to whatoblock.",
        default=TLPLevel.AMBER,
    )


class WhatoblockConfig(BaseConfigModel):
    """The options specific to the whatoblock IP Intelligence API."""

    api_base_url: HttpUrl = Field(
        description="whatoblock IP Intelligence API base URL. Only `https` is "
        "accepted, except for a local test server on a loopback address.",
        default=HttpUrl("https://api.whatoblock.com"),
    )
    api_key: SecretStr = Field(
        description="whatoblock API key, from your whatoblock profile. Every lookup "
        "counts against the daily allowance of the key, also when the answer is "
        "`not_seen`.",
    )
    suspicious_indicators: bool = Field(
        description="Also create an indicator for a `suspicious` answer while its "
        "`valid_until` lies ahead (`anomalous-activity`, detection off). By default "
        "only `malicious` answers become indicators.",
        default=False,
    )

    @field_validator("api_base_url")
    @classmethod
    def https_only(cls, value: HttpUrl) -> HttpUrl:
        """Refuse a plain `http` URL: the API key would cross the network in clear text."""
        if value.scheme == "https" or _is_loopback(value.host or ""):
            return value
        raise ValueError(
            "must use https, the API key would otherwise be sent in clear text"
        )

    update_earlier_results: bool = Field(
        description="On each enrichment, remove the `whatoblock:` labels the new "
        "answer no longer gives, and revoke or reactivate the indicator this "
        "connector created, through the OpenCTI API. A bundle cannot remove a label, "
        "reactivate a revoked indicator or move its `valid_until`.",
        default=True,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    whatoblock: WhatoblockConfig = Field(default_factory=WhatoblockConfig)
