"""Configuration of the IPWho.org enrichment connector.

The values come from environment variables or from `config.yml` (see
`config.yml.sample`) and are validated when the connector starts.
"""

from typing import Annotated, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import (
    AfterValidator,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    UrlConstraints,
    field_validator,
)


def _no_query_or_fragment(value: HttpUrl) -> HttpUrl:
    """Refuse a base URL with a query string or a fragment.

    The SDK client appends `/` to the whole base URL and then the path of the
    lookup, so `https://proxy.test/ipwho?mode=geo` would be requested at
    `/ip/<address>` and the proxy prefix would be lost.
    """
    if value.query is not None or value.fragment is not None:
        raise ValueError("The API base URL must have no query string and no fragment")
    return value


# `UrlConstraints` refuses any other scheme: a plain `http://` URL would send the
# API key and the queried IP in clear. It is not shown in a JSON schema, so the
# field also declares the rule as a `pattern` for the catalog schema.
HttpsBaseUrl = Annotated[
    HttpUrl,
    UrlConstraints(allowed_schemes=["https"]),
    AfterValidator(_no_query_or_fragment),
]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="10b092eb-2518-4c96-985e-2c7ff9a115cf",
    )
    name: str = Field(
        description="The name of the connector.",
        default="IPWho.org",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    auto: bool = Field(
        description=(
            "Enrich new IP addresses automatically. Every lookup counts against the "
            "IPWho.org plan quota, so this is off by default."
        ),
        default=False,
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to IPWho.org."
        ),
        default=TLPLevel.GREEN,
    )


class IPWhoConfig(BaseConfigModel):
    """Options specific to the IPWho.org connector."""

    api_base_url: HttpsBaseUrl = Field(
        description=(
            "IPWho.org API base URL. It must start with `https://` and have no "
            "query string and no fragment."
        ),
        default=HttpUrl("https://api.ipwho.org"),
        json_schema_extra={"pattern": "^https://[^?#]+$"},
    )
    api_key: SecretStr = Field(
        description=(
            "IPWho.org API key, sent in the `X-API-Key` header. "
            "A Free plan key returns the fields the connector uses."
        ),
    )
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description=(
                "TLP marking applied to the relationships and the note the connector "
                "creates. If the enriched IP address has a stricter TLP, that one is "
                "used instead. Shared entities (countries, cities, autonomous systems, "
                "organizations) are never marked."
            ),
            default="clear",
        )
    )
    create_note: bool = Field(
        description=(
            "Attach a note to the IP address with the details that have no object of "
            "their own (region, postal code, coordinates, accuracy radius, ISP, organization)."
        ),
        default=True,
    )

    @field_validator("api_key")
    @classmethod
    def _clean_api_key(cls, value: SecretStr) -> SecretStr:
        """Trim the key and refuse an empty or non printable one.

        A stray space or newline would end up in the `X-API-Key` header.
        """
        key = value.get_secret_value().strip()
        if not key or not key.isascii() or not key.isprintable():
            raise ValueError("The API key must be a non empty printable ASCII string.")
        return SecretStr(key)


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector.

    `hide_input_in_errors` keeps the rejected values out of the validation
    error that `main.py` prints at start-up, so a rejected API key is never shown.
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    ipwho: IPWhoConfig = Field(default_factory=IPWhoConfig)
