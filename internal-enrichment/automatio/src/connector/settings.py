"""Configuration of the Automatio enrichment connector.

The values come from environment variables or from `config.yml` (see
`config.yml.sample`) and are validated when the connector starts.
"""

import re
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
    """Refuse a base URL with a query string or a fragment: the path is appended to it."""
    if value.query is not None or value.fragment is not None:
        raise ValueError("The API base URL must have no query string and no fragment")
    return value


# A plain `http://` URL would send the API key in clear. `UrlConstraints` is not
# shown in a JSON schema, so the field also declares the rule as a `pattern`.
HttpsBaseUrl = Annotated[
    HttpUrl,
    UrlConstraints(allowed_schemes=["https"]),
    AfterValidator(_no_query_or_fragment),
]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="bf64d4a6-1323-46ae-87fc-8d919a12a3a4",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Automatio",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["Url", "Domain-Name", "Hostname"],
    )
    auto: bool = Field(
        description=(
            "Enrich new observables automatically. Every page costs credits of the "
            "Automatio account, so this is off by default."
        ),
        default=False,
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to Automatio."
        ),
        default=TLPLevel.GREEN,
    )


class AutomatioConfig(BaseConfigModel):
    """Options specific to the Automatio connector."""

    api_base_url: HttpsBaseUrl = Field(
        description=(
            "Automatio base URL. It must start with `https://` and have no query "
            "string and no fragment."
        ),
        default=HttpUrl("https://automatio.ai"),
        json_schema_extra={"pattern": "^https://[^?#]+$"},
    )
    api_key: SecretStr = Field(
        description=(
            "Automatio API key, created in Automatio under Integrations > API Keys. "
            "It is sent in the `Authorization` header."
        ),
    )
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description=(
                "TLP marking applied to the note and the screenshot the connector "
                "creates. If the enriched observable has a stricter TLP, that one is "
                "used instead. Above `clear`, no screenshot is taken."
            ),
            default="clear",
        )
    )
    take_screenshot: bool = Field(
        description=(
            "Take a screenshot of the page and attach it to the observable. "
            "Automatio also keeps the picture for 30 days at a public address that "
            "is hard to guess, so no screenshot is taken when the observable or "
            "`AUTOMATIO_TLP_LEVEL` is above TLP:CLEAR."
        ),
        default=True,
    )
    # The whole name of the store: anybody can own another one under
    # `public.blob.vercel-storage.com`.
    screenshot_hosts: ListFromString = Field(
        description=(
            "The only hosts a screenshot is downloaded from. Names, with no scheme "
            "and no wildcard. The default is the storage of Automatio."
        ),
        default=["ue3kcebnzhso5m0y.public.blob.vercel-storage.com"],
    )
    max_text_length: int = Field(
        description="The number of characters of the page text kept in the note.",
        default=5000,
        ge=100,
        le=50000,
    )

    @field_validator("api_key")
    @classmethod
    def _clean_api_key(cls, value: SecretStr) -> SecretStr:
        """Trim the key and refuse an empty or non printable one."""
        key = value.get_secret_value().strip()
        if not key or not key.isascii() or not key.isprintable():
            raise ValueError("The API key must be a non empty printable ASCII string.")
        return SecretStr(key)

    @field_validator("screenshot_hosts")
    @classmethod
    def _clean_hosts(cls, value: list[str]) -> list[str]:
        """Refuse what is not a plain host name, such as an address or a wildcard."""
        hosts = [host.lower() for host in value]
        if not all(re.fullmatch(r"[a-z0-9.-]+(:\d+)?", host) for host in hosts):
            raise ValueError("Each host must be a name such as `storage.example.com`.")
        return hosts


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector.

    `hide_input_in_errors` keeps the rejected values out of the validation
    error that `main.py` prints at start-up, so a rejected API key is never shown.
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    automatio: AutomatioConfig = Field(default_factory=AutomatioConfig)
