"""Models of the IP2Location.io API response.

Only the fields the connector reads are declared. The fields returned depend on
the plan of the API key, so every field is optional:

- Free: location (country, region, city, coordinates, time zone), `asn`, `as`
  and `is_proxy` (open proxies only).
- Starter: adds `isp` and `usage_type` (`is_proxy` still covers open proxies only).
- Plus: `is_proxy` also covers VPN, Tor, data center and the other proxy types.
- Security: adds the `proxy` object and `fraud_score`.

The API uses `-` for an unknown value: it is read as `None`.
"""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

UNKNOWN = "-"


def _none_if_unknown(value: Any) -> Any:
    """Read the API `-` (or an empty string) as a missing value."""
    if isinstance(value, str) and value.strip() in ("", UNKNOWN):
        return None
    return value


class Proxy(BaseModel):
    """The `proxy` object (Security plan)."""

    model_config = ConfigDict(extra="ignore")

    proxy_type: str | None = None
    threat: str | None = None
    provider: str | None = None
    is_vpn: bool | None = None
    is_tor: bool | None = None
    is_data_center: bool | None = None
    is_public_proxy: bool | None = None
    is_web_proxy: bool | None = None
    is_web_crawler: bool | None = None
    is_residential_proxy: bool | None = None
    is_consumer_privacy_network: bool | None = None
    is_enterprise_private_network: bool | None = None
    is_spammer: bool | None = None
    is_scanner: bool | None = None
    is_botnet: bool | None = None
    is_bogon: bool | None = None

    _unknown = field_validator("proxy_type", "threat", "provider", mode="before")(
        _none_if_unknown
    )


class IPGeolocation(BaseModel):
    """The response of `GET /?ip=<address>`."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    ip: str
    country_code: str | None = None
    country_name: str | None = None
    region_name: str | None = None
    city_name: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    zip_code: str | None = None
    time_zone: str | None = None
    asn: int | None = None
    as_name: str | None = Field(default=None, alias="as")
    isp: str | None = None
    domain: str | None = None
    usage_type: str | None = None
    is_proxy: bool | None = None
    fraud_score: int | None = None
    proxy: Proxy | None = None

    _unknown = field_validator(
        "country_code",
        "country_name",
        "region_name",
        "city_name",
        "latitude",
        "longitude",
        "zip_code",
        "time_zone",
        "asn",
        "as_name",
        "isp",
        "domain",
        "usage_type",
        "fraud_score",
        mode="before",
    )(_none_if_unknown)

    @property
    def usage_types(self) -> list[str]:
        """The usage type codes, e.g. `["ISP", "MOB"]` for `ISP/MOB`."""
        if not self.usage_type:
            return []
        return [code.strip() for code in self.usage_type.split("/") if code.strip()]
