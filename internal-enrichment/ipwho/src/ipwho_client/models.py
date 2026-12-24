"""Models of the IPWho.org API response (`GET /ip/{ip}`).

Only the location and network fields the connector uses are declared:

- `data.geoLocation`: country, region, city, postal code, coordinates and
  accuracy radius;
- `data.connection`: AS number, AS name, ISP and organization.

Every other field of the response is ignored and never read. That includes the
`security` object and `connection_type`: the connector adds location and
network data only.

The API keeps mixed-case keys (`postal_Code`). Region and city can be `null`,
and a lookup can return no `geoLocation` at all (an IPv6 address, for example),
so every field is optional. A value of the wrong type or out of range is read as
missing, so that one bad field does not drop the others. Validation errors never
hold the input (`hide_input_in_errors`): the API reply can carry any content and
must not reach the logs.
"""

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

MAX_ASN = 2**32 - 1
# Half of the Earth's circumference, in kilometers: the largest possible radius
MAX_ACCURACY_RADIUS_KM = 20038
# Longest text kept, so that an absurd value never becomes an entity name
MAX_TEXT_LENGTH = 255
COUNTRY_CODE = re.compile(r"[A-Za-z]{2}")


def _text(value: Any) -> str | None:
    """A stripped string with a letter or a digit in it, `None` for anything else.

    A placeholder such as `-` or `?` is read as missing, and so is a text longer
    than 255 characters.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > MAX_TEXT_LENGTH or not any(c.isalnum() for c in text):
        return None
    return text


def _number(value: Any) -> float | None:
    """A finite number (a bool is not a number), `None` for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if number - number == 0 else None  # excludes NaN and infinity


class GeoLocation(BaseModel):
    """The `data.geoLocation` object."""

    model_config = ConfigDict(
        extra="ignore", populate_by_name=True, hide_input_in_errors=True
    )

    country: str | None = None
    country_code: str | None = Field(default=None, alias="countryCode")
    region: str | None = None
    city: str | None = None
    postal_code: str | None = Field(default=None, alias="postal_Code")
    latitude: float | None = None
    longitude: float | None = None
    accuracy_radius: float | None = None

    _texts = field_validator("country", "region", "city", "postal_code", mode="before")(
        _text
    )

    @field_validator("country_code", mode="before")
    @classmethod
    def _country_code(cls, value: Any) -> str | None:
        """Two ASCII letters, `None` otherwise (`ß` would be upper-cased to `SS`)."""
        text = _text(value)
        return text if text and COUNTRY_CODE.fullmatch(text) else None

    @field_validator("latitude", mode="before")
    @classmethod
    def _latitude(cls, value: Any) -> float | None:
        number = _number(value)
        return number if number is not None and -90 <= number <= 90 else None

    @field_validator("longitude", mode="before")
    @classmethod
    def _longitude(cls, value: Any) -> float | None:
        number = _number(value)
        return number if number is not None and -180 <= number <= 180 else None

    @field_validator("accuracy_radius", mode="before")
    @classmethod
    def _accuracy_radius(cls, value: Any) -> float | None:
        number = _number(value)
        if number is not None and 0 <= number <= MAX_ACCURACY_RADIUS_KM:
            return number
        return None

    @property
    def coordinates(self) -> tuple[float, float] | None:
        """The latitude and longitude, only when both are valid."""
        if self.latitude is None or self.longitude is None:
            return None
        return self.latitude, self.longitude


class Connection(BaseModel):
    """The `data.connection` object (network data only)."""

    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    asn_number: int | None = None
    asn_org: str | None = None
    isp: str | None = None
    org: str | None = None

    _texts = field_validator("asn_org", "isp", "org", mode="before")(_text)

    @field_validator("asn_number", mode="before")
    @classmethod
    def _asn_number(cls, value: Any) -> int | None:
        """A whole AS number from 1 to 2**32 - 1, `None` otherwise (also for `0`)."""
        number = _number(value)
        if number is None or number != int(number) or not 0 < number <= MAX_ASN:
            return None
        return int(number)


class IPWhoData(BaseModel):
    """The `data` object."""

    model_config = ConfigDict(
        extra="ignore", populate_by_name=True, hide_input_in_errors=True
    )

    ip: str
    geo_location: GeoLocation | None = Field(default=None, alias="geoLocation")
    connection: Connection | None = None

    @field_validator("geo_location", "connection", mode="before")
    @classmethod
    def _object_only(cls, value: Any) -> Any:
        """Read anything that is not an object as missing."""
        return value if isinstance(value, dict) else None


class IPWhoResponse(BaseModel):
    """The response of `GET /ip/{ip}`: `{"success": true, "data": {...}}`."""

    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    success: StrictBool
    data: IPWhoData | None = None
