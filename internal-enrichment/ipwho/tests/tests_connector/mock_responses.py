"""IPWho.org responses, in the shape returned by `GET /ip/{ip}`.

`US_RESPONSE` is based on a real reply for 8.8.8.8 (region, city and postal code
are `null` there), trimmed to the fields the tests need. Its `security` object
and `connection_type` hold made-up values (VPN, Tor, `high`, `Corporate`): they
are canaries, to prove that the connector never reads them. They say nothing
about 8.8.8.8.
"""

from copy import deepcopy

US_RESPONSE = {
    "success": True,
    "data": {
        "ip": "8.8.8.8",
        "geoLocation": {
            "continent": "North America",
            "continentCode": "NA",
            "country": "United States",
            "countryCode": "US",
            "capital": "Washington",
            "region": None,
            "regionCode": None,
            "city": None,
            "postal_Code": None,
            "dial_code": "+1",
            "is_in_eu": False,
            "latitude": 37.751,
            "longitude": -97.822,
            "accuracy_radius": 1000,
        },
        "timezone": {"time_zone": "America/Chicago", "abbr": "CST", "offset": -21600},
        "flag": {"flag_Icon": "🇺🇸", "flag_unicode": "U+1F1FA U+1F1F8"},
        "currency": {"code": "USD", "symbol": "$", "name": "US Dollar"},
        "connection": {
            "asn_number": 15169,
            "asn_org": "Google LLC",
            "isp": "Google",
            "org": "Google",
            "domain": None,
            "connection_type": "Corporate",
        },
        "security": {"isVpn": True, "isTor": True, "isThreat": "high"},
        "userAgent": {"browser": {"name": "Python Requests", "version": "2.33"}},
    },
}

# An address with a city, a region and a postal code (invented values)
FULL_RESPONSE = deepcopy(US_RESPONSE)
FULL_RESPONSE["data"]["ip"] = "93.184.216.34"
FULL_RESPONSE["data"]["geoLocation"].update(
    {
        "country": "Australia",
        "countryCode": "AU",
        "region": "Victoria",
        "city": "Melbourne",
        "postal_Code": "3000",
        "latitude": -37.8136,
        "longitude": 144.9631,
        "accuracy_radius": 20,
    }
)
FULL_RESPONSE["data"]["connection"].update(
    {
        "asn_number": 64496,
        "asn_org": "Example Network Pty Ltd",
        "isp": "Example ISP",
        "org": "Example Org",
        "connection_type": "Cable/DSL",
    }
)


def with_data(response: dict, **changes) -> dict:
    """A copy of `response` whose `data` object is updated with `changes`."""
    copied = deepcopy(response)
    copied["data"].update(changes)
    return copied
