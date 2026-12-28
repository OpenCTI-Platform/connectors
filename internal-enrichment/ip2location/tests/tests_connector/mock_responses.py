"""IP2Location.io responses, by plan, as returned by `GET /?ip=<address>`."""

# Free plan: location, ASN and `is_proxy` (open proxies only)
FREE_PLAN_RESPONSE = {
    "ip": "8.8.8.8",
    "country_code": "US",
    "country_name": "United States of America",
    "region_name": "California",
    "city_name": "Mountain View",
    "latitude": 37.38605,
    "longitude": -122.08385,
    "zip_code": "94035",
    "time_zone": "-08:00",
    "asn": "15169",
    "as": "Google LLC",
    "is_proxy": False,
}

# Starter plan: adds `isp`, `domain` and `usage_type`
STARTER_PLAN_RESPONSE = {
    **FREE_PLAN_RESPONSE,
    "isp": "Google LLC",
    "domain": "google.com",
    "usage_type": "DCH",
}

# Security plan: adds the `proxy` object and `fraud_score`
SECURITY_PLAN_RESPONSE = {
    "ip": "1.220.90.178",
    "country_code": "KR",
    "country_name": "Korea (the Republic of)",
    "region_name": "Seoul-teukbyeolsi",
    "city_name": "Seoul",
    "latitude": 37.56631,
    "longitude": 126.9772,
    "zip_code": "06030",
    "time_zone": "+09:00",
    "asn": "3786",
    "as": "LG Dacom Corporation",
    "isp": "LG Dacom Corporation",
    "domain": "uplus.co.kr",
    "usage_type": "ISP/MOB",
    "is_proxy": True,
    "fraud_score": 99,
    "proxy": {
        "last_seen": 1,
        "proxy_type": "VPN",
        "threat": "-",
        "provider": "Windscribe",
        "is_vpn": True,
        "is_tor": False,
        "is_data_center": False,
        "is_public_proxy": False,
        "is_web_proxy": False,
        "is_web_crawler": False,
        "is_ai_crawler": False,
        "is_residential_proxy": False,
        "is_consumer_privacy_network": False,
        "is_enterprise_private_network": False,
        "is_spammer": True,
        "is_scanner": False,
        "is_botnet": False,
        "is_bogon": False,
    },
}

# An address the API knows nothing about: `-` for every unknown value
UNKNOWN_RESPONSE = {
    "ip": "2001:4860:4860::8888",
    "country_code": "-",
    "country_name": "-",
    "region_name": "-",
    "city_name": "-",
    "latitude": 0,
    "longitude": 0,
    "zip_code": "-",
    "time_zone": "-",
    "asn": "-",
    "as": "-",
    "is_proxy": False,
}
