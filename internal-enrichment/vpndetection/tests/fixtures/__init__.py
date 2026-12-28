"""VPNDetection answers, as the API sent them (2026-12-03)."""

# Keyless: the VPN flag, with no detail object, and the paid flags left out.
KEYLESS_VPN = {
    "ip": "45.83.91.1",
    "is_bogon": False,
    "is_vpn": True,
    "is_relay": False,
    "is_tor": False,
    "is_anycast": False,
    "relay": {},
    "tor": {},
    "location": {"country": "SE", "country_name": "Sweden"},
    "asn": {
        "asn": 9009,
        "name": "M247 Europe SRL",
        "domain": "m247global.com",
        "prefix": "45.83.91.0/24",
    },
    "hostname": "vlan3000.as06.stk1.se.m247.ro",
}

# Paid key: a Tor node that is also a residential and a public proxy's exit.
PAID_TOR = {
    "ip": "185.220.101.1",
    "is_bogon": False,
    "is_vpn": False,
    "is_hosting": True,
    "is_relay": False,
    "is_tor": True,
    "is_cdn": False,
    "is_bot": False,
    "is_resproxy": True,
    "is_dcproxy": False,
    "is_ispproxy": False,
    "is_mobproxy": False,
    "is_pubproxy": True,
    "is_anycast": False,
    "vpn": {},
    "hosting": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-02",
    },
    "relay": {},
    "tor": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-03",
    },
    "cdn": {},
    "bot": {},
    "resproxy": {
        "provider": "onesproxy",
        "provider_name": "OnesProxy",
        "first_seen": "2026-10-05",
        "last_seen": "2026-11-21",
    },
    "dcproxy": {},
    "ispproxy": {},
    "mobproxy": {},
    "pubproxy": {
        "exit": True,
        "protocols": ["http", "socks5"],
        "last_seen": "2026-12-02",
    },
    "location": {
        "country": "DE",
        "country_name": "Germany",
        "region": "Berlin",
        "city": "Berlin",
    },
    "asn": {"asn": 60729, "name": "Stiftung Erneuerbare Freiheit"},
    "company": {"name": "Artikel10 e.V.", "domain": "artikel10.org"},
    "hostname": "berlin01.tor-exit.artikel10.org",
    "cap_reached": False,
}

# Past the quota: the basics, without the VPN flag.
CAPPED = {
    "ip": "45.83.91.1",
    "is_bogon": False,
    "is_relay": False,
    "is_tor": False,
    "is_anycast": False,
    "location": {"country": "SE", "country_name": "Sweden"},
    "asn": {"asn": 9009, "name": "M247 Europe SRL"},
    "cap_reached": True,
}

# Past a caller's first lookups without a key: the basics, without the VPN flag.
KEYLESS_BASICS = {k: v for k, v in CAPPED.items() if k != "cap_reached"}
