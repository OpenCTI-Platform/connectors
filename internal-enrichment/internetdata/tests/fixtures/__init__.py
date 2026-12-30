"""InternetData answers, as the API sent them (2026-12-16)."""

# Keyless: the basics, a Tor exit with its country, AS and hostname, and no paid flag.
KEYLESS_TOR = {
    "ip": "185.220.101.1",
    "is_bogon": False,
    "is_relay": False,
    "is_tor": True,
    "is_anycast": False,
    "relay": {},
    "tor": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-16",
    },
    "location": {"country": "DE", "country_name": "Germany"},
    "asn": {
        "asn": 60729,
        "name": "Stiftung Erneuerbare Freiheit",
        "domain": "zwiebelfreunde.de",
        "prefix": "185.220.101.0/24",
    },
    "hostname": "berlin01.tor-exit.artikel10.org",
}

# Keyless: an address no basic detection matches, the VPN flag and the rest left out.
KEYLESS_BASICS = {
    "ip": "45.83.91.1",
    "is_bogon": False,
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

# Paid key: a NordVPN exit, with the company and the abuse contact.
PAID_VPN = {
    "ip": "45.83.91.1",
    "is_bogon": False,
    "is_vpn": True,
    "is_relay": False,
    "is_tor": False,
    "is_resproxy": False,
    "is_dcproxy": False,
    "is_mobproxy": False,
    "is_ispproxy": False,
    "is_pubproxy": False,
    "is_hosting": True,
    "is_cdn": False,
    "is_bot": False,
    "is_anycast": False,
    "vpn": {
        "provider": "nordvpn",
        "provider_name": "NordVPN",
        "confidence": "low",
        "last_seen": "2026-12-15",
    },
    "relay": {},
    "tor": {},
    "resproxy": {},
    "dcproxy": {},
    "mobproxy": {},
    "ispproxy": {},
    "pubproxy": {},
    "hosting": {
        "provider": "m247",
        "provider_name": "M247",
        "confidence": "high",
        "last_seen": "2026-12-15",
    },
    "cdn": {},
    "bot": {},
    "location": {
        "country": "SE",
        "country_name": "Sweden",
        "region": "Stockholm",
        "city": "Stockholm",
    },
    "asn": {
        "asn": 9009,
        "name": "M247 Europe SRL",
        "domain": "m247global.com",
        "prefix": "45.83.91.0/24",
    },
    "company": {"name": "M247 Europe SRL", "domain": "m247global.com"},
    "abuse": {
        "email": "abuse@m247.ro",
        "name": "GLOBALAXS NOC",
        "network": "45.83.91.0-45.83.91.255",
    },
    "hostname": "vlan3000.as06.stk1.se.m247.ro",
    "cap_reached": False,
}

# Paid key: a Tor exit that is also a residential and a public proxy's exit.
PAID_TOR = {
    "ip": "185.220.101.1",
    "is_bogon": False,
    "is_vpn": False,
    "is_relay": False,
    "is_tor": True,
    "is_resproxy": True,
    "is_dcproxy": False,
    "is_mobproxy": False,
    "is_ispproxy": False,
    "is_pubproxy": True,
    "is_hosting": True,
    "is_cdn": False,
    "is_bot": False,
    "is_anycast": False,
    "vpn": {},
    "relay": {},
    "tor": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-16",
    },
    "resproxy": {
        "provider": "onesproxy",
        "provider_name": "OnesProxy",
        "first_seen": "2026-10-05",
        "last_seen": "2026-12-06",
        "hits": 5,
        "hits_days_pct": 1,
        "providers_num": 5,
    },
    "dcproxy": {},
    "mobproxy": {},
    "ispproxy": {},
    "pubproxy": {
        "entry": False,
        "exit": True,
        "protocols": ["http", "https", "socks4", "socks5"],
        "num_ports": 0,
        "num_proxies": 25,
        "last_seen": "2026-12-14",
        "last_usable": "2026-12-14",
    },
    "hosting": {
        "provider": "",
        "provider_name": "",
        "confidence": "high",
        "last_seen": "2026-12-15",
    },
    "cdn": {},
    "bot": {},
    "location": {
        "country": "DE",
        "country_name": "Germany",
        "region": "State of Berlin",
        "city": "Berlin",
    },
    "asn": {
        "asn": 60729,
        "name": "Stiftung Erneuerbare Freiheit",
        "domain": "zwiebelfreunde.de",
        "prefix": "185.220.101.0/24",
    },
    "company": {"name": "Artikel10 e.V.", "domain": "artikel10.org"},
    "abuse": {
        "email": "abuse@artikel10.org",
        "name": "Artikel10 e.V. Abuse Handling",
        "network": "185.220.101.0-185.220.101.31",
    },
    "hostname": "berlin01.tor-exit.artikel10.org",
    "cap_reached": False,
}

# Paid key: an address on a university's network.
PAID_PLACE = {
    "ip": "128.112.0.1",
    "is_bogon": False,
    "is_vpn": False,
    "is_relay": False,
    "is_tor": False,
    "is_place": True,
    "place": {
        "category": "university",
        "name": "Princeton University",
        "brand": "",
        "latitude": None,
        "longitude": None,
        "city": "Princeton",
        "country": "US",
        "iata": "",
        "confidence": "high",
    },
    "location": {
        "country": "US",
        "country_name": "United States",
        "region": "New Jersey",
        "city": "Princeton",
    },
}

# Past the quota: the basics only. No InternetData API sends this since
# 2026-12-04, a key past its quota getting a 429, but it must still fail.
CAPPED = {**KEYLESS_BASICS, "cap_reached": True}
