"""Raw API records, shaped like real offensive.agency API v1 answers."""

from typing import Any

AGENTS_ANSWER: dict[str, Any] = {
    "meta": {"ref_day": "2026-12-06"},
    "data": [
        {
            "slug": "artex",
            "name": "ARTEX",
            "summary": "Autonomous penetration testing console (Go backend, web UI on port 8787).",
            "repository": "https://github.com/BaaRai/ARTEX",
            "tracked": True,
        },
        {
            "slug": "cyberstrikeai",
            "name": "CyberStrikeAI",
            "summary": "AI-driven attack platform with a built-in C2 and a web console.",
            "repository": "https://github.com/AIPentest/CyberStrikeAI",
            "tracked": True,
        },
        {
            "slug": "hexstrike",
            "name": "HexStrike AI",
            "summary": "MCP server that lets LLM agents drive offensive security tools.",
            "repository": "https://github.com/0x4m4/hexstrike-ai",
            "tracked": True,
        },
    ],
}

HOST_WITH_C2: dict[str, Any] = {
    "active": True,
    "agents": [
        {
            "families": ["cert", "favicon", "onyphe", "page"],
            "level": "confirmed",
            "name": "CyberStrikeAI",
            "ports": [8080],
            "slug": "cyberstrikeai",
        },
        {
            "families": ["operator"],
            "level": "probable",
            "name": "HexStrike AI",
            "ports": [8080],
            "slug": "hexstrike",
        },
    ],
    "clusters": ["antifox"],
    "cohosting": {"c2": ["Sliver"], "classes": ["C2", "Database"]},
    "domains": [],
    "first_seen": "2026-11-07",
    "ip": "204.194.50.61",
    "last_seen": "2026-12-05",
    "network": {
        "asn": "AS140869",
        "country": "US",
        "kind": "hosting",
        "org": "Turing Group Limited",
        "rdns": [],
    },
    "sources": ["ctiscan", "external"],
}

HOST_IPV6: dict[str, Any] = {
    "agents": [
        {
            "families": ["cert", "favicon", "page"],
            "level": "confirmed",
            "name": "CyberStrikeAI",
            "ports": [8080],
            "slug": "cyberstrikeai",
        }
    ],
    "clusters": [],
    "cohosting": {"c2": [], "classes": ["RPC Server"]},
    "first_seen": "2026-11-04",
    "ip": "240e:95d:3020:4::b7",
    "last_seen": "2026-12-04",
    "network": {"asn": None, "country": None, "kind": "cloud", "org": None},
}

HOST_PROBABLE_ONLY: dict[str, Any] = {
    "agents": [
        {
            "families": ["operator"],
            "level": "probable",
            "name": "HexStrike AI",
            "ports": [8888],
            "slug": "hexstrike",
        }
    ],
    "first_seen": "2026-12-01",
    "ip": "198.51.100.7",
    "last_seen": "2026-12-06",
    "network": {"asn": "AS64500", "country": "FR", "kind": "hosting", "org": None},
}

HOST_CDN: dict[str, Any] = {
    "agents": [
        {
            "families": ["favicon", "onyphe", "title"],
            "level": "confirmed",
            "name": "ARTEX",
            "ports": [9443],
            "slug": "artex",
        }
    ],
    "first_seen": "2026-12-02",
    "ip": "31.77.149.14",
    "last_seen": "2026-12-06",
    "network": {"asn": "AS215439", "country": "NL", "kind": "cdn", "org": "PLAY2GO"},
}

DOMAIN_DIRECT: dict[str, Any] = {
    "active": True,
    "agents": {"artex": "confirmed"},
    "behind_cdn": False,
    "first_seen": "2026-12-06",
    "ips": ["189.24.4.218"],
    "last_seen": "2026-12-06",
    "name": "y42.teamwhitehat.com",
}

DOMAIN_BEHIND_CDN: dict[str, Any] = {
    "active": True,
    "agents": {"cyberstrikeai": "confirmed"},
    "behind_cdn": True,
    "first_seen": "2026-12-06",
    "ips": ["172.67.170.244"],
    "last_seen": "2026-12-06",
    "name": "www.vzlm.top",
}


def page(data: list[dict[str, Any]], next_url: str | None = None) -> dict[str, Any]:
    """Wrap records in a paginated answer."""
    return {
        "data": data,
        "meta": {
            "ref_day": "2026-12-06",
            "active_since": "2026-11-30",
            "count": len(data),
            "total": len(data),
            "next": next_url,
        },
    }
