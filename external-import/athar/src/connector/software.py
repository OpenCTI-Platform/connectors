"""Which Malware an Athar rule indicates.

Athar names a product and a family. Every software is imported as a Malware,
under its MITRE ATT&CK name when this file gives one.
"""

from athar_client import Rule

# family: name
NAMES: dict[str, str] = {
    # Named as in MITRE ATT&CK
    "asyncrat": "AsyncRAT",
    "beavertail": "BeaverTail",
    "bitrat": "BitRAT",
    "brute-ratel-c4": "Brute Ratel C4",
    "cobaltstrike": "Cobalt Strike",
    "evilginx": "evilginx2",
    "gh0st": "Gh0st RAT",
    "havoc": "Havoc",
    "purerat": "PureRAT",
    "sectoprat": "SectopRAT",
    # Spelled differently from the product of the rules
    "crimsonrat": "CrimsonRAT",
    "fpspy": "FPSpy",
    "moobot": "Moobot",
    "netsupport": "NetSupport RAT",
    "nukerat": "NukeRat",
    "orcus": "Orcus RAT",
    "oyster": "Oyster",
    "shortleash": "ShortLeash",
    "smokedham": "SMOKEDHAM",
    "voidlink": "VoidLink C2",
    # The product names something observed, not the software
    "artex": "ARTEX",
    "merlin": "Merlin",
    "polaredge": "PolarEdge",
    "remcos": "Remcos",
    # The product names a screen or an observation of the software
    "babysh4rk": "BabySh4rk",
    "bugtraceai": "BugTraceAI",
    "c3": "C3",
    "endgame": "ENDGAME",
    "hades": "Hades ransomware",
    "hexstrike-ai": "HexStrike AI",
    "incalmo": "Incalmo",
    "kestrel-agent": "Kestrel Agent",
    "khaos-c2": "KHAOS",
    "kittysploit": "KittySploit",
    "l3mon": "L3MON",
    "lazyhunter": "LazyHunter",
    "northstarc2": "NorthStarC2",
    "nuages": "Nuages",
    "octoc2": "OctoC2",
    "octopus": "Octopus",
    "phalanx": "PHALANX",
    "redguard": "RedGuard",
    "shad0w": "SHAD0W",
}

# Not software: a lure technique, or a threat actor the rule is named after
NOT_SOFTWARE_FAMILIES = {"clickfix", "fake-browser-update", "salt-typhoon", "roofdeck"}
NOT_SOFTWARE_PRODUCTS = {
    "Branded TLS certificate profile",
    "CaptiveCrunch-associated Blue Team Dashboard realm",
    "Public malleable C2 profile certificate",
    "Shared jQuery-style HTTP response profile",
}


class SoftwareResolver:
    """Give every rule of a family the same name."""

    def __init__(self, rules: dict[str, Rule]) -> None:
        candidates: dict[str, list[tuple[bool, int, str]]] = {}
        for rule in rules.values():
            if rule.family and rule.product:
                candidates.setdefault(rule.family, []).append(
                    (bool(rule.family_rule_id), len(rule.product), rule.product)
                )
        # The family rule first, then the shortest product name
        self._family_names = {
            family: min(values)[2] for family, values in candidates.items()
        }

    def resolve(self, rule: Rule) -> str | None:
        """Return the malware name, or None when the rule names no software."""
        if rule.family in NOT_SOFTWARE_FAMILIES:
            return None
        if rule.family in NAMES:
            return NAMES[rule.family]
        if rule.family:
            name = self._family_names.get(rule.family, rule.family)
        else:
            name = rule.product
        if not name or name in NOT_SOFTWARE_PRODUCTS:
            return None
        return name
