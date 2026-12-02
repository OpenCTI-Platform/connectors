"""Threats GTI attributes an IOC to, read from the IOC itself.

Two sources, neither needing an API call: GTI explanation cards on a malware family
or threat actor (e.g. 'Attributed to Mandiant Malware Family', related link
PADODOR), and the malware configurations GTI extracted from a file (family,
implant version, campaign IDs). Malware families become Malware and threat actors
Intrusion Sets, as for the GTI collections. Card links keep the GTI name; the
lowercase config family names are uppercased, like the IOC deltas feed does.
pycti IDs ignore case, so both give the object of the GTI collection.
"""

from typing import Any

from connector.src.custom.mappers.description_details import bullet_section

# GTI card collection_type -> STIX type of the threat it attributes the IOC to.
CARD_THREAT_TYPES = {"malware-family": "malware", "threat-actor": "intrusion-set"}


class AttributedThreat:
    """A threat named by the GTI data of an IOC, with the evidence naming it."""

    def __init__(self, stix_type: str, name: str) -> None:
        """Initialize the threat with no evidence."""
        self.stix_type = stix_type
        self.name = name
        self.evidence: list[str] = []


def _add(
    threats: dict[tuple[str, str], AttributedThreat],
    stix_type: str,
    name: str,
    evidence: str,
) -> None:
    """Add evidence to the threat, keyed by type and case-insensitive name."""
    name = name.strip()
    threat = threats.setdefault(
        (stix_type, name.upper()), AttributedThreat(stix_type, name)
    )
    threat.evidence.append(evidence)


def _add_card_threats(
    threats: dict[tuple[str, str], AttributedThreat], attributes: Any
) -> None:
    """Add the threats linked by non-benign malware family and threat actor cards."""
    cards = getattr(
        getattr(attributes, "gti_assessment", None), "gti_description_cards", None
    )
    for category_cards in (cards or {}).values():
        for card in category_cards or []:
            stix_type = CARD_THREAT_TYPES.get(str(getattr(card, "collection_type", "")))
            influence = getattr(card, "influence", None)
            if stix_type is None or str(influence).lower() == "benign":
                continue
            detail = f"GTI explanation card '{getattr(card, 'title', None) or ''}'"
            if influence:
                detail += f" ({influence} influence)"
            for link in getattr(card, "related_links", None) or []:
                target = getattr(link, "url", None)
                name = getattr(link, "title", None)
                if name and name.strip():
                    if getattr(target, "object_type", None) == "collection":
                        _add(threats, stix_type, name, detail)


def _config_detail(config: Any) -> str:
    """Return 'malware configuration extracted by TOOL (implant version V; ...)'."""
    detail = "malware configuration extracted"
    if tool := getattr(config, "tool", None):
        detail += f" by {tool}"
    implant = getattr(config, "implant_info", None)
    parts = []
    if version := getattr(implant, "version", None):
        parts.append(f"implant version {version}")
    if campaign_ids := getattr(implant, "campaign_ids", None):
        parts.append(f"campaign IDs {', '.join(campaign_ids)}")
    return f"{detail} ({'; '.join(parts)})" if parts else detail


def _config_families(attributes: Any) -> list[tuple[str, list[Any]]]:
    """Return the families of the file malware configurations, with their configs."""
    families = getattr(getattr(attributes, "malware_config", None), "families", None)
    return [
        (family.family.strip().upper(), list(getattr(family, "configs", None) or []))
        for family in families or []
        if getattr(family, "family", None) and family.family.strip()
    ]


def attributed_threats(attributes: Any) -> list[AttributedThreat]:
    """Return the malware families and intrusion sets GTI attributes the IOC to.

    Args:
        attributes: GTI IOC attributes.

    Returns:
        The threats in order, cards first, each once (case-insensitive name),
        with the GTI evidence naming it, e.g. "malware configuration extracted
        by ...".

    """
    if attributes is None:
        return []
    threats: dict[tuple[str, str], AttributedThreat] = {}
    _add_card_threats(threats, attributes)
    for name, configs in _config_families(attributes):
        for detail in [_config_detail(config) for config in configs] or [
            "malware configuration extracted"
        ]:
            _add(threats, "malware", name, detail)
    return list(threats.values())


def malware_config_section(attributes: Any) -> str | None:
    """Return the malware configurations of a file IOC as a bullet section, or None.

    One line per configuration: family, implant version, campaign IDs and tool.
    """
    lines = []
    for name, configs in _config_families(attributes):
        for config in configs or [None]:
            implant = getattr(config, "implant_info", None)
            parts = [name]
            if version := getattr(implant, "version", None):
                parts.append(f"version {version}")
            if campaign_ids := getattr(implant, "campaign_ids", None):
                parts.append(f"campaign IDs {', '.join(campaign_ids)}")
            if tool := getattr(config, "tool", None):
                parts.append(f"extracted by {tool}")
            lines.append(", ".join(parts))
    return bullet_section("GTI malware configuration", lines)
