"""Malware families GTI attributes an IOC to, read from the IOC itself.

Two sources, neither needing an API call: GTI explanation cards on a malware family
(e.g. 'Attributed to Mandiant Malware Family', related link PADODOR), and the
malware configurations GTI extracted from a file (family, implant version,
campaign IDs). Names are uppercased like the IOC deltas feed does, so they give
the same Malware ID as the GTI malware family (pycti IDs ignore case).
"""

from typing import Any

from connector.src.custom.mappers.description_details import bullet_section


def _card_evidence(attributes: Any) -> dict[str, list[str]]:
    """Return the malware families linked by non-benign malware family cards."""
    evidence: dict[str, list[str]] = {}
    cards = getattr(
        getattr(attributes, "gti_assessment", None), "gti_description_cards", None
    )
    for category_cards in (cards or {}).values():
        for card in category_cards or []:
            influence = getattr(card, "influence", None)
            if getattr(card, "collection_type", None) != "malware-family":
                continue
            if str(influence).lower() == "benign":
                continue
            detail = f"GTI explanation card '{getattr(card, 'title', None) or ''}'"
            if influence:
                detail += f" ({influence} influence)"
            for link in getattr(card, "related_links", None) or []:
                target = getattr(link, "url", None)
                name = getattr(link, "title", None)
                if name and getattr(target, "object_type", None) == "collection":
                    evidence.setdefault(name.strip().upper(), []).append(detail)
    return evidence


def _config_detail(config: Any) -> str:
    """Return 'malware configuration extracted by TOOL (implant version V, ...)'."""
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


def attributed_malware(attributes: Any) -> dict[str, list[str]]:
    """Return the malware families GTI attributes the IOC to, with their evidence.

    Args:
        attributes: GTI IOC attributes.

    Returns:
        Uppercased family names, in order (cards first), each with the GTI
        evidence naming it, e.g. "malware configuration extracted by ...".

    """
    if attributes is None:
        return {}
    evidence = _card_evidence(attributes)
    for name, configs in _config_families(attributes):
        details = [_config_detail(config) for config in configs] or [
            "malware configuration extracted"
        ]
        evidence.setdefault(name, []).extend(details)
    return evidence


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
