ENTITY_TYPE_MAPPER = {
    "domain-name": {
        "chronicle_entity_field": "hostname",
        "chronicle_entity_type": "DOMAIN_NAME",
    },
    "hostname": {
        "chronicle_entity_field": "hostname",
        "chronicle_entity_type": "DOMAIN_NAME",
    },
    "ipv4-addr": {
        "chronicle_entity_field": "ip",
        "chronicle_entity_type": "IP_ADDRESS",
    },
    "ipv6-addr": {
        "chronicle_entity_field": "ip",
        "chronicle_entity_type": "IP_ADDRESS",
    },
    "url": {
        "chronicle_entity_field": "url",
        "chronicle_entity_type": "URL",
    },
    "stixfile": {
        "chronicle_entity_field": "file",
        "chronicle_entity_type": "FILE",
    },
}

HASH_TYPES_MAPPER = {
    "md5": "md5",
    "sha-1": "sha1",
    "sha-256": "sha256",
    "sha1": "sha1",
    "sha256": "sha256",
}

# (lowest value of the band, UDM enum value), highest band first
CONFIDENCE_BANDS = (
    (70, "HIGH_CONFIDENCE"),
    (30, "MEDIUM_CONFIDENCE"),
    (1, "LOW_CONFIDENCE"),
)

SEVERITY_BANDS = (
    (80, "CRITICAL"),
    (60, "HIGH"),
    (40, "MEDIUM"),
    (20, "LOW"),
    (0, "INFORMATIONAL"),
)


def map_to_band(value: int | None, bands: tuple) -> str | None:
    """
    Map a 0-100 value to the UDM enum of its band
    :param value: Value to map
    :param bands: Bands, as (lowest value, enum value), highest first
    :return: Enum value, or None if the value is missing or below every band
    """
    if value is None:
        return None
    return next((name for floor, name in bands if value >= floor), None)
