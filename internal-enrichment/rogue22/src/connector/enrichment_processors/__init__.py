"""The enrichment processors of the Rogue22 connector."""

from connector.enrichment_processors.ip_processors import IPv4Processor, IPv6Processor

__all__ = [
    "IPv4Processor",
    "IPv6Processor",
]
