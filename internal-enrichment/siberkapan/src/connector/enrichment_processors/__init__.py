"""The enrichment processors of the SiberKapan connector."""

from connector.enrichment_processors.domain_processor import DomainProcessor
from connector.enrichment_processors.ipv4_processor import IPv4Processor

__all__ = [
    "DomainProcessor",
    "IPv4Processor",
]
