from connector.processor import SpurIPProcessor
from connector.settings import ConnectorSettings
from connectors_sdk import InternalEnrichmentDeclaration

declaration = InternalEnrichmentDeclaration(
    settings=ConnectorSettings,
    processors=[SpurIPProcessor],
)

__all__ = [
    "ConnectorSettings",
    "SpurIPProcessor",
    "declaration",
]
