"""Client for the OTI Labs Domain Intelligence API (https://oti-labs.com/openapi.json)."""

from otilabs_client.api_client import OTILabsClient
from otilabs_client.models import DomainAnswer

__all__ = [
    "DomainAnswer",
    "OTILabsClient",
]
