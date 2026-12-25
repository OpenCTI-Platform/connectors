"""Client for the InternetData API (https://docs.internetdata.io)."""

from internetdata_client.api_client import InternetDataClient
from internetdata_client.models import Detection, IPAnswer

__all__ = [
    "Detection",
    "IPAnswer",
    "InternetDataClient",
]
