"""Client for the VPNDetection API (https://docs.vpndetection.io)."""

from vpndetection_client.api_client import VPNDetectionClient
from vpndetection_client.models import Detection, IPAnswer

__all__ = [
    "Detection",
    "IPAnswer",
    "VPNDetectionClient",
]
