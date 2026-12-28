"""Aikido API URLs and records used to mock the API in tests."""

from typing import Any

HOST = "https://app.aikido.dev"
TOKEN_URL = HOST + "/api/oauth/token"
API_URL = HOST + "/api/public/v1"
MALWARE_URL = API_URL + "/research/malware/packages"


def make_record(record_id: int, last_updated: int, **overrides: Any) -> dict:
    """A malware feed record as the API returns it (epoch seconds)."""
    record = {
        "id": record_id,
        "ecosystem": "pypi",
        "package_name": f"package-{record_id}",
        "version": "1.0.0",
        "status": "MALWARE",
        "release_date": last_updated - 600,
        "detected_on": last_updated - 300,
        "last_updated": last_updated,
        "reasons": ["# Exfiltrates environment variables\nDetails."],
    }
    record.update(overrides)
    return record
