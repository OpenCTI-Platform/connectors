"""Client for Recorded Future API
############################## TERMS OF USE ####################################
# The following code is provided for demonstration purposes only, and should   #
# not be used without independent verification. Recorded Future makes no       #
# representations or warranties, express, implied, statutory, or otherwise,    #
# regarding this code, and provides it strictly "as-is".                       #
# Recorded Future shall not be liable for, and you assume all risk of          #
# using the foregoing.                                                         #
################################################################################
"""

import urllib.parse
from typing import Literal

from connectors_sdk import ProviderApiInvalidResponseError
from connectors_sdk.shared.recorded_future import RecordedFutureClient
from pydantic import SecretStr, ValidationError

from .models import ObservableEnrichment, VulnerabilityEnrichment
from .utils import extract_and_combine_links

CONNECTOR_NAME = "recordedfuture-enrichment"
CONNECTOR_VERSION = "2.0"

VULNERABILITY_ENRICHMENT_OPTIONAL_FIELDS = [
    "aiInsights",
    "cpe",
    "risk",
]

VulnerabilityEnrichmentOptionalFields = list[
    Literal[
        "aiInsights",
        "cpe",
        "risk",
    ]
]


class RFClient(RecordedFutureClient):
    """Talks to the RF API, specifically for enriching indicators"""

    def __init__(self, token: SecretStr):
        """Initialize the RFClient with the API token."""
        super().__init__(
            token=token,
            connector_name=CONNECTOR_NAME,
            connector_version=CONNECTOR_VERSION,
        )

    def _get_data(self, response_json) -> dict:
        """Return the `data` of an API response, or refuse a response without it."""
        data = response_json.get("data") if isinstance(response_json, dict) else None
        if not data:
            raise ProviderApiInvalidResponseError(
                "RecordedFuture API response does not include data"
            )
        return data

    def _get_observable_enrichment(self, type_: str, value: str):
        """Enrich entity and get its risk score."""

        enrichment_fields = ["entity", "risk"]
        if type_.lower() == "hash":
            enrichment_fields.append("hashAlgorithm")

        return self._get_data(
            self.get_json(
                f"/v2/{type_}/{urllib.parse.quote(value, safe='')}",
                params={"fields": ",".join(enrichment_fields)},
            )
        )

    def _get_observable_links(self, rfid: str) -> list:
        """Retrieve links for a given entity ID."""

        body = {
            "entities": [rfid],
            "limits": {"search_scope": "medium", "per_entity_type": 100},
        }
        return extract_and_combine_links(
            self._get_data(self.post_json("/links/search", json=body))
        )

    def get_observable_enrichment(self, type_: str, value: str) -> ObservableEnrichment:
        """Enrich an individual IOC with additional links."""
        data = self._get_observable_enrichment(type_, value)
        links = self._get_observable_links(data["entity"]["id"])

        data["links"] = links or None

        try:
            return ObservableEnrichment(**data)
        except ValidationError as err:
            raise ProviderApiInvalidResponseError(
                "Invalid observable enrichment data"
            ) from err

    def get_vulnerability_enrichment(
        self,
        name: str,
        optional_fields: VulnerabilityEnrichmentOptionalFields = None,
    ) -> VulnerabilityEnrichment:
        enrichment_fields = [
            "commonNames",
            "cvss",
            "cvssv3",
            "cvssv4",
            "intelCard",
            "lifecycleStage",
            "nvdDescription",
            "nvdReferences",
            "relatedLinks",
        ]
        if optional_fields:
            if any(
                field not in VULNERABILITY_ENRICHMENT_OPTIONAL_FIELDS
                for field in optional_fields
            ):
                raise ValueError(
                    "Invalid optional field(s) provided for vulnerability enrichment"
                )
            enrichment_fields.extend(optional_fields)

        response_json = self.get_json(
            f"/v2/vulnerability/{urllib.parse.quote(name, safe='')}",
            params={"fields": ",".join(enrichment_fields)},
        )
        warnings = response_json.get("warnings")
        if warnings:
            raise ProviderApiInvalidResponseError(
                f"RecordedFuture API returned warnings: {warnings}"
            )
        data = self._get_data(response_json)

        if not data.get("nvdDescription"):
            data.pop("nvdDescription")

        try:
            return VulnerabilityEnrichment(**data)
        except ValidationError as err:
            raise ProviderApiInvalidResponseError(
                "Invalid vulnerability enrichment data"
            ) from err
