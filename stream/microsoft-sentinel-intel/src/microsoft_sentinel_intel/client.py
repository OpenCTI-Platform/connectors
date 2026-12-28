import json
from typing import Any

from azure.core import PipelineClient
from azure.core.exceptions import HttpResponseError
from azure.core.pipeline.policies import BearerTokenCredentialPolicy, RetryPolicy
from azure.core.pipeline.transport._base import HttpRequest, HttpResponse
from azure.identity import ClientSecretCredential, DefaultAzureCredential
from microsoft_sentinel_intel.errors import ConnectorClientError
from microsoft_sentinel_intel.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper


class ConnectorClient:
    def __init__(self, helper: OpenCTIConnectorHelper, config: ConnectorSettings):
        self.helper = helper
        self.config = config

        self.management_endpoint = (
            f"/subscriptions/{self.config.microsoft_sentinel_intel.subscription_id}"
            f"/resourceGroups/{self.config.microsoft_sentinel_intel.resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{self.config.microsoft_sentinel_intel.workspace_name}"
            f"/providers/Microsoft.SecurityInsights/threatIntelligence/main"
        )
        if config.microsoft_sentinel_intel.auth_type == "app_registration":
            credential = ClientSecretCredential(
                tenant_id=config.microsoft_sentinel_intel.tenant_id,
                client_id=config.microsoft_sentinel_intel.client_id,
                client_secret=config.microsoft_sentinel_intel.client_secret.get_secret_value(),
            )
        else:
            credential = DefaultAzureCredential()

        policies = [
            BearerTokenCredentialPolicy(
                credential, "https://management.azure.com/.default"
            ),
            RetryPolicy(),
        ]

        self.threat_intel_client = PipelineClient(
            base_url="https://api.ti.sentinel.azure.com", policies=policies
        )
        self.management_client = PipelineClient(
            base_url="https://management.azure.com", policies=policies
        )

    @staticmethod
    def _send_request(client: PipelineClient, request: HttpRequest) -> HttpResponse:
        """Send an HTTP request and return the response."""
        try:
            response = client.send_request(request=request)
            response.raise_for_status()
            return response
        except HttpResponseError as err:
            raise ConnectorClientError(
                message=f"[API] An error occurred during request: {err.message}",
                metadata={
                    "url_path": str(request),
                    "status_code": err.status_code,
                    "error": str(err),
                },
            ) from err

    def upload_stix_objects(
        self, stix_objects: list[dict[str, Any]], source_system: str
    ) -> HttpResponse:
        response = self._send_request(
            client=self.threat_intel_client,
            request=self.threat_intel_client.post(
                url=f"/workspaces/{self.config.microsoft_sentinel_intel.workspace_id}/threat-intelligence-stix-objects:upload",
                params={
                    "api-version": self.config.microsoft_sentinel_intel.workspace_api_version
                },
                content={"stixobjects": stix_objects, "sourcesystem": source_system},
            ),
        )
        # Sentinel answers 200 even when it rejects objects: it lists them and keeps the others
        body = response.body()
        if not body:
            return response
        # The objects are already stored: an unexpected body is logged, never raised
        try:
            errors = json.loads(body).get("errors") or []
        except (ValueError, AttributeError):
            errors = None
        if not isinstance(errors, list) or not all(
            isinstance(error, dict) for error in errors
        ):
            self.helper.connector_logger.warning(
                "[API] Unreadable upload response", meta={"body": str(body)}
            )
            return response
        for error in errors:
            index = error.get("recordIndex")
            valid_index = isinstance(index, int) and 0 <= index < len(stix_objects)
            self.helper.connector_logger.warning(
                "[API] Sentinel rejected a STIX object",
                meta={
                    "stix_id": stix_objects[index].get("id") if valid_index else None,
                    "errors": error.get("validationErrorMessages"),
                },
            )
        return response

    def query_indicators(self, stix_id: str, source_system: str) -> HttpResponse:
        content = {
            "condition": {
                "clauses": [
                    {
                        "field": "id",
                        "operator": "Equals",
                        "values": [stix_id],
                    },
                    {
                        "field": "source",
                        "operator": "Equals",
                        "values": [source_system],
                    },
                ],
                "conditionConnective": "And",
                "stixObjectType": "indicator",
            },
        }
        return self._send_request(
            client=self.management_client,
            request=self.management_client.post(
                url=f"{self.management_endpoint}/query",
                params={
                    "api-version": self.config.microsoft_sentinel_intel.query_api_version
                },
                content=content,
                headers={"Content-Type": "application/json"},
            ),
        )

    def delete_indicator_by_id(
        self, indicator_id: str, source_system: str
    ) -> HttpResponse | None:
        response = self.query_indicators(
            stix_id=indicator_id, source_system=source_system
        )

        try:
            body = json.loads(response.body())
        except json.decoder.JSONDecodeError as e:
            raise ConnectorClientError(
                message=f"[API] Failed to decode response body: {response.body()}",
                metadata={"error": str(e)},
            ) from e

        indicators = body.get("value")
        if indicators is None:
            raise ConnectorClientError(
                message="[API] Unexpected response format: missing 'value' key",
                metadata={"response_body": str(body)},
            )
        if not indicators:
            self.helper.connector_logger.warning(
                message=f"[API] Indicator not found for source system '{source_system}', skipping deletion",
                meta={
                    "indicator_stix_id": indicator_id,
                    "source_system": source_system,
                },
            )
            return None

        if len(indicators) > 1:
            self.helper.connector_logger.warning(
                message=f"[API] Found {len(indicators)} indicators matching the query, deleting all",
                meta={
                    "indicator_stix_id": indicator_id,
                    "count": len(indicators),
                },
            )

        last_response = None
        errors: list[ConnectorClientError] = []
        for indicator in indicators:
            indicator_microsoft_id = indicator.get("id")

            if not isinstance(indicator_microsoft_id, str):
                error_message = (
                    "[API] Failed to retrieve indicator identifier for deletion"
                )
                error = ConnectorClientError(
                    message=error_message,
                    metadata={
                        "indicator_stix_id": indicator_id,
                        "indicator_microsoft_id": indicator_microsoft_id,
                    },
                )
                self.helper.connector_logger.error(
                    message=error_message, meta=error.metadata
                )
                errors.append(error)
                continue

            try:
                last_response = self._send_request(
                    client=self.management_client,
                    request=self.management_client.delete(
                        # The 'id' field actually contains the endpoint of the indicator resource
                        url=indicator_microsoft_id,
                        params={
                            "api-version": self.config.microsoft_sentinel_intel.query_api_version
                        },
                    ),
                )
            except ConnectorClientError as err:
                # Already deleted since the query: a replay would fail the same way forever
                if (err.metadata or {}).get("status_code") in (404, 410):
                    self.helper.connector_logger.warning(
                        message="[API] Indicator already deleted from Sentinel, skipping",
                        meta={
                            "indicator_stix_id": indicator_id,
                            "indicator_microsoft_id": indicator_microsoft_id,
                            "status_code": err.metadata["status_code"],
                        },
                    )
                    continue
                self.helper.connector_logger.error(
                    message="[API] Failed to delete indicator",
                    meta={
                        "indicator_stix_id": indicator_id,
                        "indicator_microsoft_id": indicator_microsoft_id,
                    },
                )
                errors.append(err)

        if errors:
            raise ConnectorClientError(
                message=f"[API] Failed to delete {len(errors)}/{len(indicators)} indicators: "
                + "; ".join(str(e) for e in errors),
                metadata={"errors": [str(e) for e in errors]},
            )
        return last_response
