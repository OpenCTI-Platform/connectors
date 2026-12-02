"""
Client module for the SentinelOne services API
"""

import re
import time

import requests
from pycti.connector.opencti_connector_helper import OpenCTIConnectorHelper
from sentinelone_connector.settings import ConnectorSettings

# The suffix to be appended to a base URL for a POST request of IOCs to S1
IOC_ENDPOINT_URL = "/web/api/v2.1/threat-intelligence/iocs/stix"

# Statuses meaning every following push will fail too: unauthenticated,
# forbidden and rate limited. They must stop the stream, not be skipped.
SYSTEMIC_STATUS_CODES = {401, 403, 429}

# 4xx statuses that say nothing about the indicator and may clear on their own:
# request timeout and rate limited. Together with every 5xx, they are retried
# with a back-off, then raised if they persist.
TRANSIENT_STATUS_CODES = {408, 429}


# SentinelOne can only accept Patterns with single elements of the types:
#   - File hashes (MD5, SHA-1, SHA-256)
#   - Domain names
#   - URLs
#   - IPv4 addresses
#
# Such regex patterns allow the connector to thus filter for valid Indicators.
# More details can be found in the connector's documentation.
#
# The file-hash pattern accepts every shape OpenCTI is known to emit
# for file-hash indicators (issue #5428):
#   - the STIX 2.1 canonical form  ``[file:hashes.SHA-256 = '...']``;
#   - the single-quoted algorithm  ``[file:hashes.'SHA-256' = '...']``
#     that OpenCTI uses when the algorithm key is not a valid
#     ``hash-algorithm-ov`` literal;
#   - lowercase variants           ``[file:hashes.sha-256 = '...']``;
#   - the legacy non-hyphenated form ``[file:hashes.SHA256 = '...']``.
# The ``('?)`` capture group holds an optional opening quote and the
# ``\1`` backreference requires the closing quote to match it, so
# unbalanced shapes such as ``[file:hashes.'SHA-256 = ...]`` or
# ``[file:hashes.SHA-256' = ...]`` are rejected (would otherwise be
# matched by the previous independent-``'?`` form). ``SHA-?1`` /
# ``SHA-?256`` make the hyphen optional, and the inline ``(?i:...)``
# local flag makes only the algorithm token case-insensitive — the
# surrounding ``[file:hashes...]`` object key stays case-sensitive
# because STIX object types are lower-case-only per spec.

SUPPORTED_STIX_PATTERNS = [
    re.compile(
        r"^\s*\[file:hashes\.(?i:('?)(?:MD5|SHA-?1|SHA-?256)\1)"
        r"\s*=\s*\'[^\']+\'\s*\]\s*$"
    ),
    re.compile(r"^\s*\[domain-name:value\s*=\s*\'[^\']+\'\s*\]\s*$"),
    re.compile(r"^\s*\[url:value\s*=\s*\'[^\']+\'\s*\]\s*$"),
    re.compile(r"^\s*\[ipv4-addr:value\s*=\s*\'[^\']+\'\s*\]\s*$"),
]


class SentinelOneClient:
    """
    Client class for the SentinelOne API
    """

    def __init__(
        self, config: ConnectorSettings, helper: OpenCTIConnectorHelper
    ) -> None:
        """
        Initialize the SentinelOne client

        :param config: Connector settings
        :param helper: OpenCTI connector helper
        """
        self.config = config.sentinelone_intel
        self.helper = helper

        self.session = requests.Session()
        headers = {
            "Authorization": f"APIToken {self.config.api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }
        self.session.headers.update(headers)

    def create_indicator(self, indicator_msg: dict) -> bool:
        """
        Create or update an indicator in SentinelOne from a STIX indicator object

        :param indicator: STIX indicator dictionary containing pattern and metadata
        :return: None
        """

        # If the Indicator's pattern will not be accepted by the SentinelOne API
        if not self._is_valid_pattern(indicator_msg["pattern"]):
            self.helper.connector_logger.info(
                "[API] Skipping indicator with unsupported pattern"
            )
            return False

        # For a valid pattern, generate and push an Indicator payload
        payload = self._generate_indicator_payload(indicator_msg)
        return self._push_indicator_payload(payload)

    def _is_valid_pattern(self, pattern: str) -> bool:
        """
        Check if a STIX pattern is in a format that is supported
        by SentinelOne (see README for more information)

        :param pattern: STIX pattern string to validate
        :return: True if pattern is supported, False otherwise
        """
        for valid_pattern in SUPPORTED_STIX_PATTERNS:
            if valid_pattern.match(pattern):
                return True
        return False

    def _generate_indicator_payload(self, indicator: dict) -> dict:
        """
        Generate the API payload for creating an indicator in SentinelOne

        :param indicator: STIX indicator dictionary
        :return: Formatted payload dictionary for SentinelOne API
        """
        # SentinelOne uses the STIX confidence as the IOC risk score, so send
        # the OpenCTI score instead of the OpenCTI confidence level
        if (
            score := self.helper.get_attribute_in_extension("score", indicator)
        ) is not None:
            indicator["confidence"] = score

        payload = {"bundle": {"objects": [indicator]}, "filter": {"tenant": "false"}}

        # Add scope filters based on the configuration combination
        if (account_id := self.config.account_id) is not None:
            payload["filter"]["accountIds"] = [account_id]

        if (group_id := self.config.group_id) is not None:
            payload["filter"]["groupIds"] = [group_id]

        if (site_id := self.config.site_id) is not None:
            payload["filter"]["siteIds"] = [site_id]

        return payload

    def _push_indicator_payload(self, payload: dict) -> bool:
        """
        Send an Indicator payload to SentinelOne API, with relevant
        retry logic to handle retries / back-offs from the SentinelOne
        API.

        :param payload: Formatted payload dictionary for SentinelOne API
        :return: True if successful, False otherwise
        """
        timeout = 10
        request_attempts = 3
        backoff_factor = 5

        url = f"{str(self.config.api_url).rstrip('/')}{IOC_ENDPOINT_URL}"

        for attempt in range(request_attempts):
            try:
                response = self.session.post(url, json=payload, timeout=timeout)

                if response.status_code == 200:
                    self.helper.connector_logger.debug(
                        "[API] Indicator payload successfully sent"
                    )
                    # Rate limiting prevention
                    time.sleep(0.2)
                    return True

                elif self._is_transient_status(response.status_code):
                    if attempt < request_attempts - 1:
                        delay = self.backoff_delay(backoff_factor, attempt + 1)
                        self.helper.connector_logger.debug(
                            f"[API] Transient status {response.status_code}, "
                            f"retrying in {delay} seconds"
                        )
                        time.sleep(delay)
                        continue
                    else:
                        self.helper.connector_logger.warning(
                            "[API] Transient status - exhausted all retry attempts"
                        )

                response.raise_for_status()

            except requests.RequestException as e:
                if (
                    isinstance(e, (requests.ConnectionError, requests.Timeout))
                    and attempt < request_attempts - 1
                ):
                    delay = self.backoff_delay(backoff_factor, attempt + 1)
                    self.helper.connector_logger.debug(
                        f"[API] Network error, retrying in {delay} seconds"
                    )
                    time.sleep(delay)
                    continue
                self.helper.connector_logger.warning(
                    f"[API] Request failed with exception: {e}"
                )
                if self._is_object_level_error(e):
                    # Only this indicator is rejected: the stream goes on
                    return False
                # Systemic error (credentials, quota, outage): let it reach
                # pycti so the stream stops and resumes from the same position
                raise

        self.helper.connector_logger.warning(
            f"[API] Failed to create Indicator: Request did not succeed after {request_attempts} retries"
        )
        return False

    @staticmethod
    def _is_transient_status(status_code: int) -> bool:
        """
        Tell whether a status is worth retrying with a back-off.

        :param status_code: HTTP status code of the response
        :return: True for a request timeout, a rate limit or a server error
        """
        return status_code in TRANSIENT_STATUS_CODES or status_code >= 500

    @staticmethod
    def _is_object_level_error(error: requests.RequestException) -> bool:
        """
        Tell whether a failed request only concerns the pushed indicator.

        A 4xx response other than the systemic ones (invalid or expired
        credentials, missing permission, exhausted quota) means SentinelOne
        rejected this indicator, so the next ones can still succeed.

        :param error: Exception raised by the request
        :return: True if the error is specific to the indicator
        """
        response = getattr(error, "response", None)
        if response is None or not isinstance(error, requests.HTTPError):
            return False
        return (
            400 <= response.status_code < 500
            and response.status_code not in SYSTEMIC_STATUS_CODES
            and response.status_code not in TRANSIENT_STATUS_CODES
        )

    @staticmethod
    def backoff_delay(backoff_factor: int, attempts: int) -> float:
        delay = backoff_factor * (2 ** (attempts - 1))
        return delay
