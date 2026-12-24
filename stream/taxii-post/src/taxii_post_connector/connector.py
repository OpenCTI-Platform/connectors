import json
import re
import uuid
from typing import Tuple

import requests
from pycti import OpenCTIConnectorHelper
from taxii_post_connector.settings import ConnectorSettings


def parse_version(version) -> Tuple[int, int, int]:
    """
    Extracts major.minor.patch as a tuple of ints from a version string.
    Accepts inputs like '2.1', '2.1.3', 'v2.1', etc.
    """
    nums = [int(n) for n in re.findall(r"\d+", str(version))]
    if not nums:
        raise ValueError(f"Invalid version: {version!r}")
    while len(nums) < 3:
        nums.append(0)
    return nums[0], nums[1], nums[2]


def accept_header_by_taxii_version(version: str) -> str:
    if parse_version(version) >= (2, 1, 0):
        return f"application/taxii+json; version={version}"
    else:
        return f"application/vnd.oasis.taxii+json; version={version}"


def content_type_by_stix_version(version: str) -> str:
    if parse_version(version) >= (2, 1, 0):
        return f"application/stix+json; version={version}"
    else:
        return f"application/vnd.oasis.stix+json; version={version}"


def content_type_by_taxii_version(taxii_version: str, stix_version: str) -> str:
    """Return the Content-Type of a POST to the collection objects endpoint.

    TAXII 2.1 posts an envelope, typed with the TAXII media type. TAXII 2.0
    posts a STIX bundle, typed with the STIX media type.
    """
    if parse_version(taxii_version) >= (2, 1, 0):
        return accept_header_by_taxii_version(taxii_version)
    return content_type_by_stix_version(stix_version)


def remap_identity_ids(stix_object: dict, identity_id_mapping: dict) -> dict:
    """
    Replaces the mapped identity IDs from the identity_id_mapping connector variable in place in the parsed object, returning
    the altered object.

    NB: As per the stix2.1 documentation, any property that can point at an identity object is a top level and as such this replacement is quite simple.
    """

    # For fields that hold a single ID, replace it if it is in the mapping
    for key in [
        "id",
        "created_by_ref",
        "source_ref",
        "target_ref",
        "sighting_of_ref",
    ]:
        if stix_object.get(key) in identity_id_mapping:
            stix_object[key] = identity_id_mapping[stix_object[key]]

    # For fields that hold a list of IDs, replace each if they are in the mapping
    for key in ["where_sighted_refs", "object_refs"]:
        if key in stix_object:
            stix_object[key] = [
                identity_id_mapping.get(ref, ref) for ref in stix_object[key]
            ]
    return stix_object


class TaxiiPostConnector:
    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        self.config = config.taxii
        self.helper = helper

    def check_stream_id(self):
        """
        In case of stream_id configuration is missing, raise ValueError
        """
        if (
            not self.helper.connect_live_stream_id
            or self.helper.connect_live_stream_id.lower() == "changeme"
        ):
            raise ValueError("Missing stream ID, please check your configurations.")

    def _process_message(self, msg):
        try:
            data = json.loads(msg.data)["data"]
        except:
            raise ValueError("Cannot process the message")
        self.helper.log_info("Processing the object " + data["id"])
        base = str(self.config.url).rstrip("/")
        url = (
            base
            + "/"
            + self.config.api_root
            + "/collections/"
            + self.config.collection_id
            + "/objects/"
        )
        headers = {
            "Content-Type": content_type_by_taxii_version(
                self.config.version, self.config.stix_version
            ),
            "Accept": accept_header_by_taxii_version(self.config.version),
        }
        try:
            data_object = data
            data_object["spec_version"] = self.config.stix_version
            if (
                self.config.delete_marking_definition
                and "object_marking_refs" in data_object
            ):
                del data_object["object_marking_refs"]
            if self.config.delete_created_by_ref and "created_by_ref" in data_object:
                del data_object["created_by_ref"]
            # apply the necessary remaps to identity ids if configured
            if self.config.identity_id_mapping:
                remap_identity_ids(data_object, self.config.identity_id_mapping)
            if self.config.stix_version != "2.1":
                del data_object["extensions"]
                for key in (
                    "spec_version",
                    "revoked",
                    "confidence",
                    "lang",
                    "pattern_type",
                    "pattern_version",
                    "is_family",
                ):
                    if key in data_object:
                        del data_object[key]
            bundle = {
                "type": "bundle",
                "spec_version": self.config.stix_version,
                "id": "bundle--" + str(uuid.uuid4()),
                "objects": [data_object],
            }
            if self.config.token is not None and self.config.token.get_secret_value():
                self.helper.log_info("Posting to TAXII URL (using token): " + url)
                self.helper.log_info(str(bundle))
                headers["Authorization"] = (
                    "Bearer " + self.config.token.get_secret_value()
                )
                response = requests.post(
                    url,
                    headers=headers,
                    json=bundle,
                    verify=self.config.ssl_verify,
                )
                response.raise_for_status()
            else:
                self.helper.log_info("Posting to TAXII URL (using basic auth): " + url)
                self.helper.log_info(str(bundle))
                response = requests.post(
                    url,
                    headers=headers,
                    auth=(
                        (self.config.login if self.config.login is not None else None),
                        (
                            self.config.password.get_secret_value()
                            if self.config.password
                            else None
                        ),
                    ),
                    json=bundle,
                    verify=self.config.ssl_verify,
                )
                response.raise_for_status()
            self.helper.log_info("TAXII Response: " + str(response.content))
        except Exception as e:
            self.helper.log_error(str(e))

    def start(self):
        self.check_stream_id()
        self.helper.listen_stream(self._process_message)
