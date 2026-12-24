################################
# Qradar Connector for OpenCTI #
################################

import json
import logging
import sys
import time
import traceback

import requests
from connectors_sdk import ConfigValidationError
from pycti import OpenCTIConnectorHelper
from pydantic import ValidationError
from settings import ConnectorSettings
from stix_shifter.stix_translation import stix_translation

HASH_ATTRIBUTE_TYPES = {
    "file:hashes.MD5": "file-md5",
    "file:hashes.SHA-1": "file-sha1",
    "file:hashes.SHA-256": "file-sha256",
    "file:hashes.SHA-512": "file-sha512",
}


def fix_loggers() -> None:
    logging.getLogger(
        "stix_shifter_modules.splunk.stix_translation.query_translator"
    ).setLevel(logging.CRITICAL)
    logging.getLogger("stix_shifter.stix_translation.stix_translation").setLevel(
        logging.CRITICAL
    )
    logging.getLogger(
        "stix_shifter_utils.stix_translation.stix_translation_error_mapper"
    ).setLevel(logging.CRITICAL)


class QRadarConnector:
    def __init__(self):
        # Instantiate the connector helper from config
        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())

        # Configuration
        self.qradar_url = self.config.qradar.url.rstrip("/")
        self.qradar_ssl_verify = self.config.qradar.ssl_verify
        self.qradar_token = self.config.qradar.token.get_secret_value()
        self.qradar_reference_name = self.config.qradar.reference_name

        self.base_url_sets = self.qradar_url + "/api/reference_data_collections/sets"
        self.base_url_set_entries = (
            self.qradar_url + "/api/reference_data_collections/set_entries"
        )
        self.headers = {"SEC": self.qradar_token}

        try:
            self._initialize_reference_sets()
        except Exception as ex:
            self.helper.connector_logger.error(
                "Unable to initialize collection sets, shutting down",
                meta={"error": str(ex)},
            )
            sys.exit(1)

    def check_stream_id(self):
        """
        In case of stream_id configuration is missing, raise ValueError
        """
        if (
            not self.helper.connect_live_stream_id
            or self.helper.connect_live_stream_id.lower() == "changeme"
        ):
            raise ValueError("Missing stream ID, please check your configurations.")

    def _initialize_reference_sets(self):
        """
        :return:
        """
        # Collections sets
        self.collection_sets = {
            "ipv4-addr": {
                "name": self.qradar_reference_name + " - " + "IPv4 Addresses",
                "type": "IP",
                "qradar_id": None,
            },
            "ipv6-addr": {
                "name": self.qradar_reference_name + " - " + "IPv6 Addresses",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "domain-name": {
                "name": self.qradar_reference_name + " - " + "Domain Names",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "hostname": {
                "name": self.qradar_reference_name + " - " + "Hostnames",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "url": {
                "name": self.qradar_reference_name + " - " + "URLs",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "email-addr": {
                "name": self.qradar_reference_name + " - " + "Email Addresses",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "file-md5": {
                "name": self.qradar_reference_name + " - " + "MD5 File Hashes",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "file-sha1": {
                "name": self.qradar_reference_name + " - " + "SHA1 File Hashes",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "file-sha256": {
                "name": self.qradar_reference_name + " - " + "SHA256 File Hashes",
                "type": "ALNIC",
                "qradar_id": None,
            },
            "file-sha512": {
                "name": self.qradar_reference_name + " - " + "SHA512 File Hashes",
                "type": "ALNIC",
                "qradar_id": None,
            },
        }

        # Initialize OpenCTI collection sets
        r = requests.get(
            url=self.base_url_sets, headers=self.headers, verify=self.qradar_ssl_verify
        )
        r.raise_for_status()
        data = r.json()
        for key in self.collection_sets.keys():
            already_exist = False
            for collection_set in data:
                if collection_set["name"] == self.collection_sets[key]["name"]:
                    self.collection_sets[key]["qradar_id"] = collection_set["id"]
                    already_exist = True
            if not already_exist:
                r = requests.post(
                    url=self.base_url_sets,
                    json={
                        "name": self.collection_sets[key]["name"],
                        "entry_type": self.collection_sets[key]["type"],
                    },
                    headers=self.headers,
                    verify=self.qradar_ssl_verify,
                )
                r.raise_for_status()
                result = r.json()
                self.collection_sets[key]["qradar_id"] = result["id"]

    def _search_object(self, collection_set_id, internal_id):
        r = requests.get(
            url=self.base_url_set_entries,
            params={
                "filter": "collection_id="
                + str(collection_set_id)
                + ' and notes="'
                + internal_id
                + '"'
            },
            headers=self.headers,
            verify=self.qradar_ssl_verify,
        )
        r.raise_for_status()
        result = r.json()
        if len(result) > 0:
            return result[0]
        else:
            return None

    def _create_object(self, collection_set_id, data):
        internal_id = OpenCTIConnectorHelper.get_attribute_in_extension("id", data)
        try:
            external_references = OpenCTIConnectorHelper.get_attribute_in_extension(
                "external_references", data
            )
            if external_references is not None and len(external_references) > 0:
                source = external_references[0]["source_name"]
            else:
                source = "OpenCTI"
            body = {
                "collection_id": collection_set_id,
                "notes": internal_id,
                "source": source,
                "value": data["value"],
            }
            r = requests.post(
                url=self.base_url_set_entries,
                json=body,
                headers=self.headers,
                verify=self.qradar_ssl_verify,
            )
            r.raise_for_status()
        except Exception as ex:
            self.helper.connector_logger.error(
                "[Creating] Failed processing data { " + str(ex) + " }"
            )

    def _update_object(self, collection_set_id, data):
        internal_id = OpenCTIConnectorHelper.get_attribute_in_extension("id", data)
        try:
            resolved_object = self._search_object(collection_set_id, internal_id)
            if resolved_object is not None:
                external_references = OpenCTIConnectorHelper.get_attribute_in_extension(
                    "external_references", data
                )
                if external_references is not None and len(external_references) > 0:
                    source = "OpenCTI - " + external_references[0]["source_name"]
                else:
                    source = "OpenCTI"
                body = {
                    "collection_id": collection_set_id,
                    "notes": internal_id,
                    "source": source,
                    "value": data["value"],
                }
                r = requests.post(
                    url=self.base_url_set_entries + "/" + str(resolved_object["id"]),
                    json=body,
                    headers=self.headers,
                    verify=self.qradar_ssl_verify,
                )
                r.raise_for_status()
        except Exception as ex:
            self.helper.connector_logger.error(
                "[Updating] Failed processing data { " + str(ex) + " }"
            )

    def _delete_object(self, collection_set_id, data):
        internal_id = OpenCTIConnectorHelper.get_attribute_in_extension("id", data)
        try:
            resolved_object = self._search_object(collection_set_id, internal_id)
            if resolved_object is not None:
                r = requests.delete(
                    url=self.base_url_set_entries + "/" + str(resolved_object["id"]),
                    headers=self.headers,
                    verify=self.qradar_ssl_verify,
                )
                r.raise_for_status()
        except Exception as ex:
            self.helper.connector_logger.error(
                "[Deleting] Failed processing data { " + str(ex) + " }"
            )

    def _process_indicator(self, data):
        final_data = []
        internal_id = OpenCTIConnectorHelper.get_attribute_in_extension("id", data)
        try:
            translation = stix_translation.StixTranslation()
            parsed = translation.translate("splunk", "parse", "{}", data["pattern"])
            if "parsed_stix" in parsed:
                results = parsed["parsed_stix"]
                for result in results:
                    result_data = data.copy()
                    stix_value = result["value"]
                    # The hash key may be written with or without quotes
                    attribute = result["attribute"].replace("'", "")
                    if attribute in [
                        "domain-name:value",
                        "hostname:value",
                        "ipv4-addr:value",
                        "ipv6-addr:value",
                        "url:value",
                        "email-addr:value",
                    ]:
                        stix_type = attribute.replace(":value", "")
                        result_data["type"] = stix_type
                        result_data["value"] = stix_value
                        final_data.append(result_data)
                    elif attribute in HASH_ATTRIBUTE_TYPES:
                        result_data["type"] = HASH_ATTRIBUTE_TYPES[attribute]
                        result_data["value"] = stix_value
                        final_data.append(result_data)
                return final_data
        except:
            self.helper.connector_logger.warning(
                "[Processing] Cannot convert STIX indicator { " + internal_id + "}"
            )
            return []

    def _process_message(self, msg):
        try:
            data = json.loads(msg.data)["data"]
            if data["type"] == "indicator" and data["pattern_type"].startswith("stix"):
                indicator_data = self._process_indicator(data)
            elif data["type"] == "file":
                indicator_data = []
                if "hashes" in data and "MD5" in data["hashes"]:
                    data_md5 = data.copy()
                    data_md5["type"] = "file-md5"
                    data_md5["value"] = data["hashes"]["MD5"]
                    indicator_data.append(data_md5)
                if "hashes" in data and "SHA-1" in data["hashes"]:
                    data_sha1 = data.copy()
                    data_sha1["type"] = "file-sha1"
                    data_sha1["value"] = data["hashes"]["SHA-1"]
                    indicator_data.append(data_sha1)
                if "hashes" in data and "SHA-256" in data["hashes"]:
                    data_sha256 = data.copy()
                    data_sha256["type"] = "file-sha256"
                    data_sha256["value"] = data["hashes"]["SHA-256"]
                    indicator_data.append(data_sha256)
                if "hashes" in data and "SHA-512" in data["hashes"]:
                    data_sha512 = data.copy()
                    data_sha512["type"] = "file-sha512"
                    data_sha512["value"] = data["hashes"]["SHA-512"]
                    indicator_data.append(data_sha512)
            else:
                indicator_data = [data]

            for d in indicator_data:
                if d["type"] in [
                    "ipv4-addr",
                    "ipv6-addr",
                    "domain-name",
                    "hostname",
                    "url",
                    "email-addr",
                    "file",
                    "file-md5",
                    "file-sha1",
                    "file-sha256",
                    "file-sha512",
                ]:
                    # Resolve the collection set
                    collection_set_id = None
                    if (
                        d["type"] in self.collection_sets
                        and self.collection_sets[d["type"]]["qradar_id"] is not None
                    ):
                        collection_set_id = self.collection_sets[d["type"]]["qradar_id"]

                    if collection_set_id is None:
                        self.helper.connector_logger.error(
                            "[Processing] Cannot find the QRadar collection set for { "
                            + d["type"]
                            + " }"
                        )
                    else:
                        if msg.event == "create":
                            self._create_object(collection_set_id, d)
                        elif msg.event == "update":
                            self._update_object(collection_set_id, d)
                        elif msg.event == "delete":
                            self._delete_object(collection_set_id, d)
        except Exception as ex:
            self.helper.connector_logger.error(
                "[Processing] Failed processing data { " + str(ex) + " }"
            )
            self.helper.connector_logger.error(
                "[Processing] Message data { " + str(msg) + " }"
            )
            return None

    def start(self):
        self.check_stream_id()
        self.helper.listen_stream(self._process_message)


def main() -> None:
    fix_loggers()
    try:
        connector = QRadarConnector()
        connector.start()
    except ConfigValidationError as exc:
        # Print only field paths and error types: the raw input holds secrets.
        print("Error validating configuration.", file=sys.stderr)
        if isinstance(exc.__cause__, ValidationError):
            for error in exc.__cause__.errors(
                include_input=False, include_context=False, include_url=False
            ):
                field = ".".join(str(part) for part in error["loc"])
                print(field, error["type"], sep=": ", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
    except Exception:
        traceback.print_exc()
        time.sleep(10)
        sys.exit(1)


if __name__ == "__main__":
    main()
