import base64
import json
import os
import sys
from datetime import datetime, timezone
from functools import cached_property
from posixpath import join as urljoin
from typing import Dict, Iterable, List, Set

import requests
from pycti import OpenCTIConnectorHelper, OpenCTIStix2Utils
from requests import RequestException
from src.connector.settings import ConnectorSettings

## MODIFICATION BY CYRILYXE (OPENCTI 6.0.5, the 2022-08-12)
# By default, the def '_load_data_sets' (line 370ish in this file) uses relative path
#   But from a manual deployement, we have to use a Daemon for launching the service
#   So i added a global var : gbl_scriptDir (not mandatory but for visibility purpose only)
gbl_scriptDir: str = os.path.dirname(os.path.realpath(__file__))


# so i propose the change on the relative path with the concat of the script dir path (go to line 374)

SEKOIA_SOURCE_NAME = "Sekoia.io"
# Sandbox sources can add thousands of references to one indicator.
# When the number of references is limited, they are dropped first.
SANDBOX_SOURCE_NAMES = {"triage sandbox", "hatching triage"}


class SekoiaConnector(object):
    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        # Instantiate the connector helper from config

        self.config = config
        self.helper = helper

        self._cache = {}
        self._max_identity_cache_size = 5000
        self.duration_period = self.config.connector.duration_period

        # Extra config Sekoia
        self.api_key = self.config.sekoia.api_key.get_secret_value()
        self.base_url = self.config.sekoia.base_url
        self.confidence_score = self.config.sekoia.confidence_score
        self.send_confidence = self.config.sekoia.send_confidence
        self.start_date = self.config.sekoia.start_date
        self.limit = self.config.sekoia.limit
        self.collection = self.config.sekoia.collection
        self.create_observables = self.config.sekoia.create_observables
        self.import_source_list = self.config.sekoia.import_source_list
        self.import_ioc_relationships = self.config.sekoia.import_ioc_relationships
        self.max_external_references = self.config.sekoia.max_external_references

        self.all_labels = []

        self._load_data_sets()
        self.helper.connector_logger.info("All datasets has been loaded")

        self.helper.api.identity.create(
            stix_id="identity--357447d7-9229-4ce1-b7fa-f1b83587048e",
            type="Organization",
            name="SEKOIA",
            description="SEKOIA.IO is a European cybersecurity SaaS company, whose mission is to develop the best protection capabilities against cyber attacks.",
        )
        self.helper.api.marking_definition.create(
            stix_id="marking-definition--bf973641-9d22-45d7-a307-ccdc68e120b9",
            definition_type="statement",
            definition="Copyright SEKOIA.IO",
        )

    @cached_property
    def requested_types(self) -> str:
        """Comma-separated STIX types sent to Sekoia as `match[type]`.

        pycti gives the scope as a list when it comes from the settings, and as
        the raw string when it comes from the CONNECTOR_SCOPE environment
        variable. `requests` sends a list as repeated `match[type]` parameters,
        which the Sekoia API answers with an empty page, so always send a string.
        """
        scope = self.helper.connect_scope
        if isinstance(scope, str):
            return scope
        return ",".join(scope or [])

    def process_message(self):
        self.helper.connector_logger.info("Starting SEKOIA.IO connector")
        state = self.helper.get_state() or {}
        cursor = (
            state["last_cursor"]
            if "last_cursor" in state
            else self.generate_first_cursor()
        )
        self.helper.connector_logger.info(f"Starting with {cursor}")

        friendly_name = "SEKOIA run @ " + datetime.now(timezone.utc).isoformat()
        try:
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, friendly_name
            )
            cursor = self._run(cursor, work_id)
            message = f"Connector successfully run, cursor updated to {cursor}"
            self.helper.connector_logger.info(message)
            self.helper.api.work.to_processed(work_id, message)
        except (KeyboardInterrupt, SystemExit):
            self.helper.connector_logger.info("Connector stop")
            self.helper.api.work.to_processed(work_id, "Connector is stopping")
            sys.exit(0)
        except Exception as ex:
            # In case of error try to get the last updated cursor
            # since `_run` updates it after every successful request
            state = self.helper.get_state() or {}
            cursor = state.get("last_cursor", cursor)
            self.helper.connector_logger.error(str(ex))
            message = f"Connector encountered an error, cursor updated to {cursor}"
            self.helper.api.work.to_processed(work_id, message)

    def run(self):
        self.helper.schedule_iso(
            message_callback=self.process_message, duration_period=self.duration_period
        )

    def get_collection_url(self):
        return urljoin(
            self.base_url, "v2/inthreat/collections", self.collection, "objects"
        )

    def get_relationship(self, indicator_id: str):
        return urljoin(
            self.base_url, "v2/inthreat/objects", indicator_id, "relationships"
        )

    def get_object_url(self, ids: Iterable):
        return urljoin(self.base_url, "v2/inthreat/objects", ",".join(ids))

    def get_relationship_url(self, ids: Iterable):
        return urljoin(self.base_url, "v2/inthreat/relationships", ",".join(ids))

    def get_file_url(self, item_id: str, file_hash: str):
        return urljoin(
            self.base_url, "v2/inthreat/objects", item_id, "files", file_hash
        )

    def generate_first_cursor(self) -> str:
        """
        Generate the first cursor to interrogate the API
        so we don't start at the beginning.
        """
        self.helper.connector_logger.info(
            "Using start date to build the first cursor",
            meta={"start_date": self.start_date.isoformat()},
        )
        # The setting is always timezone-aware: UTC, truncated to the second, "Z" suffix
        start = (
            self.start_date.astimezone(timezone.utc)
            .replace(tzinfo=None)
            .isoformat(timespec="seconds")
            + "Z"
        )

        return base64.b64encode(start.encode("utf-8")).decode("utf-8")

    @staticmethod
    def chunks(items, chunk_size):
        """
        Yield successive n-sized chunks from items.
        """
        for i in range(0, len(items), chunk_size):
            yield items[i : i + chunk_size]

    def _run(self, cursor, work_id):

        current_time = f"{datetime.now(timezone.utc).isoformat()}"
        current_cursor = base64.b64encode(current_time.encode("utf-8")).decode("utf-8")

        params = {"limit": self.limit, "cursor": cursor}
        if self.requested_types:
            params["match[type]"] = self.requested_types

        data = self._send_request(self.get_collection_url(), params)
        if not data:
            return cursor

        cursor = data["next_cursor"] or current_cursor  # In case next_cursor is None
        items = data["items"]
        if not items or len(items) == 0:
            return cursor

        items = self._retrieve_references(items)
        self._add_main_observable_type_to_indicators(items, self.confidence_score)
        if self.create_observables:
            self._add_create_observables_to_indicators(items)
        self._clean_external_references_fields(items)
        items = self._clean_ic_fields(items)
        self._add_files_to_items(items)

        # Getting source refs and add as labels in entity
        self._add_sources_to_items(items)

        if self.import_ioc_relationships:
            # Retrieve all related object to IOC and relationship
            [all_related_objects, all_relationships] = (
                self._retrieve_related_objects_and_relationships(items)
            )

            if self.import_source_list:
                all_related_objects = self._add_sources_to_items(all_related_objects)

            items += all_related_objects + all_relationships

        self._limit_external_references(items)

        if not self.send_confidence:
            self._remove_confidence_from_items(items)

        bundle = self.helper.stix2_create_bundle(items)
        try:
            self.helper.send_stix2_bundle(bundle, work_id=work_id)
        except RecursionError:
            self.helper.connector_logger.error(
                "A recursion error occured, circular dependencies detected in the Sekoia bundle, sending the whole "
                "bundle but please fix it "
            )
            self.helper.send_stix2_bundle(bundle, work_id=work_id)

        self.helper.set_state({"last_cursor": cursor})
        return cursor

    def _clean_external_references_fields(self, items: List[Dict]):
        """
        Remove empty values from external references and add link to original object in Sekoia.io platform
        """
        for item in items:
            has_sekoia_source = False
            external_references = item.setdefault("external_references", [])
            for ref in external_references:
                if ref.get("source_name") == SEKOIA_SOURCE_NAME:
                    has_sekoia_source = True
                for key in list(ref.keys()):
                    if not ref[key]:
                        del ref[key]
            if not has_sekoia_source:
                external_references.append(
                    {
                        "source_name": SEKOIA_SOURCE_NAME,
                        "url": f"https://app.sekoia.io/intelligence/objects/{item['id']}",
                    }
                )

    def _limit_external_references(self, items: List[Dict]):
        """
        Keep at most `max_external_references` external references on each object.

        The references are kept in this order: the Sekoia.io reference,
        then the references from other sources, then the sandbox references.
        Inside each group, the order of the Sekoia.io API is kept.
        """
        if self.max_external_references is None:
            return

        limited_objects = 0
        removed_references = 0
        for item in items:
            external_references = item.get("external_references") or []
            if len(external_references) <= self.max_external_references:
                continue
            # sorted() is stable, so each group keeps the API order.
            external_references = sorted(
                external_references, key=self._external_reference_rank
            )
            item["external_references"] = external_references[
                : self.max_external_references
            ]
            limited_objects += 1
            removed_references += (
                len(external_references) - self.max_external_references
            )

        if limited_objects:
            self.helper.connector_logger.info(
                "External references limited",
                {
                    "max_external_references": self.max_external_references,
                    "limited_objects": limited_objects,
                    "removed_references": removed_references,
                },
            )

    @staticmethod
    def _external_reference_rank(external_reference: Dict) -> int:
        """Rank used to choose which external references to keep (lowest first)."""
        source_name = external_reference.get("source_name") or ""
        if source_name == SEKOIA_SOURCE_NAME:
            return 0
        if source_name.lower() in SANDBOX_SOURCE_NAMES:
            return 2
        return 1

    def _clean_ic_fields(self, items: List[Dict]) -> List[Dict]:
        """
        Remove fields specific to the Intelligence Center
        that will not add value in OpenCTI
        """
        return [
            {
                field: value
                for field, value in item.items()
                if not self._field_to_ignore(field)
            }
            for item in items
        ]

    @staticmethod
    def _field_to_ignore(field: str) -> bool:
        return field.startswith("x_ic")

    def _retrieve_related_objects_and_relationships(self, indicators: List[Dict]):
        all_related_objects = []
        all_relationships = []
        for indicator in indicators:
            indicator_id = indicator["id"]
            if not indicator_id.startswith("indicator--"):
                continue
            try:
                all_data = self._send_request(self.get_relationship(indicator_id))
            except Exception as e:
                self.helper.connector_logger.error(
                    "[ERROR] An error occurred while retrieving related entities for indicator",
                    {"indicator_id": indicator_id, "error": str(e)},
                )
                continue
            if "items" in all_data:
                for data in all_data["items"]:
                    if "related_object" in data:
                        all_related_objects.append(data["related_object"])
                    if "relationship" in data:
                        all_relationships.append(data["relationship"])
            else:
                self.helper.connector_logger.debug(
                    "[DEBUG] No object associated with the indicator",
                    {"indicator_id": indicator_id},
                )

        uniq_related_objects = list(
            {obj["id"]: obj for obj in all_related_objects}.values()
        )

        return [uniq_related_objects, all_relationships]

    @staticmethod
    def _add_create_observables_to_indicators(items: List[Dict]):
        for item in items:
            if item.get("type") == "indicator":
                item["x_opencti_create_observables"] = True

    @staticmethod
    def _add_main_observable_type_to_indicators(
        items: List[Dict], confidence_score: int | None
    ):
        for item in items:
            if (
                item.get("type") == "indicator"
                and item.get("x_ic_observable_types") is not None
                and len(item.get("x_ic_observable_types")) > 0
            ):
                stix_type = item.get("x_ic_observable_types")[0]
                item["x_opencti_main_observable_type"] = (
                    OpenCTIStix2Utils.stix_observable_opencti_type(stix_type)
                )
                if confidence_score is not None:
                    item["x_opencti_score"] = confidence_score
                else:
                    item["x_opencti_score"] = item.get("confidence", None)
                if item.get("revoked") is True:
                    item["valid_until"] = item.get("modified")
                    # Since OpenCTI 6.8.9, an upsert with an unchanged score keeps the
                    # stored revoked and valid_until values, so the revocation would be
                    # ignored. A score of 0 changes the score and lets it through.
                    item["x_opencti_score"] = 0

    @staticmethod
    def _remove_confidence_from_items(items: List[Dict]):
        for item in items:
            item.pop("confidence", None)

    def _retrieve_references(
        self, items: List[Dict], current_depth: int = 0
    ) -> List[Dict]:
        """
        Retrieve the references that appears in the given items.

        To avoid having an infinite recursion a safe guard has been implemented.
        """
        if current_depth == 5:
            # Safeguard to avoid infinite recursion if an object was not found for example
            return items

        items = self._update_mapped_refs(items)
        to_fetch = self._get_missing_refs(items)
        for ref in list(to_fetch):
            if ref in self._cache:
                items.append(self._cache[ref])
                to_fetch.remove(ref)
        if not to_fetch:
            return items

        objects_to_fetch = [i for i in to_fetch if not i.startswith("relationship--")]
        items += self._retrieve_by_ids(objects_to_fetch, self.get_object_url)

        relationships_to_fetch = [i for i in to_fetch if i.startswith("relationship--")]
        items += self._retrieve_by_ids(
            relationships_to_fetch, self.get_relationship_url
        )
        # Avoid circular
        final_items = []
        for item in items:
            if "created_by_ref" in item and item["created_by_ref"] == item["id"]:
                del item["created_by_ref"]
            final_items.append(item)
        return self._retrieve_references(final_items, current_depth + 1)

    def _get_missing_refs(self, items: List[Dict]) -> Set:
        """
        Get the object's references that are missing
        """
        ids = {item["id"] for item in items}
        refs = set()
        for item in items:
            refs.update(item.get("object_marking_refs", []))
            if item.get("created_by_ref"):
                refs.add(item["created_by_ref"])
            if item["type"] == "report":
                object_refs = [
                    ref
                    for ref in item.get("object_refs", [])
                    if not self._is_mapped_ref(ref)
                ]
                refs.update(object_refs)
            if item["type"] == "relationship":
                if not self._is_mapped_ref(item["source_ref"]):
                    refs.add(item["source_ref"])
                if not self._is_mapped_ref(item["target_ref"]):
                    refs.add(item["target_ref"])
        return refs - ids

    def _is_mapped_ref(self, ref: str) -> bool:
        """
        Whether or not the reference is a mapped one.
        """
        return (
            ref in self._geography_mapping.values()
            or ref in self._sectors_mapping.values()
        )

    def _update_mapped_refs(self, items: List[Dict]):
        """
        Update references that are mapped between SEKOIA and OpenCTI.

        This way we will be able to create links with OpenCTI own sectors and locations.
        """
        for item in items:
            if item.get("object_marking_refs"):
                item["object_marking_refs"] = self._replace_mapped_refs(
                    item["object_marking_refs"]
                )
            if item.get("object_refs"):
                item["object_refs"] = self._replace_mapped_refs(item["object_refs"])
            if item.get("source_ref"):
                item["source_ref"] = self._get_mapped_ref(item["source_ref"])
            if item.get("target_ref"):
                item["target_ref"] = self._get_mapped_ref(item["target_ref"])
        return items

    def _replace_mapped_refs(self, refs: List):
        for i, ref in enumerate(refs):
            refs[i] = self._get_mapped_ref(ref)
        return refs

    def _get_mapped_ref(self, ref: str):
        if ref in self._geography_mapping:
            return self._geography_mapping[ref]
        if ref in self._sectors_mapping:
            return self._sectors_mapping[ref]
        return ref

    def _retrieve_by_ids(self, ids, url_callback):
        """
        Fetch the items for the given ids.
        """
        items = []
        for chunk in self.chunks(ids, 40):
            url = url_callback(chunk)
            res = self._send_request(url)
            if not res:
                continue
            if "items" in res:
                items.extend(res["items"])
                for item in res["items"]:
                    self._clean_and_add_to_cache(item)
            if "data" in res:
                items.append(res["data"])
                self._clean_and_add_to_cache(res["data"])
        return items

    def _clean_and_add_to_cache(self, item):
        """
        Add item to the cache only if it is an identity or a marking definition
        """
        if item["id"].startswith("marking-definition--") or item["id"].startswith(
            "identity--"
        ):
            if item["id"].startswith("marking-definition--"):
                item.pop("object_marking_refs", None)

            # Apply cache size limit with FIFO eviction
            if len(self._cache) >= self._max_identity_cache_size:
                # Remove oldest entry
                self._cache.pop(next(iter(self._cache)))
            self._cache[item["id"]] = item

    def _send_request(self, url, params=None, binary=False):
        """
        Sends the HTTP request and handle the errors
        """
        try:
            headers = {"Authorization": f"Bearer {self.api_key}"}
            param_string = (
                "&".join(f"{k}={v}" for k, v in params.items()) if params else ""
            )
            self.helper.connector_logger.debug(
                f"Sending request to: {url} with params {param_string}"
            )
            res = requests.get(url, params=params, headers=headers, timeout=60)
            res.raise_for_status()
            if binary:
                return res.content
            return res.json()
        except RequestException as ex:
            # A Response is falsy for 4xx/5xx statuses: compare with None
            if ex.response is not None:
                error = f"Request failed with status: {ex.response.status_code}"
                self.helper.connector_logger.error(error)
            else:
                self.helper.connector_logger.error(str(ex))
            return None

    def _load_data_sets(self):
        # Mapping between SEKOIA sectors/locations and OpenCTI ones
        ## MODIFICATION BY CYRILYXE
        #   Use of the global variable : gbl_scriptDir
        #   For using absolute path and not relative ones
        global gbl_scriptDir  # noqa: F824

        self.helper.connector_logger.info("Loading locations mapping")
        with open(os.path.join(gbl_scriptDir, "../data/geography_mapping.json")) as fp:
            self._geography_mapping: Dict = json.load(fp)

        self.helper.connector_logger.info("Loading sectors mapping")
        with open(os.path.join(gbl_scriptDir, "../data/sectors_mapping.json")) as fp:
            self._sectors_mapping: Dict = json.load(fp)

        # Adds OpenCTI sectors/locations to cache
        self.helper.connector_logger.info("Loading OpenCTI sectors")
        with open(os.path.join(gbl_scriptDir, "../data/sectors.json")) as fp:
            objects = json.load(fp)["objects"]
            for sector in objects:
                self._clean_and_add_to_cache(sector)

        self.helper.connector_logger.info("Loading OpenCTI locations")
        with open(os.path.join(gbl_scriptDir, "../data/geography.json")) as fp:
            for geography in json.load(fp)["objects"]:
                self._clean_and_add_to_cache(geography)

    def _add_files_to_items(self, items: List[Dict]):
        for item in items:
            if not item.get("x_inthreat_uploaded_files"):
                continue
            item["x_opencti_files"] = []
            for file in item.get("x_inthreat_uploaded_files", []):
                url = self.get_file_url(item["id"], file["sha256"])

                if "mime_type" in file and file["mime_type"] == "application/pdf":
                    if "file_name" in file:
                        # Check that the extension exists in the file_name. If not, it will be added.
                        if not os.path.splitext(file["file_name"])[1]:
                            file["file_name"] += ".pdf"

                data = self._send_request(url, binary=True)
                if data:
                    item["x_opencti_files"].append(
                        {
                            "name": file["file_name"],
                            "data": base64.b64encode(data).decode("utf-8"),
                            "mime_type": file.get("mime_type", "text/plain"),
                            "no_trigger_import": True,
                        }
                    )

    def _create_custom_label(self, name_label: str, color_label: str):
        """
        This method allows you to create a custom label, using the OpenCTI API.

        :param name_label: A parameter giving the name of the label.
        :param color_label: A parameter giving the color of the label.
        """

        new_custom_label = self.helper.api.label.read_or_create_unchecked(
            value=name_label, color=color_label
        )
        if new_custom_label is None:
            self.helper.connector_logger.error(
                "[ERROR] The label could not be created. If your connector does not have the permission to create "
                "labels, "
                "please create it manually before launching",
                {"name_label": name_label},
            )
        else:
            self.all_labels.append(new_custom_label["value"])

    def _add_sources_to_items(self, items: List[Dict]):
        object_list = []
        for item in items:

            labels = []
            label_names = []
            source_refs_to_fetch: List[str] = item.get("x_inthreat_sources_refs", [])
            for source_ref in item.get("x_inthreat_sources_refs", []):
                if source_ref in self._cache:
                    source = self._cache[source_ref]
                    labels.append(f'source:{source["name"]}'.lower())
                    source_refs_to_fetch.remove(source_ref)

            for source in self._retrieve_by_ids(
                source_refs_to_fetch, self.get_object_url
            ):
                labels.append(f'source:{source["name"]}'.lower())

            for label_name in labels:
                if label_name not in self.all_labels:
                    self._create_custom_label(label_name, "#f8c167")
                label_names.append(label_name)

            if label_names:
                if item.get("x_opencti_labels", []):
                    item["x_opencti_labels"].extend(label_names)
                else:
                    item["x_opencti_labels"] = label_names
            object_list.append(item)

        return object_list
