import base64
import json
import os
import re
import time
from datetime import datetime
from typing import Callable, Dict, List, Optional, Set

import stix2
from pycti import (
    CustomObservableICCID,
    CustomObservableIMEI,
    CustomObservableIMSI,
    CustomObservablePhoneNumber,
    OpenCTIConnectorHelper,
    Report,
    StixCoreRelationship,
)
from pydantic.v1 import BaseModel
from reportimporter.constants import (
    ANALYSIS_TYPE,
    ENTITY_CLASS,
    OBSERVABLE_CLASS,
    RESULT_FORMAT_CATEGORY,
    RESULT_FORMAT_MATCH,
    RESULT_FORMAT_TYPE,
)
from reportimporter.entity_cache import EntityCache
from reportimporter.models import EntityConfig, Observable
from reportimporter.report_parser import ReportParser
from reportimporter.settings import ConnectorSettings
from reportimporter.util import MyConfigParser

# Matched entities checked per query: keeps one filter, and one request, small
# whatever the number of entities a document names.
ENTITY_IDS_PER_QUERY = 500


class ReportImporter:
    def __init__(self) -> None:
        # Instantiate the connector helper from config
        base_path = os.path.dirname(os.path.abspath(__file__))

        self.config = ConnectorSettings()
        helper_config = self.config.to_helper_config()
        # pycti reads CONNECTOR_TYPE from the environment before the config dict,
        # and a catalog deployment always injects it: align it with the mode.
        os.environ["CONNECTOR_TYPE"] = helper_config["connector"]["type"]
        self.helper = OpenCTIConnectorHelper(config=helper_config)
        self.create_indicator = self.config.import_document.create_indicator
        self.current_file = None

        # Load Entity and Observable configs
        observable_config_file = base_path + "/config/observable_config.ini"
        entity_config_file = base_path + "/config/entity_config.ini"

        if os.path.isfile(observable_config_file) and os.path.isfile(
            entity_config_file
        ):
            self.observable_config = self._parse_config(
                observable_config_file, Observable
            )
        else:
            raise FileNotFoundError(f"{observable_config_file} was not found")

        if os.path.isfile(entity_config_file):
            self.entity_config = self._parse_config(entity_config_file, EntityConfig)
        else:
            raise FileNotFoundError(f"{entity_config_file} was not found")

        self.entity_cache = EntityCache(
            self.helper,
            self.entity_config,
            ttl=self.config.import_document.entity_cache_ttl,
        )
        self.file = None

    def _new_parser(self) -> ReportParser:
        entity_list, entity_matcher = self.entity_cache.get()
        return ReportParser(
            self.helper, entity_list, self.observable_config, entity_matcher
        )

    def _process_message(self, data: Dict) -> str:
        message_start = time.perf_counter()
        event_type = data.get("event_type", None)
        self.helper.log_info("[timing] Processing new message")
        self.file = None

        try:
            if event_type == "INTERNAL_ANALYSIS":
                content_type = data.get("content_type", None)
                if content_type == "file":
                    return self._process_file_analysis(data)
                elif content_type == "fields":
                    return self._process_fields_analysis(data)
                else:
                    return "Analysis type not recognized"
            else:
                return self._process_import(data)
        finally:
            self.helper.log_info(
                f"[timing] Finished message in "
                f"{time.perf_counter() - message_start:.2f}s"
            )

    def _process_file_analysis(self, data: Dict) -> str:
        file_name = self._download_import_file(data)

        parser = self._new_parser()
        # If the file ID contains "import/global", attach it as x_opencti_files in the bundle
        if "import/global" in data["file_id"]:
            file_data = open(file_name, "rb").read()
            file_data_encoded = base64.b64encode(file_data)
            self.file = {
                "name": data["file_id"].replace("import/global/", ""),
                "data": file_data_encoded,
                "mime_type": "application/pdf",
                "no_trigger_import": True,
            }
        parsed_data = parser.run_raw_parser(file_name, data["file_mime"])
        os.remove(file_name)

        parsed_result = self._extract_elements_id(parsed_data)
        self._push_analysis_results(data, parsed_result)

        return "Analysis finished, found " + str(len(parsed_result)) + " elements"

    def _process_fields_analysis(self, data: Dict) -> str:
        if "content_fields" not in data:
            return "Connector couldn't retrieve fields to analyse"
        fields = data.get("content_fields")

        if "entity_id" not in data or "entity_type" not in data:
            return "Connector couldn't retrieve entity to analyse"
        entity_id = data.get("entity_id")
        entity_type = data.get("entity_type")

        fields_to_analyze = self._resolve_fields_to_analyze(
            entity_id, entity_type, fields
        )
        raw_text_to_analyze = " ".join(fields_to_analyze.values())

        parser = self._new_parser()
        parsed_data = parser.parse(raw_text_to_analyze)

        parsed_result = self._extract_elements_id(parsed_data)
        self._push_analysis_results(data, parsed_result)

        return "Analysis finished, found " + str(len(parsed_result)) + " elements"

    def _push_analysis_results(self, request_data: Dict, parsed_data: Dict):
        analysis_name = request_data.get("analysis_name", None)
        content_source = request_data.get("content_source", None)
        content_type = request_data.get("content_type", None)
        entity_id = request_data.get("entity_id", None)
        parsed_data_json = json.dumps(parsed_data)
        self.helper.api.stix_core_object.push_analysis(
            entity_id,
            analysis_name,
            parsed_data_json,
            content_source,
            content_type,
            ANALYSIS_TYPE,
        )

    def _forget_unreadable_entity(self, entity_id: str, **context) -> None:
        """Skip a matched entity deleted since the entity cache loaded it."""
        self.helper.connector_logger.warning(
            "Matched entity skipped: it can no longer be read",
            {"id": entity_id, **context},
        )
        self.entity_cache.invalidate(entity_id)

    def _forget_merged_entity(self, entity_id: str, merged_into: str) -> None:
        """Report the entity a matched one was merged into, and forget the old.

        The next update of the cache brings the names of the merged entity.
        """
        self.helper.connector_logger.info(
            "Matched entity was merged into another: reporting that one",
            {"id": entity_id, "merged_into": merged_into},
        )
        self.entity_cache.invalidate(entity_id)

    def _current_entity_ids(self, entity_ids: Set[str]) -> Dict[str, str]:
        """Map each matched entity to its id on the platform now.

        The entity cache can hold an entity deleted or merged since it was
        loaded. A deleted one has no id in the result; one merged into another
        maps to the other, which keeps the merged id in its stix ids.
        """
        current: Dict[str, str] = {}
        ordered_ids = sorted(entity_ids)
        for start in range(0, len(ordered_ids), ENTITY_IDS_PER_QUERY):
            batch = ordered_ids[start : start + ENTITY_IDS_PER_QUERY]
            found = self.helper.api.stix_core_object.list(
                filters={
                    "mode": "and",
                    "filters": [{"key": "ids", "values": batch}],
                    "filterGroups": [],
                },
                customAttributes="standard_id\nx_opencti_stix_ids",
                getAll=True,
            )
            batch_ids = set(batch)
            merged: Dict[str, str] = {}
            for item in found or []:
                standard_id = item.get("standard_id")
                if standard_id in batch_ids:
                    current[standard_id] = standard_id
                for stix_id in item.get("x_opencti_stix_ids") or []:
                    if stix_id in batch_ids:
                        merged[stix_id] = standard_id
            for entity_id, merged_into in merged.items():
                current.setdefault(entity_id, merged_into)

        for entity_id in ordered_ids:
            if entity_id not in current:
                self._forget_unreadable_entity(entity_id)
            elif current[entity_id] != entity_id:
                self._forget_merged_entity(entity_id, current[entity_id])
        return current

    def _extract_elements_id(self, parsed_elements: Dict):
        current_entity_ids = self._current_entity_ids(
            {
                value[RESULT_FORMAT_MATCH]
                for value in parsed_elements.values()
                if value[RESULT_FORMAT_TYPE] == ENTITY_CLASS
            }
        )
        result = {}
        for parse_element_key in parsed_elements:
            parsed_element_value = parsed_elements[parse_element_key]
            if parsed_element_value[RESULT_FORMAT_TYPE] == ENTITY_CLASS:
                current_id = current_entity_ids.get(
                    parsed_element_value[RESULT_FORMAT_MATCH]
                )
                if current_id is not None:
                    result[parse_element_key] = current_id
            elif parsed_element_value[RESULT_FORMAT_TYPE] == OBSERVABLE_CLASS:
                element_id = self._extract_element_id(parsed_element_value)
                if element_id is not None:
                    result[parse_element_key] = element_id

        return result

    def _extract_element_id(self, data: Dict):
        stix_object = self._process_observable(data)
        if stix_object is None:
            return None
        stix_id = stix_object["id"]
        if stix_id is not None:
            return stix_id

    def _resolve_fields_to_analyze(
        self, entity_id: str, entity_type: str, fields: str
    ) -> Dict:
        fields_list = fields.split(" ")

        reader_func = self.helper.api.stix2.get_reader(entity_type)
        entity = reader_func(id=entity_id, customAttributes=fields)
        fields_dict = {}
        if entity is None:
            return fields_dict

        for field in fields_list:
            field_value = entity.get(field)
            if field_value:
                fields_dict[field] = field_value

        return fields_dict

    def _process_import(self, data: Dict) -> str:
        download_start = time.perf_counter()
        file_name = self._download_import_file(data)
        try:
            file_size = os.path.getsize(file_name)
        except OSError:
            file_size = None
        self.helper.log_info(
            f"[timing] Downloaded file '{file_name}' "
            f"(size={file_size if file_size is not None else 'unknown'} bytes, "
            f"mime={data.get('file_mime')}) in "
            f"{time.perf_counter() - download_start:.2f}s"
        )

        entity_id = data.get("entity_id", None)
        file_markings = data.get("file_markings", [])
        bypass_validation = data.get("bypass_validation", False)
        entity = (
            self.helper.api.stix_core_object.read(id=entity_id)
            if entity_id is not None
            else None
        )
        if self.helper.get_only_contextual() and entity is None:
            return "Connector is only contextual and entity is not defined. Nothing was imported"

        # Bring the cached entity set up to date with OpenCTI
        collect_start = time.perf_counter()
        parser = self._new_parser()
        self.helper.log_info(
            f"[timing] Loaded {len(parser.entity_list)} entities to look for in "
            f"{time.perf_counter() - collect_start:.2f}s"
        )

        if "import/global" in data["file_id"]:
            file_data = open(file_name, "rb").read()
            file_data_encoded = base64.b64encode(file_data)
            self.file = {
                "name": data["file_id"].replace("import/global/", ""),
                "data": file_data_encoded,
                "mime_type": "application/pdf",
                "no_trigger_import": True,
            }

        parse_start = time.perf_counter()
        parsed = parser.run_parser(file_name, data["file_mime"])
        self.helper.log_info(
            f"[timing] Parsed file '{file_name}' in "
            f"{time.perf_counter() - parse_start:.2f}s"
        )
        os.remove(file_name)

        if not parsed:
            return "No information extracted from report"

        # Process parsing results
        self.helper.log_debug("Results: {}".format(parsed))
        observables, entities = self._process_parsing_results(parsed, entity)

        # Send results to OpenCTI
        send_start = time.perf_counter()
        observable_cnt = self._process_parsed_objects(
            entity, observables, entities, bypass_validation, file_name, file_markings
        )
        self.helper.log_info(
            f"[timing] Sent results to OpenCTI in "
            f"{time.perf_counter() - send_start:.2f}s"
        )
        entity_cnt = len(entities)

        if self.helper.get_validate_before_import() and not bypass_validation:
            return "Generated bundle sent for validation"
        else:
            return (
                f"Sent {observable_cnt} observables, 1 report update and {entity_cnt} entity connections as stix "
                f"bundle for worker import "
            )

    def start(self) -> None:
        self.helper.listen(self._process_message)

    def _download_import_file(self, data: Dict) -> str:
        file_fetch = data["file_fetch"]
        file_uri = self.helper.opencti_url + file_fetch

        # Downloading and saving file to connector
        self.helper.log_info("Importing the file " + file_uri)
        file_name = os.path.basename(file_fetch)
        file_content = self.helper.api.fetch_opencti_file(file_uri, True)

        """
        On Windows, the invalid characters are different, so the behavior is not the same as Linux
        It only happens with free text on local setup running on windows. Never on prod.
        """
        os_system = os.name

        # If windows detection, replacement of invalid characters
        if os_system == "nt":
            file_name = re.sub(r'[\\/:*?"<>|]', "_", file_name)

        with open(file_name, "wb") as f:
            f.write(file_content)

        return file_name

    @staticmethod
    def _parse_config(config_file: str, file_class: Callable) -> List[BaseModel]:
        config = MyConfigParser()
        config.read(config_file)

        config_list = []
        for section, content in config.as_dict().items():
            content["name"] = section
            config_object = file_class(**content)
            config_list.append(config_object)

        return config_list

    def _process_parsing_results(
        self, parsed: List[Dict], context_entity: Dict
    ) -> (List[Dict], List[str]):
        observables = []
        entities = []
        if context_entity is not None:
            object_markings = [
                x["standard_id"] for x in context_entity.get("objectMarking", [])
            ]
            # external_references = [x['standard_id'] for x in report.get('externalReferences', [])]
            # labels = [x['standard_id'] for x in report.get('objectLabel', [])]
        else:
            object_markings = []
        for match in parsed:
            if match[RESULT_FORMAT_TYPE] == OBSERVABLE_CLASS:
                self._process_observable(match, object_markings, entities, observables)
            elif match[RESULT_FORMAT_TYPE] == ENTITY_CLASS:
                stix_type = "-".join(
                    x[:1].upper() + x[1:]
                    for x in match[RESULT_FORMAT_CATEGORY].split("_")
                )
                entity_stix = self._export_matched_entity(
                    stix_type, match[RESULT_FORMAT_MATCH]
                )
                if entity_stix is not None:
                    entities.append(entity_stix)
            else:
                self.helper.log_info("Odd data received: {}".format(match))

        return observables, entities

    def _export_matched_entity(self, stix_type: str, entity_id: str) -> Optional[Dict]:
        """Export a matched entity, or the one it was merged into.

        Returns None when it cannot be exported: deleted since the entity cache
        loaded it, or, while it still exists, refused by the export.
        """
        exported = self.helper.api.stix2.get_stix_bundle_or_object_from_entity_id(
            entity_type=stix_type, entity_id=entity_id, only_entity=True
        )
        # The export returns the entity, or an empty bundle when it found none.
        if exported.get("type") != "bundle":
            # Read through its old id, a merged entity comes back with its new one.
            if exported["id"] != entity_id:
                self._forget_merged_entity(entity_id, exported["id"])
            return exported

        if self.helper.api.stix_core_object.read(id=entity_id) is None:
            self._forget_unreadable_entity(entity_id, type=stix_type)
        else:
            # Not a stale cache entry: keep it, and say the export failed.
            self.helper.connector_logger.error(
                "Matched entity skipped: it exists but could not be exported",
                {"id": entity_id, "type": stix_type},
            )
        return None

    def _process_observable(
        self,
        match: Dict,
        object_markings=None,
        entities=None,
        observables=None,
    ):
        if object_markings is None:
            object_markings = []
        if match[RESULT_FORMAT_CATEGORY] == "Vulnerability.name":
            entity = self.helper.api.vulnerability.read(
                filters={
                    "mode": "and",
                    "filters": [
                        {"key": "name", "values": [match[RESULT_FORMAT_MATCH]]}
                    ],
                    "filterGroups": [],
                }
            )
            if entity is None:
                self.helper.log_info(
                    f"Vulnerability with name '{match[RESULT_FORMAT_MATCH]}' could not be "
                    f"found. Is the CVE Connector activated?"
                )
                return
            entity_stix_bundle = (
                self.helper.api.stix2.get_stix_bundle_or_object_from_entity_id(
                    entity_type=entity["entity_type"], entity_id=entity["id"]
                )
            )
            if len(entity_stix_bundle["objects"]) == 0:
                raise ValueError("Entity cannot be found or exported")
            entity_stix = [
                object
                for object in entity_stix_bundle["objects"]
                if "x_opencti_id" in object and object["x_opencti_id"] == entity["id"]
            ][0]
            if entities is not None:
                entities.append(entity_stix)
            return entity_stix
        elif match[RESULT_FORMAT_CATEGORY] == "Attack-Pattern.x_mitre_id":
            entity = self.helper.api.attack_pattern.read(
                filters={
                    "mode": "and",
                    "filters": [
                        {
                            "key": "x_mitre_id",
                            "values": [match[RESULT_FORMAT_MATCH]],
                        }
                    ],
                    "filterGroups": [],
                }
            )
            if entity is None:
                self.helper.log_info(
                    f"AttackPattern with MITRE ID '{match[RESULT_FORMAT_MATCH]}' could not be "
                    f"found. Is the MITRE Connector activated?"
                )
                return
            entity_stix_bundle = (
                self.helper.api.stix2.get_stix_bundle_or_object_from_entity_id(
                    entity_type=entity["entity_type"], entity_id=entity["id"]
                )
            )
            if len(entity_stix_bundle["objects"]) == 0:
                raise ValueError("Entity cannot be found or exported")
            entity_stix = [
                object
                for object in entity_stix_bundle["objects"]
                if "x_opencti_id" in object and object["x_opencti_id"] == entity["id"]
            ][0]
            if entities is not None:
                entities.append(entity_stix)
            return entity_stix
        else:
            observable = None
            # SCO custom properties shared across every emitted observable
            # type. ``x_opencti_created_by_ref`` is intentionally NOT set
            # here: per OpenCTI-Platform/opencti#14105 the importer no
            # longer propagates the triggering entity's author onto the
            # extracted observables — they must keep the bundle author
            # (or no author) so that, in draft mode, a list of IPs
            # extracted from a Report does not silently inherit the
            # Report's author.
            custom_properties = {
                "x_opencti_create_indicator": self.create_indicator,
            }
            if match[RESULT_FORMAT_CATEGORY] == "Autonomous-System.number":
                observable = stix2.AutonomousSystem(
                    number=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Domain-Name.value":
                observable = stix2.DomainName(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Email-Addr.value":
                observable = stix2.EmailAddress(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "File.name":
                observable = stix2.File(
                    name=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "IPv4-Addr.value":
                observable = stix2.IPv4Address(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "IPv6-Addr.value":
                observable = stix2.IPv6Address(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Mac-Addr.value":
                observable = stix2.MACAddress(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "File.hashes.MD5":
                observable = stix2.File(
                    hashes={"MD5": match[RESULT_FORMAT_MATCH]},
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "File.hashes.SHA-1":
                observable = stix2.File(
                    hashes={"SHA-1": match[RESULT_FORMAT_MATCH]},
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "File.hashes.SHA-256":
                observable = stix2.File(
                    hashes={"SHA-256": match[RESULT_FORMAT_MATCH]},
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "File.hashes.SHA-512":
                observable = stix2.File(
                    hashes={"SHA-512": match[RESULT_FORMAT_MATCH]},
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Windows-Registry-Key.key":
                observable = stix2.WindowsRegistryKey(
                    key=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Url.value":
                value = match[RESULT_FORMAT_MATCH]
                if match[RESULT_FORMAT_MATCH].endswith(","):
                    value = match[RESULT_FORMAT_MATCH][:-1]
                observable = stix2.URL(
                    value=value,
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "Phone-Number.value":
                observable = CustomObservablePhoneNumber(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "IMEI.value":
                observable = CustomObservableIMEI(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "ICCID.value":
                observable = CustomObservableICCID(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            elif match[RESULT_FORMAT_CATEGORY] == "IMSI.value":
                observable = CustomObservableIMSI(
                    value=match[RESULT_FORMAT_MATCH],
                    object_marking_refs=object_markings,
                    custom_properties=custom_properties,
                )
            if observable is not None and observables is not None:
                observables.append(observable)
            return observable

    def _convert_id(self, type, standard_id):
        if type == "Case-Incident":
            return "x-opencti-" + standard_id
        if type == "Case-Rfi":
            return "x-opencti-" + standard_id
        if type == "Case-Rft":
            return "x-opencti-" + standard_id
        if type == "Feedback":
            return "x-opencti-" + standard_id
        if type == "Task":
            return "x-opencti-" + standard_id
        if type == "Data-Component":
            return "x-mitre-" + standard_id
        if type == "Data-Source":
            return "x-mitre-" + standard_id
        return standard_id

    def _process_parsed_objects(
        self,
        entity: Dict,
        observables: List,
        entities: List,
        bypass_validation: bool,
        file_name: str,
        file_markings: List,
    ) -> int:
        if len(observables) == 0 and len(entities) == 0:
            return 0
        ids = []
        observables_ids = []
        entities_ids = []
        for o in observables:
            if o["id"] not in ids:
                observables_ids.append(o["id"])
                ids.append(o["id"])
        for e in entities:
            if e["id"] not in ids:
                entities_ids.append(e["id"])
                ids.append(e["id"])
        if entity is not None:
            entity_stix_bundle = (
                self.helper.api.stix2.get_stix_bundle_or_object_from_entity_id(
                    entity_type=entity["entity_type"], entity_id=entity["id"]
                )
            )
            if len(entity_stix_bundle["objects"]) == 0:
                raise ValueError("Entity cannot be found or exported")
            entity_stix = [
                object
                for object in entity_stix_bundle["objects"]
                if object["id"]
                == self._convert_id(entity["entity_type"], entity["standard_id"])
            ][0]
            relationships = []
            # For containers, just insert everything in it
            if (
                entity_stix["type"] == "report"
                or entity_stix["type"] == "grouping"
                or entity_stix["type"] == "x-opencti-case-incident"
                or entity_stix["type"] == "x-opencti-case-rfi"
                or entity_stix["type"] == "x-opencti-case-rft"
                or entity_stix["type"] == "note"
                or entity_stix["type"] == "opinion"
            ):
                entity_stix["object_refs"] = (
                    entity_stix["object_refs"] + observables_ids + entities_ids
                    if "object_refs" in entity_stix
                    else observables_ids + entities_ids
                )
                entity_stix["x_opencti_files"] = (
                    [self.file] if self.file is not None else []
                )
            # For observed data, just insert all observables in it
            elif entity_stix["type"] == "observed-data":
                entity_stix["object_refs"] = (
                    entity_stix["object_refs"] + observables_ids
                    if "object_refs" in entity_stix
                    else observables_ids
                )
            else:
                # For all other entities, relate all observables
                for observable in observables:
                    relationships.append(
                        stix2.Relationship(
                            id=StixCoreRelationship.generate_id(
                                "related-to", observable["id"], entity_stix["id"]
                            ),
                            relationship_type="related-to",
                            source_ref=observable["id"],
                            target_ref=entity_stix["id"],
                            allow_custom=True,
                        )
                    )
                if entity_stix["type"] == "incident":
                    for entity_id in entities_ids:
                        # Incident attributed-to Threats
                        if (
                            entity_id.startswith("threat-actor")
                            or entity_id.startswith("intrusion-set")
                            or entity_id.startswith("campaign")
                        ):
                            relationships.append(
                                stix2.Relationship(
                                    id=StixCoreRelationship.generate_id(
                                        "attributed-to",
                                        entity_stix["id"],
                                        entity_id,
                                    ),
                                    relationship_type="attributed-to",
                                    source_ref=entity_stix["id"],
                                    target_ref=entity_id,
                                    allow_custom=True,
                                )
                            )
                        # Incident targets Vulnerabilities
                        elif entity_id.startswith("vulnerability"):
                            relationships.append(
                                stix2.Relationship(
                                    id=StixCoreRelationship.generate_id(
                                        "targets",
                                        entity_stix["id"],
                                        entity_id,
                                    ),
                                    relationship_type="targets",
                                    source_ref=entity_stix["id"],
                                    target_ref=entity_id,
                                    allow_custom=True,
                                )
                            )
                        # Incident uses Attack Patterns
                        elif entity_id.startswith("attack-pattern"):
                            relationships.append(
                                stix2.Relationship(
                                    id=StixCoreRelationship.generate_id(
                                        "uses", entity_stix["id"], entity_id
                                    ),
                                    relationship_type="uses",
                                    source_ref=entity_stix["id"],
                                    target_ref=entity_id,
                                    allow_custom=True,
                                )
                            )
                if entity_stix["type"] == "threat-actor":
                    for entity_id in entities_ids:
                        # Threat actor targets Vulnerabilities
                        if entity_id.startswith("vulnerability"):
                            relationships.append(
                                stix2.Relationship(
                                    id=StixCoreRelationship.generate_id(
                                        "targets",
                                        entity_stix["id"],
                                        entity_id,
                                    ),
                                    relationship_type="targets",
                                    source_ref=entity_stix["id"],
                                    target_ref=entity_id,
                                    allow_custom=True,
                                )
                            )
                        # Threat Actor uses Attack Patterns
                        elif entity_id.startswith("attack-pattern"):
                            relationships.append(
                                stix2.Relationship(
                                    id=StixCoreRelationship.generate_id(
                                        "uses", entity_stix["id"], entity_id
                                    ),
                                    relationship_type="uses",
                                    source_ref=entity_stix["id"],
                                    target_ref=entity_id,
                                    allow_custom=True,
                                )
                            )
            observables = observables + relationships
            observables.append(entity_stix)
        else:
            timestamp = int(time.time())
            now = datetime.utcfromtimestamp(timestamp)
            report = stix2.Report(
                id=Report.generate_id(file_name, now),
                name=file_name,
                description="Automatic import",
                published=now,
                report_types=["threat-report"],
                object_refs=observables_ids + entities_ids,
                allow_custom=True,
                custom_properties={
                    "x_opencti_files": [self.file] if self.file is not None else []
                },
            )
            observables.append(report)
        observables = observables + entities
        bundles_sent = []
        if len(observables) > 0:
            ids = []
            final_objects = []
            for object in observables:
                if (
                    "created_by_ref" in object
                    and object["created_by_ref"] == "Restricted"
                ):
                    object["created_by_ref"] = None
                if object["id"] not in ids:
                    ids.append(object["id"])
                    final_objects.append(object)
            bundle = stix2.Bundle(objects=final_objects, allow_custom=True).serialize()
            bundles_sent = self.helper.send_stix2_bundle(
                bundle=bundle,
                bypass_validation=bypass_validation,
                file_name=file_name + ".json",
                entity_id=entity["id"] if entity is not None else None,
                file_markings=file_markings,
            )

        # len() - 1 because the report update increases the count by one
        return len(bundles_sent) - 1
