"""OpenCTI Malpedia Knowledge importer module."""

import sys
from datetime import datetime, timezone
from typing import Any, Callable

import requests
import stix2
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
)
from malpedia_connector.settings import ConnectorSettings
from malpedia_services import (
    MalpediaClient,
    MalpediaConverter,
    MalpediaModels,
    MalpediaUtils,
)
from malpedia_services.constants import (
    LAST_RUN,
    LAST_VERSION,
    TLP_MAPPING,
    URLS_MAPPING,
)
from pycti import OpenCTIConnectorHelper
from pydantic.v1 import ValidationError
from stix2.exceptions import InvalidValueError

# At startup, the API key check retries longer than a normal request, in case
# Malpedia or the network is briefly down. The wait between two retries is
# backoff_factor * 2^(n-1) seconds, at most 120: here 0, 30, 60, 120, 120.
API_KEY_CHECK_MAX_RETRIES = 5
API_KEY_CHECK_BACKOFF_FACTOR = 15


def _sha256_pattern(sample_hash: str) -> str:
    """Build the STIX pattern that matches a SHA-256.

    stix2 escapes the value, backslashes first and single quotes second. A raw
    value placed between single quotes gives an invalid pattern, or a pattern
    that matches another value, when it holds one of them.
    """
    comparison = stix2.EqualityComparisonExpression(
        stix2.ObjectPath.make_object_path("file:hashes.'SHA-256'"),
        stix2.StringConstant(sample_hash),
    )
    return f"[{comparison}]"


class MalpediaConnector:
    """Malpedia Connector importer."""

    def __init__(
        self, config: ConnectorSettings, helper: OpenCTIConnectorHelper
    ) -> None:
        """Initialize the Malpedia Connector with necessary configuration"""
        self.config = config
        self.helper = helper
        api_key = (
            self.config.malpedia.auth_key.get_secret_value()
            if self.config.malpedia.auth_key
            else None
        )
        self.api_client = MalpediaClient(api_key)
        if not self.api_client.unauthenticated:
            self._check_api_key(api_key)
        self.helper.metric.state("idle")

        """
        If the default_marking environment variable does not exist,
        then if we run without API key we can assume all data is TLP:WHITE 
        else we default to TLP:AMBER to be safe.
        """
        self.default_marking = self.config.malpedia.default_marking
        if self.default_marking is not None:
            if self.default_marking in TLP_MAPPING:
                self.default_marking = TLP_MAPPING[self.default_marking]
            else:
                self.helper.connector_logger.info(
                    "[INFO] Default marking defined in config is not supported by stix2, TLP marking will be defined by default TLP:WHITE",
                    {
                        "default_marking_in_config": self.default_marking,
                        "TLP_availables": "TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:RED",
                    },
                )
                self.default_marking = stix2.TLP_WHITE
        else:
            self.default_marking = (
                stix2.TLP_WHITE if self.api_client.unauthenticated else stix2.TLP_AMBER
            )
        self.interval_sec = self.config.connector.duration_period.total_seconds()

        self.models = MalpediaModels()
        self.utils = MalpediaUtils(self.helper, self.interval_sec)
        self.converter = MalpediaConverter(self.helper, self.default_marking)
        self.work_id = None
        self.stix_objects = []
        self.stix_relationships = []

    def _check_api_key(self, api_key: str | None) -> None:
        """Check that Malpedia accepts the API key.

        A rejected key stops the connector at once. Network errors, 429 and 5xx
        answers are retried by the client for a few minutes, so a short outage
        does not stop the connector. Any other error is logged and re-raised.
        """
        self.helper.connector_logger.info(
            "[API] Checking the Malpedia API key, this can take a few minutes "
            "if Malpedia cannot be reached immediately"
        )
        # A separate client, so that only this check waits this long.
        client = MalpediaClient(
            api_key,
            max_retries=API_KEY_CHECK_MAX_RETRIES,
            backoff_factor=API_KEY_CHECK_BACKOFF_FACTOR,
        )
        try:
            client.check_api_key()
        except ApiForbiddenError as err:
            raise ApiForbiddenError(
                "The API request failed because the token is invalid. "
                "Please enter a valid auth_key or "
                "run the connector in unauthenticated mode (no value).",
                response_body=err.response_body,
            ) from err
        except Exception as err:
            self.helper.connector_logger.error(
                "[API] Could not check the Malpedia API key",
                {"error_type": type(err).__name__, "error": str(err)},
            )
            raise

    def run(self):
        self.helper.schedule_unit(
            message_callback=self.start,
            duration_period=self.interval_sec,
            time_unit=self.helper.TimeUnit.SECONDS,
        )

    def start(self):
        """Malpedia Connector execution"""
        self.helper.connector_logger.info("[CONNECTOR] Starting Malpedia connector...")
        try:
            current_malpedia_version = self.api_client.get_version()
            self.helper.connector_logger.info(
                "[CONNECTOR] Current Malpedia version",
                {"version": current_malpedia_version},
            )
            timestamp = self.utils.current_unix_timestamp()
            current_state = self.utils.load_state()
            self.helper.connector_logger.info(
                "[CONNECTOR] Loaded state",
                {
                    "current_state": (
                        "First run" if current_state == {} else str(current_state)
                    )
                },
            )
            last_run = self.utils.get_state_value(current_state, LAST_RUN)
            last_version = self.utils.get_state_value(current_state, LAST_VERSION)
            "\n            Only run the connector if:\n            1. It is scheduled to run per interval\n            2. The global Malpedia version from the API is newer than our last stored version.\n            "
            if self.utils.is_scheduled(
                last_run, timestamp
            ) and self.utils.check_version(last_version, current_malpedia_version):
                self.helper.connector_logger.info("[CONNECTOR] Running importers")
                self.helper.metric.inc("run_count")
                self.helper.metric.state("running")
                self.work_id = self.utils.initiate_work_id(timestamp)
                self.helper.connector_logger.info(
                    "[CONNECTOR] Running Malpedia process...",
                    {
                        "state": (
                            "First run" if current_state == {} else str(current_state)
                        )
                    },
                )
                self._run_malpedia_process()
                new_state = current_state.copy()
                new_state[LAST_RUN] = self.utils.current_unix_timestamp()
                new_state[LAST_VERSION] = current_malpedia_version
                msg = "[CONNECTOR] Connector successfully run, storing the new state..."
                self.helper.connector_logger.info(msg, {"new_state": new_state})
                self.helper.api.work.to_processed(self.work_id, msg)
                self.helper.set_state(new_state)
                new_interval_in_hours = round(self.interval_sec / 60 / 60, 2)
                self.helper.connector_logger.info(
                    "[CONNECTOR] State stored, next run in hours.",
                    {"next_run": new_interval_in_hours},
                )
            else:
                new_interval = self.interval_sec - (timestamp - last_run)
                if new_interval < 0:
                    next_run = "waiting for a new version"
                else:
                    next_run = round(new_interval / 60 / 60, 2)
                self.helper.connector_logger.info(
                    "[CONNECTOR] The connector will not run, next run in hours.",
                    {
                        "config_interval_sec": self.interval_sec,
                        "next_run": str(next_run),
                    },
                )
        except (KeyboardInterrupt, SystemExit):
            self.helper.connector_logger.info("[CONNECTOR] Connector stop...")
            self.helper.metric.state("stopped")
            sys.exit(0)
        except Exception as e:
            self.helper.connector_logger.error(
                "[CONNECTOR] Error while processing data:", {"error": str(e)}
            )
            self.helper.metric.state("stopped")
            sys.exit(1)
        self.helper.metric.state("idle")

    def _run_malpedia_process(self):
        malpedia_identity = self.converter.generate_malpedia_stix_identity()
        self.stix_objects.append(malpedia_identity)
        self._process_families()
        self.helper.connector_logger.info(
            "[CONNECTOR] The number of Stix bundle(s) to be generated.",
            {
                "stix_entity_bundles_generated": len(self.stix_objects),
                "stix_relationship_bundles_generated": len(self.stix_relationships),
            },
        )
        final_stix_objects = self.stix_objects + self.stix_relationships
        stix2_bundle = self.helper.stix2_create_bundle(final_stix_objects)
        self.helper.send_stix2_bundle(stix2_bundle, work_id=self.work_id)
        self.helper.metric.inc("record_send", len(final_stix_objects))
        state_timestamp = int(datetime.now(timezone.utc).timestamp())
        self.helper.connector_logger.info(
            "[CONNECTOR] Malpedia importer bundle completed",
            {
                "state_last_run": state_timestamp,
                "total_bundle_generated": len(final_stix_objects),
            },
        )

    def _process_families(self) -> None:
        families_json = self.api_client.get_families()
        for family_name in families_json:
            try:
                if families_json[family_name]["updated"] == "":
                    families_json[family_name]["updated"] = None
                family_model = self.models.create_family_model()
                data_family = family_model.parse_obj(families_json[family_name])
                data_family.malpedia_name = family_name
            except ValidationError as e:
                self.helper.connector_logger.error(
                    "[ERROR-FAMILY] Error marshaling family data",
                    {
                        "family_name": family_name,
                        "error": str(e),
                        "families_json": families_json,
                    },
                )
                self.helper.metric.inc("error_count")
                continue
            self.helper.connector_logger.info(
                "[MALWARE] Generate Malware...", {"family_name": family_name}
            )
            malware_id = self._generate_malware_by_family(data_family)
            if not self.config.malpedia.import_yara:
                self.helper.connector_logger.info(
                    "[CONFIGURATION] Due to the configuration, if import yara is false, we skip creating for the yara indicator.",
                    {"family_name": family_name},
                )
            else:
                yara_rules = self._get_family_data(
                    self.api_client.get_yara_rules, family_name, "yara_rules"
                )
                if yara_rules:
                    self.helper.connector_logger.info(
                        "[YARA-RULES] Generate yara rules for...",
                        {"family_name": family_name},
                    )
                    self._generate_yara_rule_associated_with_malware(
                        yara_rules, malware_id
                    )
                elif yara_rules is not None:
                    self.helper.connector_logger.info(
                        "[YARA-RULES] No Yara rules found for this family...",
                        {"family_name": family_name},
                    )
            if not self.api_client.unauthenticated:
                if not self.config.malpedia.create_indicators and (
                    not self.config.malpedia.create_observables
                ):
                    self.helper.connector_logger.info(
                        "[CONFIGURATION] Due to the configuration, if create indicator and observable are false, we skip creating them for the samples.",
                        {"family_name": family_name},
                    )
                else:
                    samples = self._get_family_data(
                        self.api_client.get_samples, family_name, "samples"
                    )
                    if samples:
                        self.helper.connector_logger.info(
                            "[SAMPLES] Generate indicators/observables samples...",
                            {"family_name": family_name},
                        )
                        self._generate_samples_associated_with_malware(
                            samples, malware_id
                        )
                    elif samples is not None:
                        self.helper.connector_logger.info(
                            "[SAMPLES] No Sample found for this family...",
                            {"family_name": family_name},
                        )
            else:
                self.helper.connector_logger.info(
                    "[AUTHENTICATE] You are an unauthenticated user, you do not have access to retrieve information about the samples, the creation of the samples will be skipped.",
                    {"family_name": family_name},
                )
            if not self.config.malpedia.import_intrusion_sets:
                self.helper.connector_logger.info(
                    "[CONFIGURATION] Due to the configuration, if import intrusion set is false, we skip creating them for the intrusion set.",
                    {"family_name": family_name},
                )
            elif hasattr(data_family, "attribution") and (not data_family.attribution):
                self.helper.connector_logger.info(
                    "[INTRUSION-SET] No intrusion set found for this family...",
                    {"family_name": data_family.malpedia_name},
                )
            else:
                self.helper.connector_logger.info(
                    "[INTRUSION-SETS] Generate intrusion sets for...",
                    {"family_name": family_name},
                )
                self._generate_intrusion_set_associated_with_malware(
                    data_family, malware_id
                )

    def _get_family_data(
        self, get_data: Callable[[str], Any], family_name: str, data_name: str
    ) -> Any:
        """Get one kind of data of a family from Malpedia, such as its YARA rules.

        Malpedia answers 404 when it has no such data: return an empty dict.
        When the request fails, log a warning and return None. The run goes on
        without this data.
        """
        try:
            return get_data(family_name)
        except ApiNotFoundError:
            return {}
        except (ApiClientError, requests.RequestException) as err:
            self.helper.connector_logger.warning(
                "[API] Could not get family data from Malpedia, skipping it",
                {"family_name": family_name, "data": data_name, "error": str(err)},
            )
            self.helper.metric.inc("client_error_count")
            self.helper.metric.inc("error_count")
            return None

    def _generate_malware_by_family(self, data_family) -> str:
        try:
            if data_family.description == "" or data_family.description is None:
                data_family.description = (
                    "Malpedia entry for " + data_family.malpedia_name
                )
            family_external_references = data_family.urls
            family_main_url = data_family.malpedia_url
            family_external_references.insert(0, family_main_url)
            external_references = self.converter.generate_stix_external_reference(
                family_external_references
            )
            prepared_malware = self.models.create_malware_model()(
                name=data_family.main_name,
                description=data_family.description,
                aliases=data_family.malpedia_aliases,
                external_references=external_references,
                object_marking_refs=[self.default_marking["id"]],
            )
            stix_malware = self.converter.generate_stix_malware(prepared_malware)
            self.stix_objects.append(stix_malware)
        except Exception as e:
            self.helper.metric.inc("error_count")
            return self.helper.connector_logger.error(
                "[ERROR-MALWARE] Error creating malware entity",
                {"malware_name": data_family.main_name, "error": str(e)},
            )
        return stix_malware.id

    def _generate_yara_rule_associated_with_malware(
        self, yara_rules: Any, malware_id: str
    ) -> None:
        for tlp_level in yara_rules:
            for yara_rule in yara_rules[tlp_level]:
                try:
                    self.helper.connector_logger.info(
                        "[YARA-RULE] Generate yara_rule...",
                        {"tlp_level": tlp_level, "yara_rule_name": yara_rule},
                    )
                    mapped_marking = TLP_MAPPING[tlp_level]
                    if mapped_marking == "":
                        continue
                    prepared_yara_rule = self.models.create_yara_rule_model()(
                        name=yara_rule,
                        description="Yara rule from Malpedia library",
                        pattern=yara_rules[tlp_level][yara_rule],
                        pattern_type="yara",
                        object_marking_refs=[mapped_marking],
                    )
                    stix_indicator = self.converter.generate_stix_indicator(
                        prepared_yara_rule
                    )
                    self.stix_objects.append(stix_indicator)
                    indicator_to_malware = self.converter.generate_stix_relationship(
                        stix_indicator.id, "indicates", malware_id
                    )
                    self.stix_relationships.append(indicator_to_malware)
                except Exception as e:
                    self.helper.metric.inc("error_count")
                    self.helper.connector_logger.error(
                        "[ERROR-YARA-RULES] Error creating Yara indicator or relationship",
                        {"error": str(e)},
                    )
                    continue

    def _generate_samples_associated_with_malware(
        self, samples: list, malware_id: str
    ) -> None:
        for sample in samples:
            if "sha256" in sample and sample["sha256"] is not None:
                if sample["sha256"] == "" or len(sample["sha256"]) != 64:
                    continue
                sample_hash = sample["sha256"].lower()
                pattern_hash = _sha256_pattern(sample_hash)
                stix_observable_id = None
                if self.config.malpedia.create_observables:
                    self.helper.connector_logger.info(
                        "[SAMPLE] Generate observable sample...",
                        {"sample_sha256": sample["sha256"]},
                    )
                    try:
                        prepared_stix_observable_file = (
                            self.models.create_observable_sample_model()(
                                name=sample_hash,
                                hashes={"SHA-256": sample_hash},
                                object_marking_refs=[self.default_marking["id"]],
                            )
                        )
                        stix_observable = self.converter.generate_stix_observable_file(
                            prepared_stix_observable_file
                        )
                        stix_observable_id = stix_observable.id
                        self.stix_objects.append(stix_observable)
                        observable_to_malware = (
                            self.converter.generate_stix_relationship(
                                stix_observable.id, "related-to", malware_id
                            )
                        )
                        self.stix_relationships.append(observable_to_malware)
                    except Exception as e:
                        self.helper.metric.inc("error_count")
                        self.helper.connector_logger.error(
                            "[ERROR-SAMPLE] Error creating observable sample",
                            {"sample_hash": sample_hash, "error": str(e)},
                        )
                        continue
                else:
                    self.helper.connector_logger.info(
                        "[CONFIGURATION] Due to the configuration, if create observable is false, we skip creating them for the sample.",
                        {"sample_sha256": sample["sha256"]},
                    )
                stix_indicator_id = None
                if self.config.malpedia.create_indicators:
                    self.helper.connector_logger.info(
                        "[SAMPLE] Generate indicator sample...",
                        {"sample_sha256": sample["sha256"]},
                    )
                    try:
                        prepared_indicator = (
                            self.models.create_indicator_sample_model()(
                                name=sample_hash,
                                description="Sample hash pattern from Malpedia",
                                pattern=pattern_hash,
                                pattern_type="stix",
                                object_marking_refs=[self.default_marking["id"]],
                            )
                        )
                        stix_indicator = self.converter.generate_stix_indicator(
                            prepared_indicator
                        )
                        stix_indicator_id = stix_indicator.id
                        self.stix_objects.append(stix_indicator)
                        indicator_to_malware = (
                            self.converter.generate_stix_relationship(
                                stix_indicator.id, "indicates", malware_id
                            )
                        )
                        self.stix_relationships.append(indicator_to_malware)
                    except InvalidValueError as e:
                        # stix2 rejects the hash in the pattern: skip only this indicator.
                        self.helper.metric.inc("error_count")
                        self.helper.connector_logger.warning(
                            "[SAMPLE] Indicator rejected by stix2, skipping it",
                            {"pattern": pattern_hash, "error": str(e)},
                        )
                        continue
                    except Exception as e:
                        self.helper.metric.inc("error_count")
                        self.helper.connector_logger.error(
                            "[ERROR-SAMPLE] Error creating indicator sample",
                            {"sample_hash": sample_hash, "error": str(e)},
                        )
                        continue
                else:
                    self.helper.connector_logger.info(
                        "[CONFIGURATION] Due to the configuration, if create indicator is false, we skip creating them for the sample.",
                        {"sample_sha256": sample["sha256"]},
                    )
                if (
                    self.config.malpedia.create_indicators
                    and self.config.malpedia.create_observables
                ):
                    indicator_to_observable = self.converter.generate_stix_relationship(
                        stix_indicator_id, "based-on", stix_observable_id
                    )
                    self.stix_relationships.append(indicator_to_observable)
            else:
                self.helper.connector_logger.error(
                    "[ERROR-SAMPLE] Error sample data.", {"sample": sample}
                )
                self.helper.metric.inc("error_count")
                continue

    def _generate_intrusion_set_associated_with_malware(
        self, data_family, malware_id: str
    ) -> None:
        for actor in data_family.attribution:
            self.helper.connector_logger.info(
                "[INTRUSION-SET] Generate intrusion set...",
                {"family_name": data_family.malpedia_name, "actor": actor},
            )
            try:
                actor_json = self.api_client.get_actor(actor.lower().replace(" ", "_"))
            except ApiNotFoundError:
                self.helper.connector_logger.warning(
                    "[API] No Actor matches the given query, skipping it",
                    {"actor": actor},
                )
                continue
            except (ApiClientError, requests.RequestException) as err:
                self.helper.connector_logger.warning(
                    "[API] Could not get the actor from Malpedia, skipping it",
                    {"actor": actor, "error": str(err)},
                )
                self.helper.metric.inc("client_error_count")
                self.helper.metric.inc("error_count")
                continue
            if actor_json["value"] == "" or actor_json["value"] is None:
                self.helper.connector_logger.info(
                    "[API] No value returned for the actor for the given query",
                    {"actor": actor},
                )
                continue
            if self.config.malpedia.import_intrusion_sets:
                try:
                    if (
                        "description" in actor_json
                        and actor_json["description"] is not None
                        and (actor_json["description"] != "")
                    ):
                        description = actor_json["description"]
                    else:
                        description = (
                            f"Malpedia library entry for {actor_json['value']}"
                        )
                    if (
                        "cfr-type-of-incident" in actor_json["meta"]
                        and len(actor_json["meta"]["cfr-type-of-incident"]) > 0
                    ):
                        actor_type_of_incident = actor_json["meta"][
                            "cfr-type-of-incident"
                        ]
                        if isinstance(actor_type_of_incident, str):
                            actor_type_of_incident = [actor_type_of_incident]
                        primary_motivation = actor_type_of_incident[0]
                        secondary_motivations = actor_type_of_incident[1:]
                    else:
                        primary_motivation = ""
                        secondary_motivations = []
                    actor_external_references = actor_json["meta"].get("refs", [])
                    actor_main_url = URLS_MAPPING["base_url_actor"] + actor_json[
                        "value"
                    ].lower().replace(" ", "_")
                    actor_external_references.insert(0, actor_main_url)
                    stix_external_references = (
                        self.converter.generate_stix_external_reference(
                            actor_external_references
                        )
                    )
                    aliases = (
                        actor_json["meta"]["synonyms"]
                        if "synonyms" in actor_json["meta"]
                        else []
                    )
                    prepared_intrusion_set = self.models.create_intrusion_set_model()(
                        name=actor_json["value"],
                        description=description,
                        aliases=aliases,
                        primary_motivation=primary_motivation,
                        secondary_motivations=secondary_motivations,
                        external_references=stix_external_references,
                        object_marking_refs=[self.default_marking["id"]],
                    )
                    stix_intrusion_set = self.converter.generate_stix_intrusion_set(
                        prepared_intrusion_set
                    )
                    self.stix_objects.append(stix_intrusion_set)
                    intrusion_set_to_malware = (
                        self.converter.generate_stix_relationship(
                            stix_intrusion_set.id, "uses", malware_id
                        )
                    )
                    self.stix_relationships.append(intrusion_set_to_malware)
                    if "country" in actor_json["meta"]:
                        country_name = self.utils.get_country_name(
                            actor_json["meta"]["country"]
                        )
                        if country_name is not None:
                            stix_location_country = (
                                self.converter.generate_stix_location(country_name)
                            )
                            self.stix_objects.append(stix_location_country)
                            intrusion_set_to_country = (
                                self.converter.generate_stix_relationship(
                                    stix_intrusion_set.id,
                                    "originates-from",
                                    stix_location_country.id,
                                )
                            )
                            self.stix_relationships.append(intrusion_set_to_country)
                    if "cfr-suspected-victims" in actor_json["meta"]:
                        all_victims = actor_json["meta"]["cfr-suspected-victims"]
                        list_of_countries_victims = self.utils.filter_countries_victims(
                            all_victims
                        )
                        for victim in list_of_countries_victims:
                            stix_location = self.converter.generate_stix_location(
                                victim
                            )
                            self.stix_objects.append(stix_location)
                            intrusion_set_to_victim = (
                                self.converter.generate_stix_relationship(
                                    stix_intrusion_set.id, "targets", stix_location.id
                                )
                            )
                            self.stix_relationships.append(intrusion_set_to_victim)
                except Exception as e:
                    self.helper.metric.inc("error_count")
                    self.helper.connector_logger.error(
                        "[ERROR-INTRUSION-SET] Error creating intrusion set",
                        {"actor": actor, "error": str(e)},
                    )
                    continue
