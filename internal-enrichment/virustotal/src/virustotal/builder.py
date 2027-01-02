"""VirusTotal builder module."""

import datetime
import json
import re

import plyara
import plyara.utils
import stix2
from pycti import (
    STIX_EXT_OCTI,
    STIX_EXT_OCTI_SCO,
    Campaign,
    Indicator,
    IntrusionSet,
    Location,
    Malware,
    Note,
    OpenCTIConnectorHelper,
    OpenCTIStix2,
    Report,
    StixCoreRelationship,
)
from stix2.exceptions import InvalidValueError
from virustotal.models.configs.virustotal_configs import IndicatorConfig


class VirusTotalBuilder:
    """VirusTotal builder."""

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        author: stix2.Identity,
        replace_with_lower_score: bool,
        stix_objects: [],
        stix_entity: dict,
        opencti_entity: dict,
        data: dict,
        include_attributes_in_note: bool = False,
        url_related_object_data: dict = {},
        is_indicator: bool = False,
        gti_enabled: bool = False,
    ) -> None:
        """Initialize Virustotal builder."""
        self.helper = helper
        self.author = author
        self.replace_with_lower_score = replace_with_lower_score
        self.bundle = stix_objects + [self.author]
        self.opencti_entity = opencti_entity
        self.stix_entity = stix_entity
        self.attributes = data["attributes"]
        # Read before _compute_score, which consults it.
        self.gti_enabled = gti_enabled
        self.score = self._compute_score(
            self.attributes["last_analysis_stats"],
            self.attributes.get("gti_assessment"),
        )
        self.include_attributes_in_note = include_attributes_in_note
        self.url_related_object_data = url_related_object_data
        self.is_indicator = is_indicator
        # Set by create_indicator_based_on if it creates a fresh Indicator
        # this run; used to also link that Indicator to any GTI entities
        # (see _gti_relationships_for).
        self.indicator: stix2.Indicator | None = None

        # Indicators use STIX_EXT_OCTI (SDO extension); observables use STIX_EXT_OCTI_SCO.
        self._stix_ext = STIX_EXT_OCTI if is_indicator else STIX_EXT_OCTI_SCO

        # Update score of the entity.
        OpenCTIStix2.put_attribute_in_extension(
            stix_entity, self._stix_ext, "score", self.score
        )

        # Add the external reference.
        link = self._extract_link(data["links"]["self"])
        if link is not None:
            self.helper.log_debug(f"[VirusTotal] adding external reference {link}")
            self.external_reference = self._create_external_reference(
                link,
                self.attributes.get("magic", "VirusTotal Report"),
            )
        else:
            self.external_reference = None

    def _compute_score(self, stats: dict, gti_assessment: dict | None) -> int:
        """
        Compute the score for the observable.

        score = malicious_count / total_count * 100

        Parameters
        ----------
        stats : dict
            Dictionary with counts of each category (e.g. `harmless`, `malicious`, ...)

        Returns
        -------
        int
            Score, in percent, rounded.
        """
        # Retrieve score from GTI assessment if it exists
        if (
            gti_assessment is not None
            and (threat_score := gti_assessment.get("threat_score")) is not None
        ):
            self.helper.log_debug(
                f"[VirusTotal] GTI assessment found with threat score {threat_score}, using it as score"
            )
            if (vt_score := threat_score.get("value")) is not None:
                return vt_score

        # Fallback to computing score from last_analysis_stats if GTI assessment
        # is not available or doesn't contain a threat score
        try:
            vt_score = round(
                (
                    stats["malicious"]
                    / (stats["harmless"] + stats["undetected"] + stats["malicious"])
                )
                * 100
            )
        except ZeroDivisionError as err:
            raise ValueError(
                "Cannot compute score. VirusTotal may have no record of the observable or it is currently being processed"
            ) from err

        opencti_score = (
            self.stix_entity["x_opencti_score"]
            if "x_opencti_score" in self.stix_entity
            else self.helper.api.get_attribute_in_extension("score", self.stix_entity)
        )
        if opencti_score is not None and not self.replace_with_lower_score:
            if vt_score < opencti_score:
                self.create_note(
                    "VirusTotal Score",
                    f"```\n{vt_score}\n```",
                )
                return opencti_score
        return vt_score

    def create_asn_belongs_to(self):
        """Create AutonomousSystem and Relationship between the observable."""
        if self.attributes.get("asn", None):
            self.helper.log_debug(f"[VirusTotal] creating asn {self.attributes['asn']}")
            as_stix = stix2.AutonomousSystem(
                number=self.attributes.get("asn"),
                name=self.attributes.get("as_owner", None),
                rir=self.attributes.get("regional_internet_registry", None),
            )
            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "belongs-to",
                    self.stix_entity["id"],
                    as_stix.id,
                ),
                relationship_type="belongs-to",
                created_by_ref=self.author,
                source_ref=self.stix_entity["id"],
                target_ref=as_stix.id,
                confidence=self.helper.connect_confidence_level,
                allow_custom=True,
            )
            self.bundle += [as_stix, relationship]
        else:
            self.helper.connector_logger.debug(
                "[VirusTotal] The creation of the ASN was not successful for this entity.",
                {
                    "entity_id": self.stix_entity.get("id", None),
                    "entity_value": self.stix_entity.get("value", None),
                },
            )

    def _create_external_reference(
        self,
        url: str,
        description: str,
    ) -> dict:
        """
        Create an external reference with the given url.
        The external reference is added to the observable being enriched.

        Parameters
        ----------
        url : str
            Url for the external reference.
        description : str
            Description for the external reference.
        Returns
        -------
        ExternalReference
            Newly created external reference.
        """
        external_reference = {
            "source_name": self.author["name"],
            "url": url,
            "description": description,
        }
        OpenCTIStix2.put_attribute_in_extension(
            self.stix_entity,
            self._stix_ext,
            "external_references",
            external_reference,
            True,
        )
        return external_reference

    def _gti_verdict_is_malicious(self) -> bool:
        """True when GTI's own assessment (not the legacy engine count) calls this malicious.

        GTI's verdict/severity model is a richer signal than a raw
        multi-engine detection count: a sample can be brand new (zero
        traditional AV detections, since most engines haven't scanned it
        yet) while GTI's ML scoring + Mandiant attribution already call it
        malicious with high confidence. Relying on the legacy count alone
        misses exactly these cases.
        """
        if not self.gti_enabled:
            return False
        gti_assessment = self.attributes.get("gti_assessment")
        if not gti_assessment:
            return False
        verdict = gti_assessment.get("verdict") or {}
        return verdict.get("value") == "VERDICT_MALICIOUS"

    def _meets_indicator_threshold(self, indicator_config: IndicatorConfig) -> bool:
        """Whether this observable warrants creating an Indicator.

        A threshold of 0 is documented as fully disabling indicator
        creation for this observable type, so that always wins. Otherwise,
        an Indicator is created either when GTI's own verdict says
        malicious, or (falling back to the legacy behavior) when the
        multi-engine malicious count meets the configured threshold.
        """
        if indicator_config.threshold <= 0:
            return False
        if self._gti_verdict_is_malicious():
            return True
        return (
            self.attributes["last_analysis_stats"]["malicious"]
            >= indicator_config.threshold
        )

    def create_indicator_based_on(
        self,
        indicator_config: IndicatorConfig,
        pattern: str,
    ):
        """
        Create an Indicator if the positive hits >= threshold specified in
        the config, or if GTI's own verdict already calls this malicious
        (see _meets_indicator_threshold).

        Objects created are added in the bundle.

        Skipped when already enriching an Indicator (is_indicator=True).

        Parameters
        ----------
        indicator_config : IndicatorConfig
            Config for the indicator, with the threshold, limit, ...
        pattern : str
            Stix pattern for the indicator.
        """
        if self.is_indicator:
            self.helper.log_debug(
                "[VirusTotal] skipping indicator creation: entity is already an Indicator"
            )
            return

        now_time = datetime.datetime.now(datetime.timezone.utc)

        if self._meets_indicator_threshold(indicator_config):
            self.helper.log_debug(
                f"[VirusTotal] creating indicator with pattern {pattern}"
            )
            # If the valid_minutes field is NULL or blank for files with no expiry, set a default value
            minutes = indicator_config.valid_minutes
            if minutes is None:
                minutes = 2880  # 48 hours
            valid_until = now_time + datetime.timedelta(minutes)

            try:
                indicator = stix2.Indicator(
                    id=Indicator.generate_id(pattern),
                    created_by_ref=self.author,
                    name=self.opencti_entity["observable_value"],
                    description=(
                        "Created by VirusTotal connector: GTI verdict is malicious"
                        if self._gti_verdict_is_malicious()
                        else (
                            "Created by VirusTotal connector as the positive count "
                            f"was >= {indicator_config.threshold}"
                        )
                    ),
                    confidence=self.helper.connect_confidence_level,
                    pattern=pattern,
                    pattern_type="stix",
                    valid_until=self.helper.api.stix2.format_date(valid_until),
                    external_references=(
                        [self.external_reference]
                        if self.external_reference is not None
                        else None
                    ),
                    custom_properties={
                        "x_opencti_main_observable_type": self.opencti_entity[
                            "entity_type"
                        ],
                        "x_opencti_detection": indicator_config.detect,
                        "x_opencti_score": self.score,
                    },
                )
            except InvalidValueError as err:
                if err.prop_name != "pattern":
                    raise
                # InvalidValueError is not a ValueError. Skip only the
                # Indicator so the rest of the enrichment is still sent.
                self.helper.connector_logger.warning(
                    "[VirusTotal] Invalid STIX pattern, indicator not created",
                    meta={"pattern": pattern, "error": str(err)},
                )
                return
            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "based-on",
                    indicator.id,
                    self.stix_entity["id"],
                ),
                relationship_type="based-on",
                created_by_ref=self.author,
                source_ref=indicator.id,
                target_ref=self.stix_entity["id"],
                confidence=self.helper.connect_confidence_level,
                allow_custom=True,
            )
            self.bundle += [indicator, relationship]
            self.indicator = indicator

    def create_ip_resolves_to(self, ipv4: str):
        """
        Create the IPv4-Address and link it to the observable.

        Parameters
        ----------
        ipv4 : str
            IPv4-Address to link.
        """
        self.helper.log_debug(f"[VirusTotal] creating ipv4-address {ipv4}")
        ipv4_stix = stix2.IPv4Address(
            value=ipv4,
            custom_properties={
                "created_by_ref": self.author.id,
                "x_opencti_score": self.score,
            },
        )
        relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "resolves-to",
                self.stix_entity["id"],
                ipv4_stix.id,
            ),
            relationship_type="resolves-to",
            created_by_ref=self.author,
            source_ref=self.stix_entity["id"],
            target_ref=ipv4_stix.id,
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
        )
        self.bundle += [ipv4_stix, relationship]

    def build_resolved_domains(
        self, resolutions: list[dict], keywords: re.Pattern | None
    ) -> list:
        """
        Build the Domain-Names resolving to the IP and their dated relationships.

        The objects are returned, not added to the bundle, so the caller can
        send them page by page. Created domains carry no score.

        Parameters
        ----------
        resolutions : list[dict]
            VirusTotal resolution objects (`attributes.host_name`, `attributes.date`).
        keywords : re.Pattern | None
            Pattern a host name must match to be kept, None to keep all.

        Returns
        -------
        list
            Domain-Name and `resolves-to` relationship objects of the kept resolutions.
        """
        objects = []
        for resolution in resolutions:
            attributes = resolution.get("attributes") or {}
            host_name = attributes.get("host_name")
            if not host_name or (keywords and not keywords.search(host_name)):
                continue
            domain_stix = stix2.DomainName(
                value=host_name,
                custom_properties={"created_by_ref": self.author.id},
            )
            last_seen = attributes.get("date")
            relationship_properties = {}
            if last_seen is not None:
                last_seen_date = datetime.datetime.fromtimestamp(
                    last_seen, tz=datetime.timezone.utc
                )
                relationship_properties = {
                    "start_time": last_seen_date,
                    "description": "VirusTotal resolution, last seen "
                    f"{last_seen_date.strftime('%Y-%m-%dT%H:%M:%SZ')}",
                }
            # No time in the ID: re-enriching updates the relationship
            # instead of duplicating it when the last seen date moves.
            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "resolves-to",
                    domain_stix.id,
                    self.stix_entity["id"],
                ),
                relationship_type="resolves-to",
                created_by_ref=self.author,
                source_ref=domain_stix.id,
                target_ref=self.stix_entity["id"],
                allow_custom=True,
                **relationship_properties,
            )
            objects += [domain_stix, relationship]
        return objects

    def create_location_located_at(self):
        """Create a Location and link it to the observable."""
        if self.attributes.get("country", None):
            self.helper.log_debug(
                f"[VirusTotal] creating location with country {self.attributes['country']}"
            )
            location_stix = stix2.Location(
                id=Location.generate_id(self.attributes["country"], "Country"),
                created_by_ref=self.author,
                country=self.attributes["country"],
            )
            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "located-at",
                    self.stix_entity["id"],
                    location_stix.id,
                ),
                relationship_type="located-at",
                created_by_ref=self.author,
                source_ref=self.stix_entity["id"],
                target_ref=location_stix.id,
                confidence=self.helper.connect_confidence_level,
                allow_custom=True,
            )
            self.bundle += [location_stix, relationship]
        else:
            self.helper.connector_logger.debug(
                "[VirusTotal] The creation of the location country was not successful for this entity.",
                {
                    "entity_id": self.stix_entity.get("id", None),
                    "entity_value": self.stix_entity.get("value", None),
                },
            )

    def _create_gti_collection_external_reference(self, collection_data: dict) -> dict:
        """
        Build an external reference to a GTI collection object's page on
        the VirusTotal GUI.

        Unlike `_create_external_reference`, this does not mutate
        `self.stix_entity` - it's meant for the new SDOs created from GTI
        collection relationships (malware families, threat actors,
        campaigns, reports), not the primary observable being enriched.

        Parameters
        ----------
        collection_data : dict
            A single object from a GTI collection relationship response.

        Returns
        -------
        dict
            External reference dict.
        """
        collection_id = collection_data.get("id", "")
        attributes = collection_data.get("attributes", {})
        return {
            "source_name": "VirusTotal",
            "url": f"https://www.virustotal.com/gui/collection/{collection_id}",
            "description": attributes.get("name", collection_id),
        }

    def _build_relationship(
        self, relationship_type: str, source_ref: str, target_ref: str
    ) -> stix2.Relationship:
        return stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                relationship_type, source_ref, target_ref
            ),
            relationship_type=relationship_type,
            created_by_ref=self.author,
            source_ref=source_ref,
            target_ref=target_ref,
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
        )

    def _gti_relationships_for(self, target_id: str) -> list:
        """Build the relationship(s) linking this enrichment to a GTI-derived
        entity (Malware/Intrusion-Set/Campaign).

        - Enriching an Indicator directly (`is_indicator=True`): a single
          `indicates` edge from the Indicator. `indicates` is the STIX
          relationship for Indicator -> Malware/Intrusion-Set/Campaign
          so it replaces `related-to` here rather than adding to it.
        - Enriching an Observable: keep the existing `related-to` edge
          from the observable, and *additionally* add an `indicates` edge
          from any Indicator create_indicator_based_on already created
          earlier in this same run. The two are different source
          entities, so both edges carry distinct, non-redundant meaning.
        """
        if self.is_indicator:
            return [
                self._build_relationship("indicates", self.stix_entity["id"], target_id)
            ]
        relationships = [
            self._build_relationship("related-to", self.stix_entity["id"], target_id)
        ]
        if self.indicator is not None:
            relationships.append(
                self._build_relationship("indicates", self.indicator.id, target_id)
            )
        return relationships

    def create_malware_family(self, collection_data: dict):
        """
        Create a Malware SDO (is_family=True) from a GTI `malware_families`
        relationship item and link it to the observable (and to the
        Indicator, if one was created this run - see
        _gti_relationships_for).

        Parameters
        ----------
        collection_data : dict
            A single object from the `malware_families` relationship response.
        """
        attributes = collection_data.get("attributes", {})
        name = attributes.get("name")
        if not name:
            self.helper.log_debug(
                f"[VirusTotal] skipping GTI malware family with no name: {collection_data}"
            )
            return

        self.helper.log_debug(f"[VirusTotal] creating GTI malware family {name}")
        malware = stix2.Malware(
            id=Malware.generate_id(name),
            name=name,
            is_family=True,
            description=attributes.get("description"),
            created_by_ref=self.author,
            confidence=self.helper.connect_confidence_level,
            external_references=[
                self._create_gti_collection_external_reference(collection_data)
            ],
            allow_custom=True,
        )
        self.bundle += [malware] + self._gti_relationships_for(malware.id)

    def create_intrusion_set(self, collection_data: dict):
        """
        Create an Intrusion-Set SDO from a GTI `threat_actors` relationship
        item and link it to the observable (and to the Indicator, if one
        was created this run - see _gti_relationships_for).

        GTI's "threat actor" concept is a tracked adversary group, which
        maps onto OpenCTI's Intrusion-Set - matching how the
        google-ti-feeds connector maps this same GTI data, so both
        GTI-consuming connectors produce a consistent graph shape.

        Parameters
        ----------
        collection_data : dict
            A single object from the `threat_actors` relationship response.
        """
        attributes = collection_data.get("attributes", {})
        name = attributes.get("name")
        if not name:
            self.helper.log_debug(
                f"[VirusTotal] skipping GTI threat actor with no name: {collection_data}"
            )
            return

        self.helper.log_debug(
            f"[VirusTotal] creating GTI threat actor (intrusion-set) {name}"
        )
        intrusion_set = stix2.IntrusionSet(
            id=IntrusionSet.generate_id(name),
            name=name,
            description=attributes.get("description"),
            aliases=attributes.get("aliases"),
            created_by_ref=self.author,
            confidence=self.helper.connect_confidence_level,
            external_references=[
                self._create_gti_collection_external_reference(collection_data)
            ],
            allow_custom=True,
        )
        self.bundle += [intrusion_set] + self._gti_relationships_for(intrusion_set.id)

    def create_campaign(self, collection_data: dict):
        """
        Create a Campaign SDO from a GTI `campaigns` relationship item and
        link it to the observable (and to the Indicator, if one was
        created this run - see _gti_relationships_for).

        Parameters
        ----------
        collection_data : dict
            A single object from the `campaigns` relationship response.
        """
        attributes = collection_data.get("attributes", {})
        name = attributes.get("name")
        if not name:
            self.helper.log_debug(
                f"[VirusTotal] skipping GTI campaign with no name: {collection_data}"
            )
            return

        self.helper.log_debug(f"[VirusTotal] creating GTI campaign {name}")
        campaign = stix2.Campaign(
            id=Campaign.generate_id(name),
            name=name,
            description=attributes.get("description"),
            created_by_ref=self.author,
            confidence=self.helper.connect_confidence_level,
            external_references=[
                self._create_gti_collection_external_reference(collection_data)
            ],
            allow_custom=True,
        )
        self.bundle += [campaign] + self._gti_relationships_for(campaign.id)

    def create_report(self, collection_data: dict):
        """
        Create a Report SDO from a GTI `reports` relationship item and add
        the enriched observable (and the Indicator, if one was created
        this run) to its `object_refs`.

        Reports link via containment (`object_refs`), not a separate
        relationship - that's how STIX Reports represent "this observable
        is covered by this report". When an Indicator was also created for
        this observable this run, it's added alongside it for the same
        reason _gti_relationships_for adds an `indicates` edge for the
        other GTI entities: the Indicator is otherwise left out of the
        Report entirely.

        Parameters
        ----------
        collection_data : dict
            A single object from the `reports` relationship response.
        """
        attributes = collection_data.get("attributes", {})
        name = attributes.get("name")
        if not name:
            self.helper.log_debug(
                f"[VirusTotal] skipping GTI report with no name: {collection_data}"
            )
            return

        # Report ids are (name, published)-keyed - a stable date is required
        # so repeat enrichment runs merge into the same Report instead of
        # spawning a new one every run. Fall back to a fixed epoch sentinel,
        # never "now", when GTI doesn't provide a creation date.
        creation_date = attributes.get("creation_date")
        published = (
            datetime.datetime.fromtimestamp(creation_date, datetime.timezone.utc)
            if creation_date is not None
            else datetime.datetime.fromtimestamp(0, datetime.timezone.utc)
        )
        published_str = self.helper.api.stix2.format_date(published)

        object_refs = [self.stix_entity["id"]]
        if self.indicator is not None:
            object_refs.append(self.indicator.id)

        self.helper.log_debug(f"[VirusTotal] creating GTI report {name}")
        report = stix2.Report(
            id=Report.generate_id(name, published_str),
            name=name,
            description=attributes.get("description"),
            report_types=["threat-report"],
            published=published_str,
            object_refs=object_refs,
            created_by_ref=self.author,
            confidence=self.helper.connect_confidence_level,
            external_references=[
                self._create_gti_collection_external_reference(collection_data)
            ],
            allow_custom=True,
        )
        self.bundle.append(report)

    def create_note(self, abstract: str, content: str):
        """
        Create a single Note with the given abstract and content.

        The Note is inserted in the bundle.

        Parameters
        ----------
        abstract : str
            Abstract for the Note.
        content : str
            Content for the Note.
        """
        self.helper.log_debug(f"[VirusTotal] creating note with abstract {abstract}")
        self.bundle.append(
            stix2.Note(
                id=Note.generate_id(
                    datetime.datetime.now(datetime.timezone.utc).isoformat(), content
                ),
                abstract=abstract,
                content=content,
                created_by_ref=self.author,
                object_refs=[self.stix_entity["id"]],
            )
        )

    def create_notes(self):
        """
        Create Notes with the analysis results and categories.

        Notes are directly append in the bundle.
        """
        if (
            "last_analysis_stats" in self.attributes
            and self.attributes["last_analysis_stats"]
        ):
            content = (
                "| Total Analyses | Malicious | Suspicious | Harmless | Undetected |\n"
            )
            content += (
                "|----------------|-----------|------------|----------|------------|\n"
            )
            last_analysis_stats = self.attributes.get("last_analysis_stats", [])
            last_analysis_results = self.attributes["last_analysis_results"]
            content += (
                f"| {len(last_analysis_results.keys())} |"
                f" {last_analysis_stats.get('malicious', 'N/A')} |"
                f" {last_analysis_stats.get('suspicious', 'N/A')} |"
                f" {last_analysis_stats.get('harmless', 'N/A')} |"
                f" {last_analysis_stats.get('undetected', 'N/A')} |\n\n"
            )
            content += "### Last Analysis Results\n\n"
            content += "| Engine name | Method | Category | Result |\n"
            content += "|-------------|---------|---------|--------|\n"
            for key in last_analysis_results:
                result = last_analysis_results[key]
                content += (
                    f"| {result['engine_name']} | {result['method']} | {result['category']}"
                    f" | {(result['result'] if result['result'] is not None else 'N/A')} | \n"
                )

            content += (
                self.create_notes_attributes_content()
                if self.include_attributes_in_note
                else ""
            )
            self.create_note(
                f"VirusTotal Results ({self.opencti_entity['entity_type']}: "
                f"{self.opencti_entity['observable_value']})",
                content,
            )

        if "categories" in self.attributes and len(self.attributes["categories"]) > 0:
            content = "| Vendor | Category |\n"
            content += "|--------|----------|\n"
            for key in self.attributes["categories"]:
                content += f"| {key} | {self.attributes['categories'][key]} | \n"
            content += (
                self.create_notes_attributes_content()
                if self.include_attributes_in_note
                else ""
            )
            self.create_note(
                f"VirusTotal Categories ({self.opencti_entity['entity_type']}: "
                f"{self.opencti_entity['observable_value']})",
                content,
            )

    def create_yara(self, yara: dict, ruleset: dict, valid_from: float | None = None):
        """
        Create an indicator containing the YARA rule from VirusTotal and link it to the observable.

        Parameters
        ----------
        yara : dict
            Yara ruleset to use for the indicator.
        ruleset : dict
            Yara ruleset to use for the indicator.
        valid_from : float, optional
            Timestamp for the start of the validity.
        """
        self.helper.log_debug(f"[VirusTotal] creating indicator for yara {yara}")
        valid_from_date = (
            datetime.datetime.min
            if valid_from is None
            else datetime.datetime.fromtimestamp(valid_from, datetime.timezone.utc)
        )
        ruleset_id = yara.get("id", "No ruleset id provided")
        self.helper.log_info(f"[VirusTotal] Retrieving ruleset {ruleset_id}")

        # Parse the rules to find the correct one.
        parser = plyara.Plyara()
        rules = parser.parse_string(ruleset["data"]["attributes"]["rules"])
        rule_name = yara.get("rule_name", "No ruleset name provided")
        rule = [r for r in rules if r["rule_name"] == rule_name]
        if len(rule) == 0:
            self.helper.log_warning(f"No YARA rule for rule name {rule_name}")
            return

        indicator = stix2.Indicator(
            id=Indicator.generate_id(plyara.utils.rebuild_yara_rule(rule[0])),
            created_by_ref=self.author,
            name=yara.get("rule_name", "No rulename provided"),
            description=f"""```\n{
                json.dumps(
                    {
                        "description": yara.get(
                            "description", "No description provided"
                        ),
                        "author": yara.get("author", "No author provided"),
                        "source": yara.get("source", "No source provided"),
                        "ruleset_id": ruleset_id,
                        "ruleset_name": yara.get(
                            "ruleset_name", "No ruleset name provided"
                        ),
                    },
                    indent=2,
                )
            }\n```""",
            confidence=self.helper.connect_confidence_level,
            pattern=plyara.utils.rebuild_yara_rule(rule[0]),
            pattern_type="yara",
            valid_from=self.helper.api.stix2.format_date(valid_from_date),
            custom_properties={
                "x_opencti_main_observable_type": "StixFile",
                "x_opencti_score": self.score,
            },
        )
        self.helper.log_debug(f"[VirusTotal] yara indicator created: {indicator}")

        # Create the relationships (`related-to`) between the yaras and the file.
        relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "related-to",
                self.stix_entity["id"],
                indicator.id,
            ),
            created_by_ref=self.author,
            relationship_type="related-to",
            source_ref=self.stix_entity["id"],
            target_ref=indicator.id,
            confidence=self.helper.connect_confidence_level,
            allow_custom=True,
        )
        self.bundle += [indicator, relationship]

    @staticmethod
    def _extract_link(link: str) -> str | None:
        """
        Extract the links for the external reference.

        For the gui link, observable type need to be singular.

        Parameters
        ----------
        link : str
            Original link used for the query

        Returns
        -------
            str, optional
                Link to the gui of the observable on VirusTotal website, if any.
        """
        for k, v in {
            "files": "file",
            "ip_addresses": "ip-address",
            "domains": "domain",
            "urls": "url",
        }.items():
            if k in link:
                return link.replace("api/v3", "gui").replace(k, v)
        return None

    def send_bundle(self) -> str:
        """
        Serialize and send the bundle to be inserted.

        Returns
        -------
        str
            String with the number of bundle sent.
        """
        self.helper.metric.state("idle")
        if self.bundle is not None:
            self.helper.log_debug(f"[VirusTotal] sending bundle: {self.bundle}")
            self.helper.metric.inc("record_send", len(self.bundle))
            serialized_bundle = self.helper.stix2_create_bundle(self.bundle)
            # update=True is required so the worker overwrites scalar fields (e.g.
            # x_opencti_score) on entities that already exist in the platform. With
            # the default update=False, the worker only creates brand-new objects -
            # updates to pre-existing entities are silently dropped with no audit
            # trail. Every other internal-enrichment connector in this repo that
            # needs to update existing data sets this explicitly (vulners,
            # team-cymru-scout, osint-industries, anyrun-task, anyrun-lookup,
            # polyswarm-enrichment, polyswarm-sandbox).
            bundles_sent = self.helper.send_stix2_bundle(serialized_bundle, update=True)
            return f"Sent {len(bundles_sent)} stix bundle(s) for worker import"
        return "Nothing to attach"

    def update_hashes(self):
        """Update the hashes (md5 and sha1) of the file."""
        # VT omits individual hash fields for hashes it has only seen "in
        # the wild" but never analysed - same root cause as update_size, see
        # the comment there. Skip any algo VT didn't return instead of
        # raising KeyError and aborting the rest of enrichment.
        for algo in ("MD5", "SHA-1", "SHA-256"):
            value = self.attributes.get(algo.lower().replace("-", ""))
            if value is None:
                self.helper.log_debug(
                    f"[VirusTotal] no {algo} attribute in VT report; skipping"
                )
                continue
            self.helper.log_debug(f"[VirusTotal] updating hash {algo}: {value}")
            self.stix_entity["hashes"][algo] = value

    def update_labels(self):
        """Update the labels of the file using the tags."""
        # See update_size: VT may omit "tags" entirely for unanalysed
        # hashes, so default to an empty list rather than raising KeyError.
        tags = self.attributes.get("tags", [])
        self.helper.log_debug(f"[VirusTotal] updating labels with {tags}")
        for tag in tags:
            if self.is_indicator:
                # Labels on Indicators are a standard STIX field, not an SCO extension.
                if "labels" not in self.stix_entity:
                    self.stix_entity["labels"] = []
                if tag not in self.stix_entity["labels"]:
                    self.stix_entity["labels"].append(tag)
            else:
                OpenCTIStix2.put_attribute_in_extension(
                    self.stix_entity,
                    STIX_EXT_OCTI_SCO,
                    "labels",
                    tag,
                    True,
                )

    def update_names(self, main: bool = False):
        """
        Update main and additional names.

        Parameters
        ----------
        main : bool
            If True, update the main name.
        """
        # See update_size: VT may omit "names" entirely for unanalysed
        # hashes, so default to an empty list rather than raising KeyError.
        names = self.attributes.get("names", [])
        self.helper.log_debug(f"[VirusTotal] updating names with {names}")
        if len(names) > 0 and main:
            self.stix_entity["name"] = names[0]
            del names[0]
        if len(names) > 0:
            if "name" in self.stix_entity:
                names = [n for n in names if n != self.stix_entity["name"]]
            for name in names:
                self.helper.api.stix2.put_attribute_in_extension(
                    self.stix_entity,
                    STIX_EXT_OCTI_SCO,
                    "additional_names",
                    name,
                    True,
                )

    def update_size(self):
        """Update the size of the file."""
        # Pre-existing bug (present since this method was introduced): VT
        # returns no "size" attribute for hashes it has only seen "in the
        # wild" but never actually analysed (e.g. no scan engines have run).
        # The unguarded dict access below used to raise KeyError here, which
        # aborted _enrich() before any of the score/labels/external
        # reference/note writes that follow it in FileProcessor._enrich, so
        # the whole enrichment silently failed for any such file even though
        # VT still had useful metadata (names, tags, first/last seen) to
        # offer.
        size = self.attributes.get("size")
        if size is None:
            self.helper.log_debug(
                "[VirusTotal] no size attribute in VT report; skipping"
            )
            return
        self.helper.log_debug(f"[VirusTotal] updating size with {size}")
        self.stix_entity["size"] = size

    def create_notes_attributes_content(self):
        attributes_content = ""
        attributes_scope = {
            "StixFile": {
                "File Type": self.attributes.get("type_description"),
                "Type Tags": ", ".join(self.attributes.get("type_tags", [])),
                "Last Submission": self.attributes.get("last_submission_date"),
                "Popular Threat Label": self.attributes.get(
                    "popular_threat_classification", {}
                ).get("suggested_threat_label"),
                "Signature Verification": self.attributes.get("signature_info", {}).get(
                    "verified"
                ),
                "Names": ", ".join(self.attributes.get("names", [])),
            },
            "IPv4-Addr": {
                "Country": self.attributes.get("country"),
                "Autonomous System Label": self.attributes.get("as_owner"),
            },
            "Domain-Name": {
                "Creation Date": self.attributes.get("creation_date"),
                "Last Analysis Date": self.attributes.get("last_analysis_date"),
            },
            "Url": {
                "Final URL": self.attributes.get("last_final_url"),
                "Last Analysis Date": self.attributes.get("last_analysis_date"),
                "Serving IP Address": self.url_related_object_data.get("id"),
            },
        }
        attributes_scope = attributes_scope.get(self.opencti_entity.get("entity_type"))
        if self.include_attributes_in_note and attributes_scope:
            for attribute, value in attributes_scope.items():
                attributes_content += f"| {attribute} | {str(value or 'N/A')} | \n"
            if attributes_content:
                content = (
                    f"## Attributes Info ({self.opencti_entity['entity_type']}: "
                    f"{self.opencti_entity['observable_value']}) \n\n"
                )
                content += "Any falsy value will be replaced by ‘N/A’\n"
                content += "| Attributes |      |\n"
                content += "|--------|----------|\n"
                content += attributes_content
                return content
        return ""
