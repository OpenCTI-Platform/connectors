"""
############################## TERMS OF USE ####################################
# The following code is provided for demonstration purposes only, and should   #
# not be used without independent verification. Recorded Future makes no       #
# representations or warranties, express, implied, statutory, or otherwise,    #
# regarding this code, and provides it strictly "as-is".                       #
# Recorded Future shall not be liable for, and you assume all risk of          #
# using the foregoing.                                                         #
################################################################################
"""

import base64
import json
from collections import OrderedDict
from datetime import datetime

import pycti  # type: ignore
import requests
import stix2
from stix2 import Report
from stix2.properties import ListProperty, ReferenceProperty

from .ioc_extractor import extract_iocs
from .rf_client import is_permanent_error
from .utils import is_ip_v4_address, is_ip_v6_address

TLP_MAP = {
    "white": stix2.TLP_WHITE,
    "green": stix2.TLP_GREEN,
    "amber": stix2.TLP_AMBER,
    "amber+strict": stix2.MarkingDefinition(
        id=pycti.MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"),
        definition_type="statement",
        definition={"statement": "custom"},
        allow_custom=True,
        x_opencti_definition_type="TLP",
        x_opencti_definition="TLP:AMBER+STRICT",
    ),
    "red": stix2.TLP_RED,
}


class ConversionError(Exception):
    """Generic exception for stix2 conversion issues"""

    pass


def _clean_aliases(name, aliases):
    """Returns aliases without empty values, duplicates or the primary name."""
    cleaned = []
    for alias in aliases or []:
        if alias and alias != name and alias not in cleaned:
            cleaned.append(alias)
    return cleaned


class RFStixEntity:
    """Parent class"""

    def __init__(
        self,
        name,
        _type,
        author=None,
        tlp="amber+strict",
        first_seen=None,
        last_seen=None,
    ):
        self.name = name
        self.type = _type
        self.author = author or self._create_author()
        self.tlp = TLP_MAP.get(tlp, None)
        self.stix_obj = None
        self.first_seen = first_seen
        self.last_seen = last_seen

    def to_stix_objects(self):
        """
        Returns the STIX objects representing this entity.
        """
        if not self.stix_obj:
            self.create_stix_objects()
        return [self.stix_obj]

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        pass

    def _bundle_objects(self, objects):
        """
        Returns bundle-ready objects: the given objects plus the author identity
        they reference through 'created_by_ref', deduplicated by id.
        """
        bundle_objects = {}
        for stix_object in [*objects, self.author]:
            if stix_object is not None:
                bundle_objects[stix_object["id"]] = stix_object
        return list(bundle_objects.values())

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(self.to_stix_objects()), allow_custom=True
        )

    def to_json_bundle(self):
        """Returns STIX Bundle as JSON"""
        return self.to_stix_bundle().serialize()

    def _create_author(self):
        """Creates Recorded Future Author"""
        return stix2.Identity(
            id=pycti.Identity.generate_id("Recorded Future", "organization"),
            name="Recorded Future",
            identity_class="organization",
        )


class Indicator(RFStixEntity):
    """Base class for Indicators of Compromise (IP, Hash, URL, Domain)"""

    def __init__(self, name, _type, author, tlp, first_seen=None, last_seen=None):
        super().__init__(name, _type, author, tlp)
        self.stix_indicator = None
        self.stix_observable = None
        self.stix_relationship = None
        self.risk_score = None
        self.related_entities = []
        self.objects = []
        self.tlp = TLP_MAP.get(tlp, None)
        self.description = None
        self.first_seen = first_seen
        self.last_seen = last_seen
        self.labels = []

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        if not (
            self.stix_indicator and self.stix_observable and self.stix_relationship
        ):
            self.create_stix_objects()
        return [self.stix_indicator, self.stix_observable, self.stix_relationship]

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_indicator = self._create_indicator()
        self.stix_observable = (
            self._create_obs()
        )  # pylint: disable=assignment-from-no-return
        self.stix_relationship = self._create_rel("based-on", self.stix_observable.id)

    def _create_indicator(self):
        """Creates and returns STIX2 indicator object"""
        pattern = self._create_pattern()
        return stix2.Indicator(
            id=pycti.Indicator.generate_id(pattern),
            name=self.name,
            description=self.description,
            labels=self.labels,
            pattern_type="stix",
            valid_from=self.last_seen,
            pattern=pattern,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
            custom_properties={
                "x_opencti_score": self.risk_score,
                "x_opencti_main_observable_type": self._add_main_observable_type_to_indicators(),
            },
        )

    def add_description(self, description):
        self.description = description

    def add_labels(self, labels):
        self.labels = labels

    def _add_main_observable_type_to_indicators(self):
        """Handle x_opencti_main_observable_type for filtering"""
        stix_main_observable_mapping = {
            "domain-name:value": "Domain-Name",
            "email-addr:value": "Email-Addr",
            "file:hashes": "StixFile",
            "ipv4-addr:value": "IPv4-Addr",
            "ipv6-addr:value": "IPv6-Addr",
            "url:value": "Url",
        }

        try:
            pattern = self._create_pattern()
        except ValueError:
            return "Unknown"

        pattern_splited = pattern.split("=")
        observable_type = pattern_splited[0].strip("[").strip()

        if observable_type.startswith("file:hashes"):
            observable_type = "file:hashes"

        if observable_type in stix_main_observable_mapping:
            return stix_main_observable_mapping[observable_type]
        else:
            return "Unknown"

    def _create_pattern(self):
        """Creates STIX2 pattern for indicator"""
        pass

    def _create_obs(self):
        """Creates and returns STIX2 Observable"""
        pass

    def _create_rel(self, relationship_type, target_id):
        """Creates Relationship object linking indicator and observable"""
        return stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(
                relationship_type, self.stix_indicator.id, target_id
            ),
            relationship_type=relationship_type,
            source_ref=self.stix_indicator.id,
            target_ref=target_id,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(
                self.objects if self.objects else self.to_stix_objects()
            ),
            allow_custom=True,
        )

    def map_data(
        self, rf_indicator, tlp, risklist_related_entities, ta_to_intrusion_set=False
    ):
        handled_related_entities_types = risklist_related_entities
        try:
            self.risk_score = int(rf_indicator["Risk"])
        except ValueError:
            self.risk_score = None

        # Get related entities
        related_entities_links = json.loads(rf_indicator["Links"])

        # If there are related entities
        if related_entities_links and len(related_entities_links) > 0:
            related_entities_hits = related_entities_links.get("hits")
            if (
                related_entities_hits and len(related_entities_hits[0]["sections"]) > 0
            ):  # Sometimes, hits is not empty but sections is
                rf_related_entities = []
                rf_related_entities_sections = related_entities_hits[0]["sections"]

                for section in rf_related_entities_sections:
                    # Handle indicators and TTP & Tools
                    if "Indicators" or "TTP" in section["section_id"]["name"]:
                        rf_related_entities += section["lists"]

                    for element in rf_related_entities:
                        if element["type"]["name"] in handled_related_entities_types:
                            for rf_related_element in element["entities"]:
                                type_ = element["type"]["name"]
                                name_ = rf_related_element["name"]
                                cls = _resolve_entity_class(
                                    type_,
                                    enabled=ta_to_intrusion_set,
                                )
                                related_element = cls(name_, type_, self.author, tlp)
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)

    def build_bundle(self, stix_name):
        """
        Adds self and all related entities (indicators, observables, malware, threat-actors, relationships) to objects
        """
        # Put the indicator and its observable and relationship first
        self.objects.extend(stix_name.to_stix_objects())
        # Then related entities
        self.objects.extend(self.related_entities)
        relationships = []
        # Then add 'related-to' relationship with all related entities
        for entity in self.related_entities:
            if entity["type"] in ["indicator"]:
                relationships.append(self._create_rel("related-to", entity.id))
            if entity["type"] in _STIX_DIRECTIONAL_REL_TYPES:
                relationships.append(self._create_rel("indicates", entity.id))
        self.objects.extend(relationships)


class IPAddress(Indicator):
    def __init__(
        self, name, _type, author=None, tlp=None, first_seen=None, last_seen=None
    ):
        super().__init__(name, _type, author, tlp, first_seen, last_seen)

    """Converts IP address to IP indicator and observable"""

    def is_ipv6(self):
        """Determine whether the provided IP string is an IPv6 address or range."""
        return is_ip_v6_address(self.name)

    def is_ipv4(self):
        """Determine whether the provided IP string is an IPv4 address or range."""
        return is_ip_v4_address(self.name)

    def _create_pattern(self):
        if self.is_ipv6() is True:
            return f"[ipv6-addr:value = '{self.name}']"
        elif self.is_ipv4() is True:
            return f"[ipv4-addr:value = '{self.name}']"
        else:
            raise ValueError(
                f"'This pattern value {self.name}' is not a valid IPv4 or IPv6 address or range."
            )

    def _create_obs(self):
        if self.is_ipv6() is True:
            return stix2.IPv6Address(
                value=self.name,
                object_marking_refs=self.tlp,
                custom_properties={"x_opencti_created_by_ref": self.author.id},
            )
        elif self.is_ipv4() is True:
            return stix2.IPv4Address(
                value=self.name,
                object_marking_refs=self.tlp,
                custom_properties={"x_opencti_created_by_ref": self.author.id},
            )
        else:
            raise ValueError(
                f"This observable value '{self.name}' is not a valid IPv4 or IPv6 address or range."
            )

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(self.objects), allow_custom=True
        )


class Domain(Indicator):
    """Converts Domain to Domain indicator and observable"""

    def __init__(
        self, name, _type, author=None, tlp=None, first_seen=None, last_seen=None
    ):
        super().__init__(name, _type, author, tlp, first_seen, last_seen)

    def _create_pattern(self):
        return f"[domain-name:value = '{self.name}']"

    def _create_obs(self):
        return stix2.DomainName(
            value=self.name,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author.id},
        )


class URL(Indicator):
    """Converts URL to URL indicator and observable"""

    def __init__(
        self, name, _type, author=None, tlp=None, first_seen=None, last_seen=None
    ):
        super().__init__(name, _type, author, tlp, first_seen, last_seen)

    def _create_pattern(self):
        ioc = self.name.replace("\\", "\\\\")
        ioc = ioc.replace("'", "\\'")
        return f"[url:value = '{ioc}']"

    def _create_obs(self):
        return stix2.URL(
            value=self.name,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author.id},
        )


class EmailAddress(Indicator):
    """Converts Email Address to Email Address indicator and observable"""

    def __init__(
        self, name, _type, author=None, tlp=None, first_seen=None, last_seen=None
    ):
        super().__init__(name, _type, author, tlp, first_seen, last_seen)

    def _create_pattern(self):
        return f"[email-addr:value = '{self.name}']"

    def _create_obs(self):
        return stix2.EmailAddress(
            value=self.name,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author.id},
        )


_HASH_TYPES_BY_LENGTH = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


class FileHash(Indicator):
    """Converts Hash to File indicator and observable"""

    def __init__(
        self, name, _type, author=None, tlp=None, first_seen=None, last_seen=None
    ):
        super().__init__(name, _type, author, tlp, first_seen, last_seen)
        self.algorithm = self._determine_algorithm()

    def _determine_algorithm(self):
        """Determine file hash algorithm from length"""
        algorithm = _HASH_TYPES_BY_LENGTH.get(len(self.name))
        if algorithm:
            return algorithm
        # FileHash is shared by analyst notes, threat maps and risk lists, so the
        # message names no feed: the caller's log gives the context
        msg = (
            f"Could not determine hash type for {self.name}. Only"
            f" {', '.join(_HASH_TYPES_BY_LENGTH.values())} hashes are supported"
        )
        raise ConversionError(msg)

    def _create_pattern(self):
        # Only quote hash keys that require it (e.g. SHA-256), so the pattern, and
        # thus the indicator id, matches the form OpenCTI normalizes patterns to
        if "-" in self.algorithm:
            hash_key = f"'{self.algorithm}'"
        else:
            hash_key = self.algorithm
        return f"[file:hashes.{hash_key} = '{self.name}']"

    def _create_obs(self):
        return stix2.File(
            hashes={self.algorithm: self.name},
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author.id},
        )


class TTP(RFStixEntity):
    """Converts MITRE T codes to AttackPattern"""

    def __init__(self, name, _type, author=None, tlp=None, display_name=None):
        super().__init__(name, _type, author, tlp)
        self.display_name = display_name

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.AttackPattern(
            id=pycti.AttackPattern.generate_id(self.name, self.name),
            name=self.display_name or self.name,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
            custom_properties={"x_mitre_id": self.name},
        )


class Identity(RFStixEntity):
    """Converts various RF entity types to a STIX2 Identity"""

    type_to_class = {
        "Company": "organization",
        "Organization": "organization",
        "Person": "individual",
        "Industry": "class",
        "Sector": "class",
    }

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.Identity(
            id=pycti.Identity.generate_id(self.name, self.create_id_class()),
            name=self.name,
            identity_class=self.create_id_class(),
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def create_id_class(self):
        """Creates a STIX2 identity class"""
        return self.type_to_class[self.type]


class ThreatActor(RFStixEntity):
    """Converts various RF Threat Actor Organization to a STIX2 Threat Actor"""

    type_to_class = {
        "Company": "organization",
        "Organization": "organization",
        "Person": "individual",
    }

    def __init__(self, name, _type, author=None, tlp=None, aliases=None):
        super().__init__(name, _type, author, tlp)
        self.aliases = _clean_aliases(name, aliases)

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.ThreatActor(
            id=pycti.ThreatActor.generate_id(
                name=self.name,
                opencti_type=(
                    "Threat-Actor-Individual"
                    if self.type == "Person"
                    else "Threat-Actor-Group"
                ),
            ),
            name=self.name,
            aliases=self.aliases or None,
            resource_level="individual" if self.type == "Person" else None,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def create_id_class(self):
        """Creates a STIX2 identity class"""
        return self.type_to_class[self.type]


class IntrusionSet(RFStixEntity):
    """Converts Threat Actor to Intrusion Set SDO"""

    def __init__(self, name, _type, author=None, tlp=None, aliases=None):
        super().__init__(name, _type, author, tlp)
        self.aliases = _clean_aliases(name, aliases)
        self.related_entities = []
        self.objects = []

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.IntrusionSet(
            id=pycti.IntrusionSet.generate_id(self.name),
            name=self.name,
            aliases=self.aliases or None,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(
                self.objects if self.objects else self.to_stix_objects()
            ),
            allow_custom=True,
        )

    def _create_rel(self, source_id, relationship_type, target_id):
        """Creates Relationship object linking indicator and observable"""
        return stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(
                relationship_type, source_id, target_id
            ),
            relationship_type=relationship_type,
            source_ref=source_id,
            target_ref=target_id,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def map_data(self, actor, tlp):
        # Get related entities
        related_entities_links = actor["links"]

        # If there are related entities
        if related_entities_links and len(related_entities_links) > 0:
            handled_related_entities_types = [
                "MitreAttackIdentifier",
                "Malware",
                "CyberVulnerability",
                "IpAddress",
                "InternetDomainName",
                "Hash",
                "URL",
                "Organization",
                "Person",
            ]

            for related_entity in related_entities_links:
                _type = related_entity["type"].replace("type:", "")
                _name = related_entity["name"]
                _risk_attributes = related_entity["attributes"]
                RISK_SCORE_MIN = 60

                if _type in handled_related_entities_types:
                    """
                    If related entity is in indicator mapper, return add entity if risk score > 60
                    """
                    if _type in INDICATOR_TYPE_URL_MAPPER:
                        for risk_attribute in _risk_attributes:
                            if (
                                risk_attribute["id"] == "risk_score"
                                and risk_attribute["value"] > RISK_SCORE_MIN
                            ):
                                related_element = ENTITY_TYPE_MAPPER[_type](
                                    _name, _type, self.author, tlp
                                )

                                related_element.risk_score = risk_attribute["value"]
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)
                        continue
                    elif _type in ["Person", "Organization"]:
                        """
                        Only non Threat Actor Organizations and Persons are
                        victims, imported as Identity targeted by the Intrusion Set
                        """
                        for risk_attribute in _risk_attributes:
                            if (
                                risk_attribute["id"] == "threat_actor"
                                and risk_attribute["value"] is False
                            ):
                                related_element = ENTITY_TYPE_MAPPER[_type](
                                    _name, _type, self.author, tlp
                                )
                                self.related_entities.extend(
                                    related_element.to_stix_objects()
                                )
                                break
                        continue
                    elif _type in ["MitreAttackIdentifier"]:
                        for risk_attribute in _risk_attributes:
                            if risk_attribute["id"] == "display_name":
                                """
                                Format of display name is 'TXXXX (Name of method)'
                                We need to have TXXXX for name and 'Name of method' as display name
                                """
                                # initializing substrings
                                sub1 = "("
                                sub2 = ")"
                                display_name = risk_attribute["value"]
                                idx1 = display_name.index(sub1)
                                idx2 = display_name.index(sub2)
                                # length of substring 1 is added to
                                # get string from next character
                                display_name = display_name[idx1 + len(sub1) : idx2]

                                related_element = TTP(
                                    _name, _type, self.author, tlp, display_name
                                )

                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)
                        continue
                    else:
                        related_element = ENTITY_TYPE_MAPPER[_type](
                            _name, _type, self.author, tlp
                        )
                        stix_objs = related_element.to_stix_objects()
                        self.related_entities.extend(stix_objs)

    def build_bundle(self, ta_object):
        """
        Adds self and all related entities to objects
        """
        self.objects.extend(ta_object.to_stix_objects())
        # Related entities
        self.objects.extend(self.related_entities)

        # Create SRO
        relationships = []
        for entity in self.related_entities:
            if entity["type"] in ["malware"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "uses", entity.id)
                )
            if entity["type"] in ["indicator"]:
                relationships.append(
                    self._create_rel(entity.id, "indicates", self.stix_obj.id)
                )
            if entity["type"] in ["attack-pattern"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "uses", entity.id)
                )
            if entity["type"] in ["vulnerability"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "targets", entity.id)
                )
            if entity["type"] in ["identity"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "targets", entity.id)
                )
        # Add relationships to stix objects
        self.objects.extend(relationships)


class Malware(RFStixEntity):
    """Converts Malware to a Malware SDO"""

    def __init__(self, name, _type, author=None, tlp=None):
        super().__init__(name, _type, author, tlp)
        self.related_entities = []
        self.objects = []

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.Malware(
            id=pycti.Malware.generate_id(self.name),
            name=self.name,
            is_family=False,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(
                self.objects if self.objects else self.to_stix_objects()
            ),
            allow_custom=True,
        )

    def _create_rel(self, source_id, relationship_type, target_id):
        """Creates Relationship object linking indicator and observable"""
        return stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(
                relationship_type, source_id, target_id
            ),
            relationship_type=relationship_type,
            source_ref=source_id,
            target_ref=target_id,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def map_data(self, malware, tlp):
        # Get related entities
        related_entities_links = malware["links"]

        # If there are related entities
        if related_entities_links and len(related_entities_links) > 0:
            handled_related_entities_types = [
                "MitreAttackIdentifier",
                "Malware",
                "CyberVulnerability",
                "IpAddress",
                "InternetDomainName",
                "Hash",
                "URL",
                "Organization",
                "Person",
            ]

            for related_entity in related_entities_links:
                _type = related_entity["type"].replace("type:", "")
                _name = related_entity["name"]
                _risk_attributes = related_entity["attributes"]
                RISK_SCORE_MIN = 60

                if _type in handled_related_entities_types:
                    """
                    If related entity is in indicator mapper, return add entity if risk score > 60
                    """
                    if _type in INDICATOR_TYPE_URL_MAPPER:
                        for risk_attribute in _risk_attributes:
                            if (
                                risk_attribute["id"] == "risk_score"
                                and risk_attribute["value"] > RISK_SCORE_MIN
                            ):
                                related_element = ENTITY_TYPE_MAPPER[_type](
                                    _name, _type, self.author, tlp
                                )

                                related_element.risk_score = risk_attribute["value"]
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)

                    elif _type in ["Person", "Organization"]:
                        """
                        If the related entities is a Person or an Organization
                        and if it is defined by RF as a Threat Actor, then create an Intrusion Set
                        """
                        for risk_attribute in _risk_attributes:
                            if (
                                risk_attribute["id"] == "threat_actor"
                                and risk_attribute["value"] is True
                            ):
                                related_element = IntrusionSet(
                                    _name, _type, self.author, tlp
                                )
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)
                            elif (
                                risk_attribute["id"] == "threat_actor"
                                and risk_attribute["value"] is False
                            ):
                                related_element = ENTITY_TYPE_MAPPER[_type](
                                    _name, _type, self.author, tlp
                                )
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)
                                break
                        continue
                    elif _type in ["MitreAttackIdentifier"]:
                        for risk_attribute in _risk_attributes:
                            if risk_attribute["id"] == "display_name":
                                """
                                Format of display name is => 'TXXXX (Name of method)'
                                We need to have TXXXX for name and 'Name of method' as display name
                                """
                                # initializing substrings
                                sub1 = "("
                                sub2 = ")"
                                display_name = risk_attribute["value"]
                                idx1 = display_name.index(sub1)
                                idx2 = display_name.index(sub2)
                                # length of substring 1 is added to
                                # get string from next character
                                display_name = display_name[idx1 + len(sub1) : idx2]

                                related_element = TTP(
                                    _name, _type, self.author, tlp, display_name
                                )

                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)
                        continue
                    else:
                        related_element = ENTITY_TYPE_MAPPER[_type](
                            _name, _type, self.author, tlp
                        )
                        stix_objs = related_element.to_stix_objects()
                        self.related_entities.extend(stix_objs)

    def build_bundle(self, ta_object):
        """
        Adds self and all related entities to objects
        """
        self.objects.extend(ta_object.to_stix_objects())
        # Related entities
        self.objects.extend(self.related_entities)

        # Create SRO
        relationships = []
        for entity in self.related_entities:
            if entity["type"] in ["malware"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "related-to", entity.id)
                )
            if entity["type"] in ["indicator"]:
                relationships.append(
                    self._create_rel(entity.id, "indicates", self.stix_obj.id)
                )
            if entity["type"] in ["attack-pattern"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "uses", entity.id)
                )
            if entity["type"] in ["vulnerability"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "exploits", entity.id)
                )
            if entity["type"] in ["identity"]:
                relationships.append(
                    self._create_rel(self.stix_obj.id, "targets", entity.id)
                )
            if entity["type"] in ["intrusion-set"]:
                relationships.append(
                    self._create_rel(entity.id, "uses", self.stix_obj.id)
                )
        # Add relationships to stix objects
        self.objects.extend(relationships)


class Vulnerability(RFStixEntity):
    """Converts a CyberVulnerability to a Vulnerability SDO"""

    def __init__(
        self,
        name,
        _type,
        author=None,
        tlp=None,
        first_seen=None,
        last_seen=None,
    ):
        super().__init__(
            name=name,
            _type=_type,
            author=author,
            tlp=tlp,
            first_seen=first_seen,
            last_seen=last_seen,
        )
        self.description = None
        self.labels = []
        self.risk_score = None
        self.objects = []
        self.related_entities = []
        self.stix_vulnerability = None

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        if not self.stix_vulnerability:
            self.create_stix_objects()
        return [self.stix_vulnerability]

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_vulnerability = self._create_vulnerability()

    def _create_vulnerability(self):
        """Creates and returns STIX2 vulnerability object"""
        return stix2.Vulnerability(
            id=pycti.Vulnerability.generate_id(self.name),
            name=self.name,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
            description=self.description,
            labels=self.labels,
            created=self.first_seen,
            modified=self.last_seen,
            custom_properties={
                "x_opencti_score": self.risk_score,
            },
        )

    def add_description(self, description):
        self.description = description

    def add_labels(self, labels):
        self.labels = labels

    def map_data(
        self, rf_vuln, tlp, risklist_related_entities, ta_to_intrusion_set=False
    ):
        handled_related_entities_types = risklist_related_entities
        try:
            self.risk_score = int(rf_vuln["Risk"])
        except ValueError:
            self.risk_score = None

        # Get related entities
        related_entities_links = json.loads(rf_vuln["Links"])

        # If there are related entities
        if related_entities_links and len(related_entities_links) > 0:
            if (
                related_entities_links
                and len(related_entities_links[0]["sections"]) > 0
            ):  # Sometimes, hits is not empty but sections is
                rf_related_entities = []
                rf_related_entities_sections = related_entities_links[0]["sections"]

                for section in rf_related_entities_sections:
                    # Handle indicators and TTP & Tools
                    if "Indicators" or "TTP" in section["section_id"]["name"]:
                        rf_related_entities += section["lists"]

                    for element in rf_related_entities:
                        if element["type"]["name"] in handled_related_entities_types:
                            for rf_related_element in element["entities"]:
                                type_ = element["type"]["name"]
                                name_ = rf_related_element["name"]
                                cls = _resolve_entity_class(
                                    type_,
                                    enabled=ta_to_intrusion_set,
                                )
                                related_element = cls(name_, type_, self.author, tlp)
                                stix_objs = related_element.to_stix_objects()
                                self.related_entities.extend(stix_objs)

    def build_bundle(self, stix_name):
        """
        Adds self and all related entities (indicators, observables, malware, threat-actors, relationships) to objects
        """
        # Put the vulnerability first
        self.objects.extend(stix_name.to_stix_objects())
        # Then related entities
        self.objects.extend(self.related_entities)
        relationships = []
        # Then add 'related-to' relationship with all related entities
        for entity in self.related_entities:
            if entity["type"] in ["indicator"]:
                relationships.append(self._create_rel("related-to", entity.id))
            if entity["type"] in _STIX_DIRECTIONAL_REL_TYPES:
                relationships.append(self._create_rel("targets", entity.id))
        self.objects.extend(relationships)

    def _create_rel(self, relationship_type, source_id):
        """Creates Relationship object linking indicator and observable"""
        return stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(
                relationship_type, source_id, self.stix_vulnerability.id
            ),
            relationship_type=relationship_type,
            source_ref=source_id,
            target_ref=self.stix_vulnerability.id,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(
            objects=self._bundle_objects(
                self.objects if self.objects else self.to_stix_objects()
            ),
            allow_custom=True,
        )


class DetectionRule(RFStixEntity):
    """Represents a Yara, Sigma or SNORT rule"""

    def __init__(self, name, _type, content, author, tlp=None, first_seen=None):
        super().__init__(name, _type, author, tlp, first_seen)
        # TODO: possibly need to accomodate multi-rule. Right now just shoving everything in one

        self.name = name.split(".")[0]
        self.type = _type
        self.content = content
        self.stix_obj = None

        if self.type not in ("yara", "snort", "sigma"):
            msg = f"[ANALYST NOTES] Detection rule of type {self.type} is not supported"
            raise ConversionError(msg)

    def create_stix_objects(self):
        """Creates STIX objects from object attributes"""
        self.stix_obj = stix2.Indicator(
            id=pycti.Indicator.generate_id(self.content),
            name=self.name,
            pattern_type=self.type,
            pattern=self.content,
            valid_from=self.first_seen,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )


class Software(RFStixEntity):
    def __init__(self, name, _type, author, tlp):
        super().__init__(name, _type, author, tlp)
        self.software_object = None

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        if not self.software_object:
            self.create_stix_objects()
        return [self.software_object]

    def create_stix_objects(self):
        self.software_object = stix2.Software(
            name=self.name,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author.id},
        )


class Location(RFStixEntity):
    rf_type_to_stix = {
        "Country": "Country",
        "City": "City",
        "ProvinceOrState": "Administrative-Area",
    }

    def __init__(self, name, _type, author, tlp):
        super().__init__(name, _type, author, tlp)
        self.type = self.rf_type_to_stix[_type]
        self.location_object = None

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        if not self.location_object:
            self.create_stix_objects()
        return [self.location_object]

    def create_stix_objects(self):
        self.location_object = stix2.Location(
            id=pycti.Location.generate_id(self.name, self.type),
            name=self.name,
            country=self.name,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_location_type": self.type},
        )


class Campaign(RFStixEntity):
    def __init__(self, name, _type, author, tlp):
        super().__init__(name, _type, author, tlp)
        self.campaign_object = None

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        if not self.campaign_object:
            self.create_stix_objects()
        return [self.campaign_object]

    def create_stix_objects(self):
        self.campaign_object = stix2.Campaign(
            id=pycti.Campaign.generate_id(self.name),
            name=self.name,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )


# maps RF types to the corresponding python object
ENTITY_TYPE_MAPPER = {
    "IpAddress": IPAddress,
    "InternetDomainName": Domain,
    "URL": URL,
    "EmailAddress": EmailAddress,
    "Hash": FileHash,
    "MitreAttackIdentifier": TTP,
    "Company": Identity,
    "Person": Identity,
    "Organization": Identity,
    "Malware": Malware,
    "CyberVulnerability": Vulnerability,
    "Product": Software,
    "Country": Location,
    "City": Location,
    "ProvinceOrState": Location,
    "Industry": Identity,
    "Operation": Campaign,
    "Threat Actor": ThreatActor,
}


def _resolve_entity_class(type_: str, enabled: bool = False):
    if enabled and type_ == "Threat Actor":
        return IntrusionSet
    return ENTITY_TYPE_MAPPER[type_]


# STIX types that justify a directional relationship (indicates / targets)
# rather than the generic "related-to" used for other indicators.
_STIX_DIRECTIONAL_REL_TYPES = frozenset(
    ["attack-pattern", "malware", "threat-actor", "intrusion-set"]
)


# maps RF types to the corresponding url to get the risk score
INDICATOR_TYPE_URL_MAPPER = {
    "IpAddress": "ip",
    "InternetDomainName": "domain",
    "URL": "url",
    "Hash": "hash",
}
RELATIONSHIPS_MAPPER = [
    {
        "from": "threat-actor",
        "to": [
            {"entity": "malware", "relation": "uses"},
            {"entity": "vulnerability", "relation": "targets"},
            {"entity": "attack-pattern", "relation": "uses"},
            {"entity": "location", "relation": "targets"},
            {"entity": "identity", "relation": "targets"},
        ],
    },
    {
        "from": "intrusion-set",
        "to": [
            {"entity": "malware", "relation": "uses"},
            {"entity": "vulnerability", "relation": "targets"},
            {"entity": "attack-pattern", "relation": "uses"},
            {"entity": "location", "relation": "targets"},
            {"entity": "identity", "relation": "targets"},
        ],
    },
    {
        "from": "indicator",
        "to": [
            {"entity": "malware", "relation": "indicates"},
            {"entity": "threat-actor", "relation": "indicates"},
            {"entity": "intrusion-set", "relation": "indicates"},
        ],
    },
    {
        "from": "malware",
        "to": [
            {"entity": "attack-pattern", "relation": "uses"},
            {"entity": "location", "relation": "targets"},
            {"entity": "identity", "relation": "targets"},
        ],
    },
]


class RFReport(Report):
    """Subclass of Report with 'object_refs' property set to required=False."""

    _properties = OrderedDict(Report._properties)  # Copy the parent class properties
    _properties["object_refs"] = ListProperty(
        ReferenceProperty(valid_types=["SCO", "SDO", "SRO"], spec_version="2.1"),
        required=False,
    )


class StixNote:
    """Represents Analyst Note"""

    report_type_mapper = {
        "Actor Profile": "Threat-Actor",
        "Analyst On-Demand Report": "Threat-Report",
        "Cyber Threat Analysis": "Threat-Report",
        "Executive Insights": "Threat-Report",
        "Flash Report": "Threat-Report",
        "Geopolitical Flash Event": "Threat-Report",
        "Geopolitical Intelligence Summary": "Threat-Report",
        "Geopolitical Profile": "Threat-Actor",
        "Geopolitical Threat Forecast": "Threat-Actor",
        "Geopolitical Validated Event": "Observed-Data",
        "Hunting Package": "Attack-Pattern",
        "Indicator": "Indicator",
        "Informational": "Threat-Report",
        "Insikt Research Lead": "Intrusion-Set",
        "Malware/Tool Profile": "Malware",
        "Regular Vendor Vulnerability Disclosures": "Vulnerability",
        "Sigma Rule": "Attack-Pattern",
        "SNORT Rule": "Indicator",
        "Source Profile": "Observed-Data",
        "The Record by Recorded Future": "Threat-Report",
        "Threat Lead": "Threat-Actor",
        "TTP Instance": "Attack-Pattern",
        "Validated Intelligence Event": "Observed-Data",
        "Weekly Threat Landscape": "Threat-Report",
        "YARA Rule": "Indicator",
        "Vulnerability Intelligence": "Vulnerability",
    }

    def __init__(
        self,
        opencti_helper,
        tas,
        rfapi,
        person_to_ta=False,
        ta_to_intrusion_set=False,
        risk_as_score=False,
        risk_threshold=None,
        analyst_notes_guess_relationships=False,
        analyst_notes_include_context_entities=False,
        analyst_notes_extract_iocs_from_text=False,
    ):
        self.author = self._create_author()
        self.name = None
        self.text = None
        self.published = datetime.now()
        self.labels = None
        self.report_types = None
        self.external_references = []
        self.objects = []
        self.helper = opencti_helper
        self.tas = tas
        self.person_to_ta = person_to_ta
        self.ta_to_intrusion_set = ta_to_intrusion_set
        self.risk_as_score = risk_as_score
        self.risk_threshold = risk_threshold
        self.tlp = TLP_MAP["amber+strict"]
        self.rfapi = rfapi
        self.attachments = None
        self.analyst_notes_guess_relationships = analyst_notes_guess_relationships
        self.analyst_notes_include_context_entities = (
            analyst_notes_include_context_entities
        )
        self.analyst_notes_extract_iocs_from_text = analyst_notes_extract_iocs_from_text

    @staticmethod
    def _create_author():
        """Creates Recorded Future Author"""
        return stix2.Identity(
            id=pycti.Identity.generate_id("Recorded Future", "organization"),
            name="Recorded Future",
            identity_class="organization",
        )

    @staticmethod
    def _generate_external_references(urls):
        """Generate External references from validation urls"""
        refs = []
        for url in urls:
            external_url = url["name"]
            source_name = external_url.split("/")[2].split(".")[-2]
            refs.append({"source_name": source_name, "url": external_url})
        return refs

    def _get_entity_risk_score(self, type_, name):
        """Gets the risk score of a note entity
        An entity can be mentioned in a note without being known by the Connect API,
        the note is still complete without its risk score.
        Returns:
            The risk score as an int, or None when the Connect API does not know the entity
        """
        try:
            return self.rfapi.get_risk_score(INDICATOR_TYPE_URL_MAPPER[type_], name)
        except requests.exceptions.HTTPError as err:
            if err.response is not None and err.response.status_code == 404:
                self.helper.connector_logger.warning(
                    "[ANALYST NOTES] Risk score not found for entity",
                    {"entity": name, "type": type_},
                )
                return None
            raise

    def from_json(self, note, tlp):
        """Converts to STIX Bundle from JSON objects"""
        attr = note["attributes"]
        self.name = attr["title"]
        self.text = attr["text"]
        self.published = attr["published"]
        self.external_references = self._generate_external_references(
            attr.get("validation_urls", [])
        )

        # added an external reference to point the analyst note on the RF portal
        self.external_references.append(
            {
                "source_name": "Recorded Future",
                "url": "https://app.recordedfuture.com/portal/research/record/"
                + note["id"],
            }
        )
        self.report_types = self._create_report_types(attr.get("topic", []))
        self.labels = [topic["name"] for topic in attr.get("topic", [])]
        self.attachments = attr["attachments"]
        # Recorded Future Analyst Notes carry two entity arrays: "note_entities"
        # are the primary entities the note is directly about, while
        # "context_entities" are related/referenced entities (which can include
        # threat actors) discussed in the note's context but not tagged as
        # primary. They are only converted when explicitly enabled, as they can
        # add a lot of noise and false positives, but without them a threat
        # actor mentioned only in context is absent from the resulting STIX
        # bundle. Entities are deduplicated by id in case the same entity
        # appears in both arrays.
        seen_entity_ids = set()
        all_entities = list(attr.get("note_entities", []))
        if self.analyst_notes_include_context_entities:
            all_entities += attr.get("context_entities", [])
        if self.analyst_notes_extract_iocs_from_text:
            # IOCs only present in the note text: they follow the code path of a
            # tagged entity, risk threshold included, which limits false positives.
            known = {(e.get("type"), e.get("name")) for e in all_entities}
            all_entities += [
                {**ioc, "extracted": True}
                for ioc in extract_iocs(self.text)
                if (ioc["type"], ioc["name"]) not in known
            ]
        for entity in all_entities:
            entity_id = entity.get("id")
            if entity_id is not None:
                if entity_id in seen_entity_ids:
                    continue
                seen_entity_ids.add(entity_id)
            type_ = entity["type"]
            name = entity["name"]
            if self.person_to_ta and type_ == "Person":
                aliases = self.rfapi.get_entity_aliases(entity["id"])
                stix_objs = ThreatActor(
                    name, type_, self.author, tlp, aliases=aliases
                ).to_stix_objects()
            elif entity.get("id") in self.tas:
                aliases = self.rfapi.get_entity_aliases(entity["id"])
                if self.ta_to_intrusion_set and type_ != "Person":
                    stix_objs = IntrusionSet(
                        name, type_, self.author, tlp, aliases=aliases
                    ).to_stix_objects()
                else:
                    stix_objs = ThreatActor(
                        name, type_, self.author, tlp, aliases=aliases
                    ).to_stix_objects()
            elif type_ == "Source":
                external_reference = {"source_name": name, "url": name}
                self.external_references.append(external_reference)
                continue
            elif type_ not in ENTITY_TYPE_MAPPER:
                msg = f"[ANALYST NOTES] Cannot convert entity {name} to STIX2 because it is of type {type_}"
                self.helper.connector_logger.warning(msg)
                continue
            else:
                try:
                    rf_object = ENTITY_TYPE_MAPPER[type_](name, type_, self.author, tlp)
                except ConversionError as err:
                    # Skip this entity only, the rest of the note is still imported
                    self.helper.connector_logger.warning(
                        "[ANALYST NOTES] Skipping entity that could not be converted",
                        meta={
                            "note_id": note["id"],
                            "entity": name,
                            "type": type_,
                            "error": str(err),
                        },
                    )
                    continue
                if type_ in [
                    "IpAddress",
                    "InternetDomainName",
                    "URL",
                    "Hash",
                ]:
                    risk_score = None
                    if self.risk_threshold or self.risk_as_score:
                        try:
                            risk_score = self._get_entity_risk_score(type_, name)
                        except requests.exceptions.HTTPError as err:
                            # A value found by regex can be rejected by the API: drop
                            # it, not the whole note
                            if entity.get("extracted") and is_permanent_error(err):
                                self.helper.connector_logger.warning(
                                    "[ANALYST NOTES] Skipping extracted IOC rejected by the risk API",
                                    {"entity": name, "type": type_, "error": str(err)},
                                )
                                continue
                            raise
                    # If a min threshold was defined, we ignore the indicator if its score
                    # is unknown or lower than the defined threshold.
                    # The check is deliberately a truthiness one: a threshold of 0 (or None)
                    # disables the filtering, so indicators with a score of 0 or without
                    # any score (unknown to the risk API) are kept.
                    if self.risk_threshold and (
                        risk_score is None or risk_score < self.risk_threshold
                    ):
                        self.helper.connector_logger.info(
                            "[ANALYST NOTES] Ignoring indicator below risk threshold or without risk score",
                            meta={
                                "note_id": note["id"],
                                "entity": name,
                                "type": type_,
                                "risk_score": risk_score,
                                "risk_threshold": self.risk_threshold,
                            },
                        )
                        continue
                    if self.risk_as_score:
                        rf_object.risk_score = risk_score
                stix_objs = rf_object.to_stix_objects()
            self.objects.extend(stix_objs)

        for attachment in self.attachments:
            if attachment["type"] != "pdf":
                try:
                    rule = DetectionRule(
                        name=attachment["name"],
                        _type=attachment["type"],
                        content=attachment["content"],
                        author=self.author,
                        tlp=tlp,
                    )
                    self.objects.extend(rule.to_stix_objects())
                except ConversionError as e:
                    self.helper.connector_logger.warning(
                        f"{e} for attachment {attachment['name']}",
                        {
                            "attachment_name": attachment["name"],
                            "attachment_type": attachment["type"],
                            "error": f"{e!r}",
                        },
                    )
                    continue

    def _create_rel(self, from_id, to_id, relation):
        """Creates Relationship object"""
        return stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(relation, from_id, to_id),
            relationship_type=relation,
            source_ref=from_id,
            target_ref=to_id,
            created_by_ref=self.author.id,
            object_marking_refs=self.tlp,
        )

    def create_relations(self):
        relationships = []
        for source_entity in self.objects:
            entity_possible_relationships = list(
                filter(
                    lambda obj: obj["from"] == source_entity["type"],
                    RELATIONSHIPS_MAPPER,
                )
            )
            if len(entity_possible_relationships) != 0:
                for to_entity in entity_possible_relationships[0]["to"]:
                    target_entities = list(
                        filter(
                            lambda obj: obj["type"] == to_entity["entity"], self.objects
                        )
                    )
                    for target_entity in target_entities:
                        if (
                            to_entity["entity"] != "identity"
                            or target_entity["identity_class"] == "class"
                        ):
                            relationships.append(
                                self._create_rel(
                                    source_entity["id"],
                                    target_entity["id"],
                                    to_entity["relation"],
                                )
                            )
        self.objects.extend(relationships)

    def create_adversary_targets_relations(self, adversary, event_attr):
        """
        Create relation between adversary and targets
        Adversary (Intrusion Set / Malware) -> Targets -> "targets" data in event (Sector, Country, Company)
        """
        targets = []
        event_objects = []

        # Get company, country and sector value from event
        target_country_name = []
        target_company_name = []
        target_sector_name = []
        for target in event_attr["target"]:
            if target["type"] == "Country":
                target_country_name.append(target["name"])
            elif target["type"] in ["Company", "Organization"]:
                target_company_name.append(target["name"])
            elif target["type"] in ["Sector", "Industry"]:
                target_sector_name.append(target["name"])

        # Create country stix2 objects
        country = None
        if target_country_name:
            for country_name in target_country_name:
                country = Location(
                    name=country_name,
                    _type="Country",
                    author=self.author,
                    tlp="white",
                ).to_stix_objects()[0]
                targets.append(country)
                event_objects.append(country)

        # Get or create company stix2 objects
        company = None
        if target_company_name:
            for company_name in target_company_name:
                # Check if company is already in self.objects
                company_obj = [
                    obj for obj in self.objects if obj.get("name") == company_name
                ]
                if company_obj:
                    company = company_obj[0]
                else:
                    # If company not in self.objects, create it
                    company_obj = Identity(
                        name=company_name,
                        _type="Organization",
                    )
                    company_obj.create_stix_objects()
                    company = company_obj.stix_obj
                    event_objects.append(company)

                targets.append(company)

                # Create company-country relationship
                if country:
                    event_objects.append(
                        self._create_rel(
                            from_id=company.id,
                            to_id=country.id,
                            relation="located-at",
                        )
                    )

        # Get or create sector stix2 objects
        sector = None
        if target_sector_name:
            for sector_name in target_sector_name:
                sector_obj = [
                    obj for obj in self.objects if obj.get("name") == sector_name
                ]
                if sector_obj:
                    sector = sector_obj[0]
                else:
                    sector_obj = Identity(
                        name=sector_name,
                        _type="Sector",
                    )
                    sector_obj.create_stix_objects()
                    sector = sector_obj.stix_obj
                    event_objects.append(sector)
                targets.append(sector)

        # Create adversary-targets relationships
        for target in targets:
            if target:
                event_objects.append(
                    self._create_rel(
                        from_id=adversary.id,
                        to_id=target.id,
                        relation="targets",
                    )
                )

        return event_objects

    def create_adversary_capabilities_relations(self, adversary, event_attr):
        """
        Create relation between adversary and capabilities
        Adversary (Intrusion Set) -> Uses -> "capabilities" data in event (Attack Pattern / Malware /Vulnerability)
        """
        event_objects = []
        for event_capability in event_attr["capabilities"]:
            # Get capability (AttackPattern,  Malware, Vulnerability, Indicator)
            capability_name = event_capability["name"]
            capability_type = event_capability["type"]

            capability_obj = [
                obj for obj in self.objects if obj.get("name") == capability_name
            ]
            if len(capability_obj) > 0:
                capability = capability_obj[0]
            else:
                msg = f"[ANALYST NOTES] Process capability name: '{capability_name}' (type: {capability_type}) conversion skipped. Not found from previous converted entities"
                self.helper.connector_logger.warning(msg)
                continue

            # Create relation adversary-capability
            if capability_type == "CyberVulnerability":
                event_objects.append(
                    self._create_rel(
                        from_id=adversary.id,
                        to_id=capability.id,
                        relation="targets",
                    )
                )
            elif capability_type == "Hash":
                event_objects.append(
                    self._create_rel(
                        from_id=capability.id,
                        to_id=adversary.id,
                        relation="indicates",
                    )
                )
            elif capability_type in ["Malware", "MitreAttackIdentifier"]:
                event_objects.append(
                    self._create_rel(
                        from_id=adversary.id,
                        to_id=capability.id,
                        relation="uses",
                    )
                )
            elif capability_type in ["AttackVector"]:
                continue
            else:
                msg = f"[ANALYST NOTES] Cannot convert capability when processing analyst note diamond model, unsupported capability type: {capability_type}, skipping"
                self.helper.connector_logger.warning(msg)
                continue

        return event_objects

    def create_event_relations(self, events):
        """
        Create correct relationships for analyst note
        Only for 'CyberAttack' events for now
        """
        event_objects = []
        for event in events:
            if event.get("type") == "CyberAttack" and event.get("attributes"):
                event_attr = event["attributes"]

                if event_attr.get("adversary") and event_attr["adversary"][0][
                    "type"
                ] in ["Organization", "Person"]:
                    # Retrieve adversary in self.objects depending on adversary name in event
                    # self.objects contains all IntrusionSet, Malware, Identity, AttackPattern et ThreatActor linked to note
                    event_adversary = event_attr["adversary"][0]["name"]
                    adversary_list = [
                        obj
                        for obj in self.objects
                        if obj.get("name") == event_adversary
                    ]
                    if len(adversary_list) > 0:
                        adversary = adversary_list[0]

                        # An adversary is only converted to a Threat-Actor/Intrusion-Set
                        # when its RF id belongs to the Threat Actor list; otherwise it
                        # stays an Identity, which cannot be the source of uses/targets/
                        # indicates relationships and would be rejected by OpenCTI.
                        if adversary.get("type") == "identity":
                            self.helper.connector_logger.info(
                                "[ANALYST NOTES] Skipping event relations: adversary "
                                f"'{event_adversary}' resolved to an Identity, not a threat actor",
                                {"adversary_name": event_adversary},
                            )
                            continue

                        if event_attr.get("target"):
                            event_objects += self.create_adversary_targets_relations(
                                adversary=adversary, event_attr=event_attr
                            )

                        if event_attr.get("capabilities"):
                            event_objects += (
                                self.create_adversary_capabilities_relations(
                                    adversary=adversary, event_attr=event_attr
                                )
                            )

        if event_objects:
            self.objects.extend(event_objects)
        elif self.analyst_notes_guess_relationships:
            self.create_relations()

    def _create_report_types(self, topics):
        """Converts Insikt Topics to STIX2 Report types"""
        ret = set()
        for topic in topics:
            name = topic["name"]
            if name not in self.report_type_mapper:
                self.helper.connector_logger.warning(
                    "[ANALYST NOTES] Could not map a report type for type {}".format(
                        name
                    )
                )
                continue
            ret.add(self.report_type_mapper[name])
        return list(ret)

    def to_stix_objects(self):
        """Returns a list of STIX objects"""
        # 'self.objects' only holds the note content: the author identity is added
        # to the bundle below, but is never referenced in the Report 'object_refs'
        report_object_refs = list(dict.fromkeys(obj.id for obj in self.objects))

        # Report in STIX lib must have at least one object_refs even if there is no object_refs
        # Use a subclass of Report to make the object_refs optional

        files = []
        for attachment in self.attachments:
            if attachment.get("type") == "pdf":
                files.append(
                    {
                        "name": attachment.get("name"),
                        "data": base64.b64encode(attachment.get("content")).decode(
                            "utf-8"
                        ),
                        "mime_type": "application/pdf",
                        "no_trigger_import": False,
                    }
                )

        report = RFReport(
            id=pycti.Report.generate_id(self.name, self.published),
            name=self.name,
            description=self.text,
            published=self.published,
            created_by_ref=self.author.id,
            labels=self.labels,
            report_types=self.report_types,
            object_refs=report_object_refs,
            external_references=self.external_references,
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_files": files},
        )
        return self.objects + [report, self.author, self.tlp]

    def to_stix_bundle(self):
        """Returns STIX objects as a Bundle"""
        return stix2.Bundle(objects=self.to_stix_objects(), allow_custom=True)

    def to_json_bundle(self):
        """Returns STIX Bundle as JSON"""
        return self.to_stix_bundle().serialize()
