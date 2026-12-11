import html
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

import stix2
from connectors_sdk.models import (
    URL,
    AttackPattern,
    AutonomousSystem,
    DomainName,
    EmailAddress,
    ExternalReference,
    File,
    Indicator,
    IntrusionSet,
    IPV4Address,
    IPV6Address,
    KillChainPhase,
    Malware,
    Note,
    Organization,
    OrganizationAuthor,
    Relationship,
    Sighting,
    Text,
    TLPMarking,
)
from connectors_sdk.models.enums import (
    HashAlgorithm,
    NoteType,
    RelationshipType,
    TLPLevel,
)
from flashpoint_connector.extracted_config import (
    NetworkKind,
    extract_network_indicators,
    extract_parameters,
    parse_extracted_config,
)
from flashpoint_connector.indicator_filter import (
    IndicatorFilter,
    IndicatorType,
    Verdict,
    resolve_verdict,
)
from flashpoint_connector.utils import is_domain
from pycti import OpenCTIConnectorHelper

# Placeholders Flashpoint uses instead of a real malware description.
MISSING_DESCRIPTION_VALUES = frozenset({"N/A", "NA", "NONE", "NULL"})


class IndicatorConverterToStix:
    """Convert Flashpoint indicators into STIX/OpenCTI objects.

    This converter supports both regular indicator payloads and
    `extracted_config` payloads that may contain multiple IoCs.
    """

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        tlp_definition: str = "TLP:GREEN",
        import_extracted_config_domains_urls: bool = False,
        import_attack_patterns: bool = True,
        exclude_types: list[IndicatorType] | None = None,
        import_related_iocs: bool = True,
        min_verdict: Verdict | None = None,
        keep_no_verdict: bool = False,
        max_age: timedelta | None = None,
        require_attribution: bool = False,
    ):
        """Initialize converter dependencies and default marking.

        Args:
            helper: OpenCTI connector helper used for logging and object context.
            tlp_definition: TLP definition for generated indicator-related objects.
            import_extracted_config_domains_urls: Whether domains and URLs found in
                extracted malware configs become observables. Disabled by default
                because those lists can mix real C2s with legitimate domains.
            import_attack_patterns: Whether the MITRE ATT&CK techniques of the
                indicator family or actor are imported.
            exclude_types: Indicator types to skip, for indicators and their
                related IoCs.
            import_related_iocs: Whether the related IoCs of an indicator are
                imported.
            min_verdict: Lowest Flashpoint verdict kept. No indicator is
                skipped for its verdict when it is `None`.
            keep_no_verdict: Whether indicators without a verdict are kept when
                `min_verdict` is set.
            max_age: Skip indicators last seen longer ago than this duration.
                No indicator is skipped for its age when it is `None`.
            require_attribution: Whether to skip indicators not attributed to
                an actor or a malware.
        """
        self.helper = helper
        self.import_extracted_config_domains_urls = import_extracted_config_domains_urls
        self.import_attack_patterns = import_attack_patterns
        self.indicator_filter = IndicatorFilter(
            exclude_types=exclude_types or [],
            min_verdict=min_verdict,
            keep_no_verdict=keep_no_verdict,
            max_age=max_age,
            require_attribution=require_attribution,
        )
        self._skipped_indicators: Counter[str] = Counter()
        self.import_related_iocs = import_related_iocs
        self.author = self._create_author()
        tlp_level_mapping = {
            "TLP:CLEAR": TLPLevel.CLEAR,
            "TLP:GREEN": TLPLevel.GREEN,
            "TLP:AMBER": TLPLevel.AMBER,
            "TLP:AMBER+STRICT": TLPLevel.AMBER_STRICT,
            "TLP:RED": TLPLevel.RED,
        }
        self.marking = TLPMarking(level=tlp_level_mapping[tlp_definition])

    def _create_author(self) -> OrganizationAuthor:
        """Build the Flashpoint author object.

        Returns:
            OrganizationAuthor: Author used on generated STIX objects.
        """
        return OrganizationAuthor(
            name="Flashpoint",
            description=(
                "Flashpoint is a data and intelligence company that empowers "
                "customers to take rapid, decisive action to stop threats and reduce risk."
            ),
        )

    @staticmethod
    def _parse_datetime(value: str | None) -> datetime | None:
        """Parse ISO datetime string to a datetime object.

        Args:
            value: Datetime string, potentially ending with `Z`.

        Returns:
            datetime | None: Parsed datetime or `None` when invalid.
        """
        if not value:
            return None
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None

    @staticmethod
    def _extract_ioc_type(indicator: dict) -> str | None:
        """Extract IoC type from indicator payload.

        Args:
            indicator: Indicator payload dictionary.

        Returns:
            str | None: IoC type from `type` field.
        """
        return indicator.get("type") or None

    @staticmethod
    def _extract_ioc_value(indicator: dict, ioc_type: str) -> str | None:
        """Extract IoC value from indicator payload.

        Args:
            indicator: Indicator payload dictionary.
            ioc_type: Previously resolved IoC type.

        Returns:
            str | None: IoC value from `value`, or hash fallback for file indicators.
        """
        raw_value = indicator.get("value")
        if raw_value:
            return raw_value

        if ioc_type.lower() == "file":
            hashes = indicator.get("hashes")
            if hashes:
                for algo in ["sha256", "sha1", "md5"]:
                    hash_value = hashes.get(algo)
                    if hash_value:
                        return hash_value

        return None

    @staticmethod
    def _extract_file_ioc(indicator: dict) -> tuple[str, str] | None:
        """Resolve file IoC STIX path and value.

        Args:
            indicator: Indicator payload dictionary.

        Returns:
            tuple[str, str] | None: `(stix_path, ioc_value)` for file indicators,
            or `None` if no usable value is found.
        """
        hashes = indicator.get("hashes")
        if hashes:
            for algo, stix_path in [
                ("sha256", "hashes.SHA-256"),
                ("sha1", "hashes.SHA-1"),
                ("md5", "hashes.MD5"),
            ]:
                hash_value = hashes.get(algo)
                if hash_value:
                    return stix_path, hash_value

        raw_ioc_value = indicator.get("value")
        if raw_ioc_value:
            normalized_value = raw_ioc_value.strip()
            lowered_value = normalized_value.lower()

            if lowered_value.startswith("md5:"):
                return "hashes.MD5", normalized_value.split(":", maxsplit=1)[1].strip()
            if lowered_value.startswith("sha1:"):
                return (
                    "hashes.SHA-1",
                    normalized_value.split(":", maxsplit=1)[1].strip(),
                )
            if lowered_value.startswith("sha256:"):
                return (
                    "hashes.SHA-256",
                    normalized_value.split(":", maxsplit=1)[1].strip(),
                )

            if re.fullmatch(r"[A-Fa-f0-9]{32}", normalized_value):
                return "hashes.MD5", normalized_value
            if re.fullmatch(r"[A-Fa-f0-9]{40}", normalized_value):
                return "hashes.SHA-1", normalized_value
            if re.fullmatch(r"[A-Fa-f0-9]{64}", normalized_value):
                return "hashes.SHA-256", normalized_value

            return "name", normalized_value

        return None

    @staticmethod
    def _resolve_score(indicator: dict) -> int:
        """Resolve OpenCTI score from indicator payload.

        Args:
            indicator: Indicator payload dictionary.

        Returns:
            int: Score in range 0-100.
        """
        verdict = resolve_verdict(indicator)
        if verdict is None:
            return 50
        return verdict.score

    @staticmethod
    def _normalize_labels(raw_tags: list | None) -> list[str]:
        """Normalize and deduplicate indicator labels.

        Args:
            raw_tags: Raw tags payload.

        Returns:
            list[str]: Deduplicated string labels.
        """
        if not raw_tags:
            return []

        return list(set(raw_tags))

    @staticmethod
    def _resolve_observable_definition(ioc_type: str) -> tuple[str, str, str] | None:
        """Map IoC type to STIX type/path and OpenCTI observable type.

        Args:
            ioc_type: Input IoC type.

        Returns:
            tuple[str, str, str] | None: `(stix_type, stix_path,
            opencti_main_observable_type)` mapping.
        """
        mapping = {
            "ipv4": ("ipv4-addr", "value", "IPv4-Addr"),
            "ipv4-addr": ("ipv4-addr", "value", "IPv4-Addr"),
            "ipv6": ("ipv6-addr", "value", "IPv6-Addr"),
            "ipv6-addr": ("ipv6-addr", "value", "IPv6-Addr"),
            "domain": ("domain-name", "value", "Domain-Name"),
            "domain-name": ("domain-name", "value", "Domain-Name"),
            "hostname": ("domain-name", "value", "Domain-Name"),
            "url": ("url", "value", "Url"),
            "email": ("email-addr", "value", "Email-Addr"),
            "email-addr": ("email-addr", "value", "Email-Addr"),
            "md5": ("file", "hashes.MD5", "StixFile"),
            "sha1": ("file", "hashes.SHA-1", "StixFile"),
            "sha256": ("file", "hashes.SHA-256", "StixFile"),
            "file": ("file", "name", "StixFile"),
            "file-md5": ("file", "hashes.MD5", "StixFile"),
            "file-sha1": ("file", "hashes.SHA-1", "StixFile"),
            "file-sha256": ("file", "hashes.SHA-256", "StixFile"),
            "file-name": ("file", "name", "StixFile"),
            "asn": ("autonomous-system", "number", "Autonomous-System"),
            "autonomous-system": ("autonomous-system", "number", "Autonomous-System"),
            "text": ("text", "value", "Text"),
        }
        return mapping.get(ioc_type.lower())

    @staticmethod
    def _build_pattern(stix_type: str, stix_path: str, ioc_value: str) -> str | None:
        """Build a STIX pattern for a given observable value.

        Args:
            stix_type: STIX cyber observable type.
            stix_path: STIX object path.
            ioc_value: IoC value.

        Returns:
            str | None: STIX pattern string or `None` if value is invalid.
        """
        object_path = stix_path.split(".")
        value: str | int = ioc_value

        if stix_type == "text":
            escaped = ioc_value.replace("\\", "\\\\").replace("'", "\\'")
            return f"[text:value = '{escaped}']"

        if stix_type == "autonomous-system" and stix_path == "number":
            value = ioc_value.replace("AS", "")
            if value.isdigit():
                value = int(value)
            else:
                return None

        object_path_expr = stix2.ObjectPath(stix_type, object_path)
        return str(
            stix2.ObservationExpression(
                stix2.EqualityComparisonExpression(object_path_expr, value)
            )
        )

    def _create_observable(
        self,
        stix_type: str,
        stix_path: str,
        ioc_value: str,
        labels: list[str],
        score: int,
    ):
        """Create observable object matching the resolved STIX type/path.

        Args:
            stix_type: STIX observable type.
            stix_path: STIX path used in indicator pattern.
            ioc_value: Observable value.
            labels: Labels to attach to observables when supported.
            score: OpenCTI score.

        Returns:
            Any | None: SDK observable object, else `None`.
        """
        common_properties: dict = {
            "labels": labels,
            "author": self.author,
            "markings": [self.marking],
            "score": score,
        }

        if stix_type == "ipv4-addr":
            return IPV4Address(
                value=ioc_value,
                **common_properties,
            )
        if stix_type == "ipv6-addr":
            return IPV6Address(
                value=ioc_value,
                **common_properties,
            )
        if stix_type == "domain-name":
            if not is_domain(ioc_value):
                return None
            return DomainName(
                value=ioc_value,
                **common_properties,
            )
        if stix_type == "url":
            return URL(
                value=ioc_value,
                **common_properties,
            )
        if stix_type == "email-addr":
            return EmailAddress(
                value=ioc_value,
                **common_properties,
            )
        if stix_type == "autonomous-system":
            number = ioc_value.replace("AS", "")
            if number.isdigit():
                return AutonomousSystem(
                    number=int(number),
                    **common_properties,
                )
            return None
        if stix_type == "file":
            if stix_path == "name":
                return File(
                    name=ioc_value,
                    **common_properties,
                )
            if stix_path.startswith("hashes."):
                algorithm = stix_path.split(".")[1]
                hash_mapping = {
                    "MD5": HashAlgorithm.MD5,
                    "SHA-1": HashAlgorithm.SHA1,
                    "SHA-256": HashAlgorithm.SHA256,
                }
                hash_algorithm = hash_mapping.get(algorithm)
                if hash_algorithm is None:
                    return None
                return File(hashes={hash_algorithm: ioc_value}, **common_properties)
        if stix_type == "text":
            return Text(
                value=ioc_value,
                **common_properties,
            )

        return None

    @staticmethod
    def _normalize_attack_pattern_id(value: str | None) -> str | None:
        """Normalize a MITRE ATT&CK external ID.

        Args:
            value: Raw external ID value.

        Returns:
            str | None: Normalized technique ID (e.g. `T1059.001`) or `None`.
        """
        if not value:
            return None

        normalized_value = value.strip().upper()
        if not normalized_value:
            return None

        match = re.search(r"T\d{4}(?:\.\d{3})?", normalized_value)
        if match is None:
            return None

        return match.group(0)

    @staticmethod
    def _strip_html(value: str) -> str:
        """Remove HTML tags and decode entities from a string."""
        return html.unescape(re.sub(r"<[^>]+>", "", value)).strip()

    @staticmethod
    def _normalize_kill_chain_phase_name(value: str | None) -> str | None:
        """Normalize a tactic string into a kill-chain phase name."""
        if not value:
            return None

        normalized_value = value.strip().lower()
        if not normalized_value:
            return None

        normalized_value = re.sub(r"[^a-z0-9]+", "-", normalized_value)
        normalized_value = re.sub(r"-+", "-", normalized_value).strip("-")
        return normalized_value or None

    @classmethod
    def _extract_attack_patterns(cls, indicator: dict) -> list[dict]:
        """Extract and normalize MITRE ATT&CK attack patterns from indicator."""
        mitre_attack_ids = indicator.get("mitre_attack_ids")
        if not mitre_attack_ids:
            return []

        attack_patterns = []
        seen_entries: set[tuple[str, str]] = set()

        for entry in mitre_attack_ids:
            mitre_id = None
            name = None
            description = None
            tactic = None
            tactics = []

            for attack_id_key in [
                "id",
                "mitre_id",
                "attack_id",
                "technique_id",
                "external_id",
            ]:
                mitre_id = cls._normalize_attack_pattern_id(entry.get(attack_id_key))
                if mitre_id is not None:
                    break

            for name_key in ["name", "technique", "technique_name", "title"]:
                raw_name = entry.get(name_key)
                if raw_name and raw_name.strip():
                    name = raw_name.strip()
                    break

            raw_description = entry.get("description")
            if raw_description and raw_description.strip():
                description = raw_description.strip()

            raw_tactic = entry.get("tactic")
            if raw_tactic and raw_tactic.strip():
                tactic = raw_tactic.strip()

            raw_tactics = entry.get("tactics")
            if raw_tactics:
                for raw_t in raw_tactics:
                    if raw_t and raw_t.strip():
                        tactics.append(raw_t.strip())

            if mitre_id is None and (name is None or not name.strip()):
                continue

            attack_pattern_name = name or mitre_id

            dedupe_key = (mitre_id or "", attack_pattern_name)
            if dedupe_key in seen_entries:
                continue
            seen_entries.add(dedupe_key)

            attack_patterns.append(
                {
                    "mitre_id": mitre_id,
                    "name": attack_pattern_name,
                    "description": description,
                    "tactic": tactic,
                    "tactics": tactics,
                }
            )

        return attack_patterns

    def _build_attack_pattern_objects(
        self,
        indicator: dict,
        owners: list[Malware] | list[IntrusionSet],
    ) -> list:
        """Create attack patterns and `uses` relationships from their owners.

        Flashpoint fills `mitre_attack_ids` with the technique profile of the
        malware family or actor of the indicator, identical for every indicator
        of that family or actor. The techniques describe the family or actor,
        so they are linked to it and never to the indicator. They are dropped
        when the indicator has no family or actor to carry them.

        Args:
            indicator: Raw Flashpoint indicator payload.
            owners: Malware families, or intrusion sets when the indicator has
                no malware family, that use the techniques.

        Returns:
            list: Attack patterns and `uses` relationships.
        """
        if not self.import_attack_patterns or not owners:
            return []

        octi_objects = []

        for attack_pattern_data in self._extract_attack_patterns(indicator):
            kill_chain_phases = None
            tactics = attack_pattern_data.get("tactics") or []
            if not tactics:
                single_tactic = attack_pattern_data.get("tactic")
                if single_tactic:
                    tactics = [single_tactic]

            if tactics:
                kill_chain_phases = []
                for tactic_name in tactics:
                    phase_name = self._normalize_kill_chain_phase_name(tactic_name)
                    if phase_name is not None:
                        kill_chain_phases.append(
                            KillChainPhase(
                                chain_name="mitre-attack", phase_name=phase_name
                            )
                        )
                if not kill_chain_phases:
                    kill_chain_phases = None

            # No labels on purpose: the ID only depends on the MITRE ID, so this
            # technique is merged with the one created by other sources.
            # OpenCTI never removes labels, so any label set here would stay
            # on that shared object for every source.
            attack_pattern = AttackPattern(
                name=attack_pattern_data["name"],
                description=attack_pattern_data.get("description"),
                mitre_id=attack_pattern_data.get("mitre_id"),
                kill_chain_phases=kill_chain_phases,
                author=self.author,
                markings=[self.marking],
            )
            octi_objects.append(attack_pattern)

            octi_objects.extend(
                Relationship(
                    type=RelationshipType.USES,
                    source=owner,
                    target=attack_pattern,
                    author=self.author,
                    markings=[self.marking],
                )
                for owner in owners
            )

        return octi_objects

    @staticmethod
    def _extract_sightings(indicator: dict) -> list[dict]:
        """Extract normalized sightings from indicator payload."""
        extracted_sightings = list(indicator.get("sightings", []))
        seen_keys: set[tuple[str, str, str]] = set()

        latest_sighting = indicator.get("latest_sighting")
        if latest_sighting:
            extracted_sightings.append(latest_sighting)

        normalized_sightings = []
        for sighting in extracted_sightings:
            source = sighting.get("source")
            sighted_at = sighting.get("sighted_at")
            sighting_id = sighting.get("id")

            if not source or not source.strip():
                continue
            if not sighted_at or not sighted_at.strip():
                continue

            dedupe_key = (
                str(sighting_id or ""),
                source.strip(),
                sighted_at.strip(),
            )
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            normalized_sightings.append(sighting)

        return normalized_sightings

    @staticmethod
    def _collect_sighting_tags(indicator: dict) -> list[str]:
        """Collect all tags from sightings and latest_sighting.

        Null tag lists and tags that are not strings are skipped.
        """
        sightings = list(indicator.get("sightings") or [])
        latest_sighting = indicator.get("latest_sighting")
        if latest_sighting:
            sightings.append(latest_sighting)

        return [
            tag
            for sighting in sightings
            for tag in (sighting.get("tags") or [])
            if isinstance(tag, str)
        ]

    @staticmethod
    def _extract_entities_from_tags(indicator: dict) -> tuple[list[str], list[str]]:
        """Extract actor and malware names from sighting tags.

        Returns:
            tuple: (actor_names, malware_names) deduplicated lists.
        """
        actor_names: set[str] = set()
        malware_names: set[str] = set()

        for tag in IndicatorConverterToStix._collect_sighting_tags(indicator):
            if tag.startswith("actor:"):
                name = tag[len("actor:") :].strip()
                if name:
                    actor_names.add(name)
            elif tag.startswith("malware:"):
                name = tag[len("malware:") :].strip()
                if name:
                    malware_names.add(name)

        return actor_names, malware_names

    @classmethod
    def _collect_label_tags(cls, indicator: dict) -> list[str]:
        """Collect the sighting tags sent as labels (the `type:` ones only).

        The other tags are mostly parameters extracted from one sample
        (`port:`, `mutex:`, `aes_key:`, `certificate:`, ...), which would
        create an unbounded number of labels. The whitespace around the tag
        and its value is removed, so that `type: trojan` and `type:trojan`
        give the same label.
        """
        labels: list[str] = []
        for tag in cls._collect_sighting_tags(indicator):
            stripped_tag = tag.strip()
            if not stripped_tag.startswith("type:"):
                continue
            value = stripped_tag[len("type:") :].strip()
            if value:
                labels.append(f"type:{value}")
        return labels

    @classmethod
    def _resolve_malware_description(cls, indicator: dict) -> str | None:
        """Return the malware description without HTML, if any.

        Flashpoint sends the literal placeholder "N/A" when it has no
        description. It is treated as no description, so that it never
        overwrites the description of a Malware that already exists in the
        platform (the Malware id only depends on its name).
        """
        raw_description = indicator.get("malware_description")
        if not raw_description or not raw_description.strip():
            return None
        description = cls._strip_html(raw_description)
        if not description or description.upper() in MISSING_DESCRIPTION_VALUES:
            return None
        return description

    def _build_tag_entities(
        self, indicator: dict
    ) -> tuple[list[IntrusionSet], list[Malware]]:
        """Create IntrusionSet / Malware entities from sighting tags."""
        actor_names, malware_names = self._extract_entities_from_tags(indicator)
        malware_description = self._resolve_malware_description(indicator)

        intrusion_sets = [
            IntrusionSet(
                name=name,
                author=self.author,
                markings=[self.marking],
            )
            for name in sorted(actor_names)
        ]
        malwares = [
            Malware(
                name=name,
                is_family=True,
                description=malware_description,
                author=self.author,
                markings=[self.marking],
            )
            for name in sorted(malware_names)
        ]
        return intrusion_sets, malwares

    def _build_tag_entities_objects(
        self,
        octi_indicator: Indicator,
        tag_entities: list[IntrusionSet | Malware],
    ) -> list:
        """Add tag entities and their indicates relationships from the indicator."""
        octi_objects = []
        for entity in tag_entities:
            octi_objects.append(entity)
            octi_objects.append(
                Relationship(
                    type=RelationshipType.INDICATES,
                    source=octi_indicator,
                    target=entity,
                    author=self.author,
                    markings=[self.marking],
                )
            )
        return octi_objects

    def _build_sighting_objects(
        self, indicator: dict, octi_indicator: Indicator
    ) -> list:
        """Create source identities and STIX sightings for indicator payload."""
        octi_objects = []

        for raw_sighting in self._extract_sightings(indicator):
            source = raw_sighting["source"]
            sighted_at = self._parse_datetime(raw_sighting["sighted_at"])
            if sighted_at is None:
                continue

            organization = Organization(
                name=source,
                author=self.author,
                markings=[self.marking],
            )
            octi_objects.append(organization)

            sighting_description = raw_sighting.get("description") or None

            sighting = Sighting(
                sighting_of=octi_indicator,
                where_sighted=[organization],
                first_seen=sighted_at,
                last_seen=sighted_at,
                count=1,
                description=sighting_description,
                author=self.author,
                markings=[self.marking],
            )
            octi_objects.append(sighting)

        return octi_objects

    @staticmethod
    def _extract_ignite_url(indicator: dict) -> str | None:
        """Extract the Flashpoint Ignite URL from platform_urls."""
        platform_urls = indicator.get("platform_urls")
        if not platform_urls:
            return None
        ignite = platform_urls.get("ignite")
        return ignite.strip() if ignite else None

    @staticmethod
    def _extract_related_iocs(indicator: dict) -> list[dict]:
        """Extract related IoCs from all sightings.

        Returns:
            list[dict]: Deduplicated related IoC entries with type and value.
        """
        all_related: list[dict] = []
        seen: set[tuple[str, str]] = set()

        sources = list(indicator.get("sightings", []))
        latest = indicator.get("latest_sighting")
        if latest:
            sources.append(latest)

        for sighting in sources:
            for related_ioc in sighting.get("related_iocs", []):
                ioc_type = related_ioc.get("type")
                ioc_value = related_ioc.get("value")
                if (
                    not ioc_type
                    or not ioc_type.strip()
                    or not ioc_value
                    or not ioc_value.strip()
                ):
                    continue
                key = (ioc_type.strip().lower(), ioc_value.strip())
                if key in seen:
                    continue
                seen.add(key)
                all_related.append(
                    {"type": ioc_type.strip(), "value": ioc_value.strip()}
                )

        return all_related

    def _build_related_iocs_objects(
        self, indicator: dict, octi_indicator: Indicator
    ) -> list:
        """Create indicators, observables and relationships for related_iocs."""
        skip_related_iocs = not self.import_related_iocs
        if skip_related_iocs:
            return []

        octi_objects = []
        parent_value = indicator.get("value")

        for related_ioc in self._extract_related_iocs(indicator):
            ioc_type = related_ioc["type"]
            ioc_value = related_ioc["value"]

            if ioc_value == parent_value:
                continue

            if self.indicator_filter.is_excluded_type(ioc_type):
                continue

            obs_def = self._resolve_observable_definition(ioc_type)
            if obs_def is None:
                continue
            stix_type, stix_path, opencti_type = obs_def

            pattern = self._build_pattern(stix_type, stix_path, ioc_value)
            if pattern is None:
                continue

            related_indicator = Indicator(
                name=ioc_value,
                pattern_type="stix",
                pattern=pattern,
                valid_from=octi_indicator.valid_from,
                author=self.author,
                markings=[self.marking],
                main_observable_type=opencti_type,
            )
            octi_objects.append(related_indicator)

            observable = self._create_observable(
                stix_type=stix_type,
                stix_path=stix_path,
                ioc_value=ioc_value,
                labels=[],
                score=50,
            )
            if observable is not None:
                octi_objects.append(observable)
                octi_objects.append(
                    Relationship(
                        type=RelationshipType.BASED_ON,
                        source=related_indicator,
                        target=observable,
                        author=self.author,
                        markings=[self.marking],
                    )
                )

            octi_objects.append(
                Relationship(
                    type=RelationshipType.RELATED_TO,
                    source=octi_indicator,
                    target=related_indicator,
                    author=self.author,
                    markings=[self.marking],
                )
            )

        return octi_objects

    def _build_external_references(self, indicator: dict) -> list[ExternalReference]:
        """Build external references from indicator payload."""
        external_references = []

        ignite_url = self._extract_ignite_url(indicator)
        if ignite_url:
            external_references.append(
                ExternalReference(
                    source_name="Flashpoint Ignite",
                    url=ignite_url,
                )
            )

        return external_references

    def _build_enrichment_objects(
        self, indicator: dict, octi_indicator: Indicator
    ) -> list:
        """Build tag entities, attack patterns, sightings and related IoCs."""
        intrusion_sets, malwares = self._build_tag_entities(indicator)

        octi_objects = []
        octi_objects.extend(
            self._build_tag_entities_objects(
                octi_indicator=octi_indicator,
                tag_entities=[*intrusion_sets, *malwares],
            )
        )
        # With several families or actors, the payload does not say which one
        # the techniques belong to (they are the profile of only one of them),
        # so they are only attached when the owner is unambiguous.
        owners = malwares or intrusion_sets
        octi_objects.extend(
            self._build_attack_pattern_objects(
                indicator=indicator,
                owners=owners if len(owners) == 1 else [],
            )
        )
        # Sightings are disabled: the sighting sources from Flashpoint
        # (e.g. "flashpoint_extraction") are not real organizations.
        # Uncomment to enable later if needed.
        # octi_objects.extend(
        #     self._build_sighting_objects(
        #         indicator=indicator,
        #         octi_indicator=octi_indicator,
        #     )
        # )
        octi_objects.extend(
            self._build_related_iocs_objects(
                indicator=indicator,
                octi_indicator=octi_indicator,
            )
        )
        return octi_objects

    def _create_network_observable(
        self, kind: NetworkKind, value: str, labels: list[str]
    ) -> DomainName | IPV4Address | IPV6Address | URL:
        """Create a network observable without score to not override feed scores."""
        common_properties: dict = {
            "labels": labels,
            "author": self.author,
            "markings": [self.marking],
        }
        if kind == "ipv4":
            return IPV4Address(value=value, **common_properties)
        if kind == "ipv6":
            return IPV6Address(value=value, **common_properties)
        if kind == "url":
            return URL(value=value, **common_properties)

        return DomainName(value=value, **common_properties)

    @staticmethod
    def _build_config_note_content(indicator_id: str | None, parameters: dict) -> str:
        """Render config parameters as a markdown list.

        The Flashpoint indicator id leads the content so two distinct configs
        sharing the same parameters do not collapse into a single note. Only
        stable values go in the content: it feeds the note id.
        """
        lines = (
            [f"- **Flashpoint indicator**: `{indicator_id}`"] if indicator_id else []
        )
        lines.extend(f"- **{key}**: `{value}`" for key, value in parameters.items())
        return "\n".join(lines)

    def _convert_extracted_config(self, indicator: dict) -> list:
        """Convert an `extracted_config` indicator into malware, observables and a note.

        The JSON blob is not a usable detection pattern, so no Indicator is created.
        Network endpoints become observables linked to the malware families found
        in the sighting tags, other parameters are kept in a note.

        Args:
            indicator: Raw `extracted_config` indicator payload.

        Returns:
            list: Generated objects, the note first. Empty when the config is
            unparsable or yields nothing to attach to.
        """
        config = parse_extracted_config(indicator.get("value"))
        if config is None:
            self.helper.connector_logger.warning(
                "Skipping extracted_config with invalid JSON value",
                {"indicator_id": indicator.get("id")},
            )
            return []

        _, malware_names = self._extract_entities_from_tags(indicator)
        malware_description = self._resolve_malware_description(indicator)
        malwares = [
            Malware(
                name=name,
                is_family=True,
                description=malware_description,
                author=self.author,
                markings=[self.marking],
            )
            for name in sorted(malware_names)
        ]

        base_labels = set(self._collect_label_tags(indicator))
        observables = [
            self._create_network_observable(
                endpoint.kind,
                endpoint.value,
                sorted(base_labels | ({"dga"} if endpoint.is_dga else set())),
            )
            for endpoint in extract_network_indicators(config)
            if self.import_extracted_config_domains_urls
            or endpoint.kind not in ("domain", "url")
        ]

        attached_objects = [*malwares, *observables]
        if not attached_objects:
            return []

        relationships = [
            Relationship(
                type=RelationshipType.COMMUNICATES_WITH,
                source=malware,
                target=observable,
                author=self.author,
                markings=[self.marking],
            )
            for malware in malwares
            for observable in observables
        ]

        parameters = extract_parameters(config)
        title = ", ".join(sorted(malware_names)) or "unknown malware"
        note = Note(
            abstract=f"Extracted configuration ({title})",
            content=self._build_config_note_content(indicator.get("id"), parameters)
            or "No additional parameters.",
            note_types=[NoteType.EXTERNAL],
            objects=attached_objects,
            external_references=self._build_external_references(indicator),
            author=self.author,
            markings=[self.marking],
        )

        return [note, *attached_objects, *relationships]

    def pop_skipped_indicators(self) -> Counter[str]:
        """Return the indicators skipped by the filters since the last call.

        Returns:
            Counter[str]: Number of skipped indicators per skip reason. The
            counts start again from zero after this call.
        """
        skipped_indicators = self._skipped_indicators
        self._skipped_indicators = Counter()
        return skipped_indicators

    def convert_indicator_to_stix(self, indicator: dict) -> list:
        """Convert a Flashpoint indicator payload into STIX objects.

        Indicators skipped by the filters are counted, see
        `pop_skipped_indicators()`.

        Args:
            indicator: Raw Flashpoint indicator payload.

        Returns:
            list: Generated STIX objects. Returns an empty list when the
            indicator is skipped by the filters or cannot be converted.
        """
        skip_reason = self.indicator_filter.get_skip_reason(indicator)
        if skip_reason is not None:
            self._skipped_indicators[skip_reason] += 1
            return []

        ioc_type = self._extract_ioc_type(indicator)
        if ioc_type is None:
            return []

        if ioc_type.lower() == "extracted_config":
            return self._convert_extracted_config(indicator)

        forced_file_stix_path = None
        if ioc_type.lower() == "file":
            file_ioc = self._extract_file_ioc(indicator)
            if file_ioc is not None:
                forced_file_stix_path, ioc_value = file_ioc
            else:
                ioc_value = self._extract_ioc_value(indicator, ioc_type)
        else:
            ioc_value = self._extract_ioc_value(indicator, ioc_type)

        if ioc_value is None:
            return []

        observable_definition = self._resolve_observable_definition(ioc_type)
        if observable_definition is None:
            return []

        stix_type, stix_path, opencti_main_observable_type = observable_definition
        if stix_type == "domain-name" and not is_domain(ioc_value):
            self.helper.connector_logger.warning(
                "Skipping indicator with invalid domain value",
                {"ioc_value": ioc_value},
            )
            return []
        if stix_type == "file" and forced_file_stix_path:
            stix_path = forced_file_stix_path
        pattern = self._build_pattern(stix_type, stix_path, ioc_value)
        if pattern is None:
            return []

        created = self._parse_datetime(indicator.get("created_at"))
        modified = self._parse_datetime(indicator.get("modified_at"))
        first_seen = self._parse_datetime(indicator.get("first_seen_at"))
        last_seen = self._parse_datetime(indicator.get("last_seen_at"))
        valid_from = (
            first_seen or created or modified or last_seen or datetime.now(timezone.utc)
        )

        description = indicator.get("description") or ""
        labels = self._normalize_labels(self._collect_label_tags(indicator))
        score = self._resolve_score(indicator)

        octi_indicator = Indicator(
            name=ioc_value,
            description=description,
            pattern_type="stix",
            pattern=pattern,
            valid_from=valid_from,
            created=created,
            labels=labels,
            author=self.author,
            markings=[self.marking],
            external_references=self._build_external_references(indicator),
            main_observable_type=opencti_main_observable_type,
            score=score,
        )

        octi_objects = [octi_indicator]

        observable = self._create_observable(
            stix_type=stix_type,
            stix_path=stix_path,
            ioc_value=ioc_value,
            labels=labels,
            score=score,
        )
        if observable is not None:
            octi_objects.append(observable)
            octi_objects.append(
                Relationship(
                    type=RelationshipType.BASED_ON,
                    source=octi_indicator,
                    target=observable,
                    author=self.author,
                    markings=[self.marking],
                )
            )

        octi_objects.extend(self._build_enrichment_objects(indicator, octi_indicator))

        return octi_objects
