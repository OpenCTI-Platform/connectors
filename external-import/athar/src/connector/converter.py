"""Convert an Athar rule to STIX objects."""

from datetime import datetime, time, timedelta, timezone

from athar_client import Rule
from athar_client.api_client import REPOSITORY
from connector.software import SoftwareResolver
from connector.techniques import TECHNIQUE_NAMES, technique_ids
from connectors_sdk.models import (
    AttackPattern,
    ExternalReference,
    Indicator,
    Malware,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType, TLPLevel
from pycti import Indicator as PyctiIndicator
from stix2.v21 import Indicator as Stix2Indicator

PATTERN_TYPE = "athar"
SCORES = {"certain": 80, "high": 80, "medium": 60, "low": 30}
MALICIOUS_CATEGORIES = ("c2", "malware-panel")


class AtharIndicator(Indicator):
    """SDK indicator with the OpenCTI fields the synchronization needs."""

    # `indicator--<Athar rule id>`: the platform identifies an indicator by its
    # pattern, this second id lets an edited rule update the same indicator
    stix_ids: list[str]
    revoked_at: datetime | None = None

    def to_stix2_object(self) -> Stix2Indicator:
        properties = dict(super().to_stix2_object())
        properties["x_opencti_stix_ids"] = self.stix_ids
        properties["x_opencti_detection"] = False
        if self.revoked_at:
            properties["revoked"] = True
            properties["valid_until"] = self.revoked_at
        # Same ID as the SDK indicator: derived from the pattern
        properties.pop("id")
        return Stix2Indicator(
            id=PyctiIndicator.generate_id(self.pattern),
            allow_custom=True,
            **properties,
        )


class RuleConverter:
    """Build the indicator of a rule, the entities it indicates and their links."""

    def __init__(
        self,
        *,
        tlp_level: TLPLevel,
        git_ref: str,
        import_attack_patterns: bool,
        rules: dict[str, Rule],
    ) -> None:
        self.author = OrganizationAuthor(
            name="Athar",
            description="Athar service fingerprint rules, "
            f"https://github.com/{REPOSITORY}",
        )
        self.marking = TLPMarking(level=tlp_level)
        self.git_ref = git_ref
        self.import_attack_patterns = import_attack_patterns
        self.rules = rules
        self.software = SoftwareResolver(rules)

    def convert(self, rule: Rule, revoked_at: datetime | None = None) -> list:
        """Return the objects of a rule; a revoked rule gets no new link."""
        indicator = self._indicator(rule, revoked_at)
        if revoked_at:
            return [indicator]
        targets = [*self._software(rule), *self._attack_patterns(rule)]
        links = [
            self._link(RelationshipType.INDICATES, indicator, target)
            for target in targets
        ]
        family = self.rules.get(rule.family_rule_id or "")
        if family:
            links.append(
                self._link(
                    RelationshipType.DERIVED_FROM,
                    indicator,
                    Reference(id=PyctiIndicator.generate_id(family.content)),
                )
            )
        return [indicator, *targets, *links]

    def _indicator(self, rule: Rule, revoked_at: datetime | None) -> AtharIndicator:
        day = rule.released or datetime.now(timezone.utc).date()
        valid_from = datetime.combine(day, time.min, tzinfo=timezone.utc)
        if revoked_at and revoked_at <= valid_from:
            revoked_at = valid_from + timedelta(seconds=1)
        return AtharIndicator(
            name=rule.title,
            description=self._description(rule),
            pattern=rule.content,
            pattern_type=PATTERN_TYPE,
            stix_ids=[f"indicator--{rule.id}"],
            indicator_types=[
                (
                    "malicious-activity"
                    if rule.category in MALICIOUS_CATEGORIES
                    else "unknown"
                )
            ],
            valid_from=valid_from,
            # On upsert the platform keeps `revoked` while the score is unchanged
            score=0 if revoked_at else SCORES[rule.certainty],
            labels=[f"athar:{rule.category}", f"athar:{rule.status}"],
            external_references=self._references(rule),
            author=self.author,
            markings=[self.marking],
            revoked_at=revoked_at,
        )

    def _description(self, rule: Rule) -> str:
        parts = [rule.description or rule.title]
        # The rule licence asks to name the author with anything built on it
        parts.append(
            f"Athar rule by {rule.author or 'the Athar contributors'}, "
            "Detection Rule License 1.1."
        )
        if rule.false_positives:
            parts.append(
                "False positives:\n"
                + "\n".join(f"- {item}" for item in rule.false_positives)
            )
        return "\n\n".join(parts)

    def _references(self, rule: Rule) -> list[ExternalReference]:
        references = [
            ExternalReference(
                source_name="Athar",
                url=f"https://github.com/{REPOSITORY}/blob/{self.git_ref}/{rule.path}",
                external_id=rule.id,
            )
        ]
        references.extend(
            ExternalReference(source_name="Athar rule reference", url=url)
            for url in rule.references
            if url.startswith(("http://", "https://"))
        )
        return references

    def _software(self, rule: Rule) -> list[Malware]:
        name = self.software.resolve(rule)
        if not name:
            return []
        # No description nor extra field: nothing to overwrite on an existing entity
        return [
            Malware(
                name=name,
                is_family=True,
                author=self.author,
                markings=[self.marking],
            )
        ]

    def _attack_patterns(self, rule: Rule) -> list[AttackPattern]:
        if not self.import_attack_patterns:
            return []
        return [
            AttackPattern(
                name=TECHNIQUE_NAMES[technique],
                mitre_id=technique,
                author=self.author,
                markings=[self.marking],
            )
            for technique in technique_ids(rule)
            if technique in TECHNIQUE_NAMES
        ]

    def _link(self, kind: RelationshipType, source, target) -> Relationship:
        return Relationship(
            type=kind,
            source=source,
            target=target,
            author=self.author,
            markings=[self.marking],
        )
