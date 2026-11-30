"""Import one Recorded Future risk list."""

import ipaddress
import json
from collections import Counter
from collections.abc import Generator, Iterable
from datetime import datetime

from connectors_sdk import ApiForbiddenError, BaseDataProcessor
from connectors_sdk.models import (
    URL,
    AttackPattern,
    BaseIdentifiedEntity,
    DomainName,
    File,
    Indicator,
    IPV4Address,
    IPV6Address,
    Malware,
    OrganizationAuthor,
    Relationship,
    ThreatActorGroup,
    TLPMarking,
    Vulnerability,
)
from recorded_future_client import FusionClient

from connector.settings import ConnectorSettings, RelatedEntityType, RiskList
from connector.state import ConnectorState

# Fusion files Recorded Future builds for OpenCTI, the ones the legacy
# recorded-future connector reads through /v2/fusion/files
FUSION_PATHS = {
    RiskList.IP: "/public/opencti/default_ip.csv",
    RiskList.DOMAIN: "/public/opencti/default_domain.csv",
    RiskList.URL: "/public/opencti/default_url.csv",
    RiskList.HASH: "/public/opencti/default_hash.csv",
    RiskList.VULNERABILITY: "/public/opencti/opencti_default_vulnerability_v2.csv",
}
# Risk rule criticality: (rule severity, matching risk score range)
CRITICALITIES = {
    0: ("No current evidence of risk", "0"),
    1: ("Unusual", "5-24"),
    2: ("Suspicious", "25-64"),
    3: ("Malicious", "65-89"),
    4: ("Very Malicious", "90-99"),
    5: ("Very Critical", "100"),
}
HASH_ALGORITHMS = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
# Keeps each bundle well under the ~10,000 objects a worker handles comfortably
MAX_BUNDLE_OBJECTS = 5000

Rule = dict[str, str | int]


class RiskListProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Download one risk list from Fusion v3 and import it in batched bundles."""

    def __init__(self, risk_list: RiskList) -> None:
        """Build the processor of one risk list."""
        self.risk_list = risk_list
        self.work_name = f"Recorded Future risk list {risk_list}"
        self._etag: str | None = None

    def post_init(self) -> None:
        """Build the client and the objects shared by every row."""
        config = self.settings.recorded_future_risk_lists
        self.client = FusionClient(
            config.token.get_secret_value(), user_agent="OpenCTI-RiskLists"
        )
        self.author = OrganizationAuthor(name="Recorded Future")
        self.tlp_marking = TLPMarking(level=config.tlp)

    @property
    def _etag_field(self) -> str:
        return f"{self.risk_list}_etag"

    def collect(self) -> Iterable[dict[str, str]]:
        """Return the rows of the risk list, or none when it did not change."""
        path = FUSION_PATHS[self.risk_list]
        self._etag = None
        try:
            if (
                self.risk_list == RiskList.VULNERABILITY
                and not self.client.has_vulnerability_module()
            ):
                raise ApiForbiddenError("No access to the Vulnerability module")
            self._etag = self.client.get_etag(path)
        except ApiForbiddenError:
            self.logger.warning(
                "Risk list not included in the subscription, skipping it",
                meta={"risk_list": self.risk_list},
            )
            return []
        if self._etag and self._etag == getattr(self.state, self._etag_field):
            self.logger.info(
                "Risk list unchanged since the last run, skipping it",
                meta={"risk_list": self.risk_list, "etag": self._etag},
            )
            return []
        return self.client.iter_csv_rows(path)

    def transform(
        self, rows: Iterable[dict[str, str]]
    ) -> Generator[list[BaseIdentifiedEntity], None, None]:
        """Convert rows to STIX and yield them in bundles of bounded size."""
        stats: Counter[str] = Counter()
        objects: dict[str, BaseIdentifiedEntity] = {}
        for row in rows:
            # The Fusion files contain a few blank rows
            if not row.get("Name"):
                stats["empty"] += 1
                continue
            try:
                row_objects = self._convert_row(row, stats)
            except (KeyError, TypeError, ValueError) as err:
                stats["failed"] += 1
                self.logger.warning(
                    "Skipping risk list row that could not be converted",
                    meta={
                        "risk_list": self.risk_list,
                        "name": row.get("Name"),
                        "error": str(err),
                    },
                )
                continue
            if row_objects:
                stats["imported"] += 1
            # Deduplicates the entities shared by many rows (malware, TTPs...)
            objects.update((stix_object.id, stix_object) for stix_object in row_objects)
            if len(objects) >= MAX_BUNDLE_OBJECTS:
                yield [self.author, self.tlp_marking, *objects.values()]
                objects = {}
        if objects:
            yield [self.author, self.tlp_marking, *objects.values()]
        setattr(self.state, self._etag_field, self._etag)
        self.logger.info(
            "Risk list processed", meta={"risk_list": self.risk_list, **stats}
        )

    def _convert_row(
        self, row: dict[str, str], stats: Counter[str]
    ) -> list[BaseIdentifiedEntity]:
        """Convert one row, or return no object when it is filtered out."""
        config = self.settings.recorded_future_risk_lists
        risk_score = int(row["Risk"])
        if (
            config.risk_list_threshold is not None
            and risk_score < config.risk_list_threshold
        ):
            stats["below_threshold"] += 1
            return []
        last_seen = _parse_date(row.get("LastSeen"))
        if last_seen and self.state.last_run and last_seen < self.state.last_run:
            stats["not_seen_since_last_run"] += 1
            return []

        rules = self._triggered_rules(row)
        description = self._description(rules)
        labels = (
            [str(rule["rule"]) for rule in rules] if config.riskrules_as_label else None
        )
        related = list(self._related_entities(row.get("Links")))

        if self.risk_list == RiskList.VULNERABILITY:
            vulnerability = Vulnerability(
                name=row["Name"],
                description=description,
                labels=labels,
                score=risk_score,
                created=_parse_date(row.get("FirstSeen")),
                author=self.author,
                markings=[self.tlp_marking],
            )
            return [
                vulnerability,
                *related,
                *(
                    Relationship(
                        type="targets",
                        source=entity,
                        target=vulnerability,
                        author=self.author,
                        markings=[self.tlp_marking],
                    )
                    for entity in related
                ),
            ]

        observable, pattern, observable_type = self._observable(row["Name"])
        indicator = Indicator(
            name=row["Name"],
            pattern=pattern,
            pattern_type="stix",
            main_observable_type=observable_type,
            description=description,
            labels=labels,
            score=risk_score,
            valid_from=last_seen,
            author=self.author,
            markings=[self.tlp_marking],
        )
        return [
            indicator,
            observable,
            Relationship(
                type="based-on",
                source=indicator,
                target=observable,
                author=self.author,
                markings=[self.tlp_marking],
            ),
            *related,
            *(
                Relationship(
                    type="indicates",
                    source=indicator,
                    target=entity,
                    author=self.author,
                    markings=[self.tlp_marking],
                )
                for entity in related
            ),
        ]

    def _observable(self, value: str) -> tuple[BaseIdentifiedEntity, str, str]:
        """Return the observable, the indicator pattern and the observable type."""
        match self.risk_list:
            case RiskList.IP:
                if ipaddress.ip_network(value, strict=False).version == 4:
                    return (
                        IPV4Address(
                            value=value, author=self.author, markings=[self.tlp_marking]
                        ),
                        f"[ipv4-addr:value = '{value}']",
                        "IPv4-Addr",
                    )
                return (
                    IPV6Address(
                        value=value, author=self.author, markings=[self.tlp_marking]
                    ),
                    f"[ipv6-addr:value = '{value}']",
                    "IPv6-Addr",
                )
            case RiskList.DOMAIN:
                return (
                    DomainName(
                        value=value, author=self.author, markings=[self.tlp_marking]
                    ),
                    f"[domain-name:value = '{value}']",
                    "Domain-Name",
                )
            case RiskList.URL:
                escaped = value.replace("\\", "\\\\").replace("'", "\\'")
                return (
                    URL(value=value, author=self.author, markings=[self.tlp_marking]),
                    f"[url:value = '{escaped}']",
                    "Url",
                )
            case RiskList.HASH:
                algorithm = HASH_ALGORITHMS.get(len(value))
                if algorithm is None:
                    raise ValueError(f"Unsupported hash length: {len(value)}")
                # Quotes the key as OpenCTI normalizes it, so the indicator id
                # matches the one of the legacy connector
                key = f"'{algorithm}'" if "-" in algorithm else algorithm
                return (
                    File(
                        hashes={algorithm: value},
                        author=self.author,
                        markings=[self.tlp_marking],
                    ),
                    f"[file:hashes.{key} = '{value}']",
                    "StixFile",
                )
        raise ValueError(f"No observable for risk list {self.risk_list}")

    def _triggered_rules(self, row: dict[str, str]) -> list[Rule]:
        """Return the triggered risk rules of a row."""
        if self.risk_list == RiskList.VULNERABILITY:
            evidences = json.loads(row.get("EvidenceDetails") or "[]")
            if isinstance(evidences, dict):
                evidences = evidences.get("EvidenceDetails", [])
            return [
                {
                    "rule": evidence.get("rule", ""),
                    "criticality": int(evidence.get("criticality", 0)),
                    "evidence": evidence.get("evidenceString", ""),
                    "mitigation": evidence.get("mitigationString", ""),
                }
                for evidence in evidences
            ]
        names = json.loads(row["RiskRules"])
        criticalities = json.loads(row["RuleCriticality"])
        if len(names) != len(criticalities):
            raise ValueError("RiskRules and RuleCriticality lengths differ")
        return [
            {"rule": name, "criticality": int(criticality or 0)}
            for name, criticality in zip(names, criticalities)
        ]

    def _description(self, rules: list[Rule]) -> str:
        """Return the Markdown table of the triggered risk rules."""
        if self.risk_list == RiskList.VULNERABILITY:
            header = "|Rule|Risk Rule Severity|Evidence|Mitigation|\n|--|--|--|--|"
        else:
            header = "|Rule|Risk Rule Severity|Risk Score Severity|\n|--|--|--|"
        lines = []
        for rule in rules:
            severity, score_range = CRITICALITIES.get(
                int(rule["criticality"]), ("Unknown", "Unknown")
            )
            if self.risk_list == RiskList.VULNERABILITY:
                lines.append(
                    f"|{rule['rule']}|{severity}|{rule['evidence']}|{rule['mitigation']}|"
                )
            else:
                lines.append(f"|{rule['rule']}|{severity}|{score_range}|")
        return "Triggered risk rules:\n\n" + "\n".join([header, *lines])

    def _related_entities(
        self, links_json: str | None
    ) -> Generator[BaseIdentifiedEntity, None, None]:
        """Yield the configured related entities found in the `Links` column."""
        wanted = set(self.settings.recorded_future_risk_lists.risklist_related_entities)
        links = json.loads(links_json) if links_json else None
        # The IOC files wrap the hits in {"hits": [...]}, the vulnerability file does not
        hits = links.get("hits") if isinstance(links, dict) else links
        # shortcut: first hit only, as the legacy connector; the other hits add
        # entities to ~1% of the rows, read them once RF tells what they are
        for hit in (hits or [])[:1]:
            for section in hit.get("sections", []):
                for entity_list in section.get("lists", []):
                    type_name = entity_list["type"]["name"]
                    if type_name not in wanted:
                        continue
                    for entity in entity_list["entities"]:
                        name = entity["name"]
                        match RelatedEntityType(type_name):
                            case RelatedEntityType.MALWARE:
                                yield Malware(
                                    name=name,
                                    is_family=False,
                                    author=self.author,
                                    markings=[self.tlp_marking],
                                )
                            case RelatedEntityType.THREAT_ACTOR:
                                yield ThreatActorGroup(
                                    name=name,
                                    author=self.author,
                                    markings=[self.tlp_marking],
                                )
                            case RelatedEntityType.MITRE_ATTACK_IDENTIFIER:
                                yield AttackPattern(
                                    name=name,
                                    mitre_id=name,
                                    author=self.author,
                                    markings=[self.tlp_marking],
                                )


def _parse_date(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None
