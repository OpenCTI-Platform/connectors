"""Athar rules as read from a repository archive."""

import io
import tarfile
from dataclasses import dataclass, field
from datetime import date
from uuid import UUID

import yaml

# A rule is a few kilobytes: anything far bigger is not one
MAX_RULE_SIZE = 256 * 1024
INACTIVE_STATUSES = ("deprecated", "unsupported")
CONFIDENCES = ("low", "medium", "high", "certain")


@dataclass(frozen=True)
class Rule:
    """One Athar rule: its file, unchanged, and the fields the connector reads."""

    id: str
    path: str
    content: str
    title: str
    category: str
    certainty: str
    status: str
    description: str | None = None
    author: str | None = None
    released: date | None = None
    product: str | None = None
    family: str | None = None
    family_rule_id: str | None = None
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    false_positives: tuple[str, ...] = ()

    @property
    def is_active(self) -> bool:
        return self.status not in INACTIVE_STATUSES


@dataclass
class RuleSet:
    """The rules of one commit, by rule id, and the files that could not be read."""

    rules: dict[str, Rule] = field(default_factory=dict)
    invalid: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_tarball(cls, content: bytes) -> "RuleSet":
        """Read `rules/**/*.yml` of a repository archive, without writing to disk."""
        rule_set = cls()
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            for member in archive:
                # Members are prefixed by the folder of the archive
                path = member.name.partition("/")[2]
                if not (
                    member.isfile()
                    and path.startswith("rules/")
                    and path.endswith(".yml")
                ):
                    continue
                rule_set.add(path, member.size, archive.extractfile(member))
        return rule_set

    def add(self, path: str, size: int, handle) -> None:
        try:
            if size > MAX_RULE_SIZE:
                raise ValueError("file is too large to be a rule")
            rule = parse_rule(path, handle.read().decode("utf-8"))
            if rule.id in self.rules:
                raise ValueError(f"duplicate of {self.rules[rule.id].path}")
        except (ValueError, yaml.YAMLError) as err:
            self.invalid[path] = str(err)
        else:
            self.rules[rule.id] = rule


def _text_list(value) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(item) for item in value if item)


def _optional_text(value) -> str | None:
    return str(value).strip() or None if value is not None else None


def parse_rule(path: str, content: str) -> Rule:
    """Parse one rule file and check the fields the specification requires.

    Raises:
        ValueError: If a required field is missing or malformed.
        yaml.YAMLError: If the file is not YAML.
    """
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        raise ValueError("not a YAML mapping")
    for key in ("title", "id", "target", "detection", "identifies", "confidence"):
        if not data.get(key):
            raise ValueError(f"missing required field '{key}'")
    identifies = data["identifies"]
    detection = data["detection"]
    if not isinstance(identifies, dict) or not identifies.get("category"):
        raise ValueError("missing required field 'identifies.category'")
    if not isinstance(detection, dict) or not detection.get("condition"):
        raise ValueError("missing required field 'detection.condition'")
    if data["confidence"] not in CONFIDENCES:
        raise ValueError(f"unknown confidence '{data['confidence']}'")

    family_rule_id = next(
        (
            str(related.get("id"))
            for related in data.get("related") or []
            if isinstance(related, dict) and related.get("type") == "variant-of"
        ),
        None,
    )
    rule_date = data.get("date")
    return Rule(
        id=str(UUID(str(data["id"]))),
        path=path,
        content=content,
        title=str(data["title"]),
        category=str(identifies["category"]),
        certainty=data["confidence"],
        status=str(data.get("status") or "experimental"),
        description=_optional_text(data.get("description")),
        author=_optional_text(data.get("author")),
        released=rule_date if isinstance(rule_date, date) else None,
        product=_optional_text(identifies.get("product")),
        family=_optional_text(identifies.get("family")),
        family_rule_id=family_rule_id,
        tags=_text_list(data.get("tags")),
        references=_text_list(data.get("references")),
        false_positives=_text_list(data.get("falsepositives")),
    )
