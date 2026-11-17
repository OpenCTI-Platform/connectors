"""Data models for connector-flags."""

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from connector_linter.models import ConnectorContext


@dataclass(frozen=True)
class CriterionResult:
    """What a criterion function returns for one connector."""

    passed: bool
    reason: str = ""
    hint: str | None = None


CriterionFunction = Callable[[ConnectorContext], CriterionResult]


@dataclass(frozen=True)
class Criterion:
    """One condition a connector must meet before a flag can be enabled."""

    id: str
    name: str
    func: CriterionFunction
    # A non-blocking criterion is still evaluated and reported, but a connector
    # that fails it can enable the flag. Flip it to True to make it required.
    blocking: bool = True
    # Marks a criterion that decides whether the config schema can still be
    # generated. `check --schema-generation-only` runs only these on a flag that
    # is already on, to catch a regression without the noise of the others.
    schema_generation: bool = False


@dataclass(frozen=True)
class CriterionOutcome:
    """The evaluated form of a criterion, as reported to the user."""

    id: str
    name: str
    passed: bool
    reason: str = ""
    hint: str | None = None
    blocking: bool = True


class FlagStatus(StrEnum):
    """Outcome of evaluating or applying a flag on one connector."""

    ACTIVATABLE = "activatable"
    BLOCKED = "blocked"
    ALREADY_ACTIVE = "already active"
    REGRESSED = "regressed"
    ACTIVATED = "activated"
    ROLLED_BACK = "rolled back"
    ERROR = "error"


@dataclass
class FlagReport:
    """Result of one flag on one connector.

    ``connector`` is the path as the caller gave it, so hints and annotations
    stay relative to where the tool was run. ``outcomes`` is empty when the
    criteria were not evaluated (flag already active, or an error).
    """

    connector: Path
    flag: str
    status: FlagStatus
    outcomes: list[CriterionOutcome] = field(default_factory=list)
    message: str = ""

    @property
    def failed(self) -> list[CriterionOutcome]:
        """Failed criteria that keep the flag from being enabled."""
        return [o for o in self.outcomes if not o.passed and o.blocking]

    @property
    def advisories(self) -> list[CriterionOutcome]:
        """Failed criteria that do not block: worth fixing, not required."""
        return [o for o in self.outcomes if not o.passed and not o.blocking]
