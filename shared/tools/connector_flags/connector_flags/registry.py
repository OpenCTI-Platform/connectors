"""Flag registry for connector-flags."""

from collections.abc import Sequence
from typing import ClassVar

from connector_flags.models import Criterion
from connector_linter.models import ConnectorContext


class PostActivateError(Exception):
    """A post-activation step failed. The message is shown as is to the user."""


class FlagDefinition:
    """Base class of a flag.

    A flag declares the manifest ``key`` it controls, a ``description``, the
    ``criteria`` a connector must meet, and optionally a ``post_activate``
    hook that runs right after the key is written::

        @FlagRegistry.register
        class MyFlag(FlagDefinition):
            key = "my_flag"
            description = "What enabling it means."
            criteria = (Criterion("C1", "name", my_criterion),)

            def post_activate(self, ctx: ConnectorContext) -> bool:
                ...  # False (or an exception) makes the tool undo its write

    Subclasses are registered once and used as singletons.
    """

    key: ClassVar[str]
    description: ClassVar[str]
    criteria: ClassVar[Sequence[Criterion]]

    def post_activate(self, ctx: ConnectorContext) -> bool:
        """Run after the flag was written. Return False to undo the write."""
        return True

    @property
    def has_post_activate(self) -> bool:
        return type(self).post_activate is not FlagDefinition.post_activate


class FlagRegistry:
    """Global registry of flag definitions, keyed by manifest key."""

    _flags: ClassVar[dict[str, FlagDefinition]] = {}

    @classmethod
    def register(cls, definition: type[FlagDefinition]) -> type[FlagDefinition]:
        """Class decorator: validate and register a flag definition."""
        key = getattr(definition, "key", None)
        if not key:
            raise ValueError(f"{definition.__qualname__} must define a flag key")
        criteria = getattr(definition, "criteria", ())
        if not criteria:
            raise ValueError(f"Flag '{key}' must declare at least one criterion")
        ids = [criterion.id for criterion in criteria]
        for criterion_id in ids:
            if ids.count(criterion_id) > 1:
                raise ValueError(
                    f"Flag '{key}' has a duplicate criterion id: {criterion_id}"
                )

        existing = cls._flags.get(key)
        if existing is not None and not _same_class(type(existing), definition):
            raise ValueError(
                f"Flag '{key}' is already registered by {type(existing).__qualname__}"
            )
        cls._flags[key] = definition()
        return definition

    @classmethod
    def get_all(cls) -> dict[str, FlagDefinition]:
        return dict(sorted(cls._flags.items()))

    @classmethod
    def get(cls, key: str) -> FlagDefinition:
        try:
            return cls._flags[key]
        except KeyError:
            raise KeyError(f"Unknown flag '{key}'") from None


def _same_class(a: type, b: type) -> bool:
    """True for the same class defined twice, as on a module reload."""
    return (a.__module__, a.__qualname__) == (b.__module__, b.__qualname__)
