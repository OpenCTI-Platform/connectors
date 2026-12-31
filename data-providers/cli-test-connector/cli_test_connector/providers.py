"""Find the data providers installed in the environment, by their entry point name."""

from collections.abc import Iterable
from importlib.metadata import EntryPoint, entry_points
from typing import Any

from shared.stix_data_provider import StixDataProvider

ENTRY_POINT_GROUP = "stix_data_providers"

ProviderClass = type[StixDataProvider[Any, Any, Any]]


class UnknownProviderError(LookupError):
    """No installed entry point has the requested name."""

    def __init__(self, name: str, installed: list[str]) -> None:
        listed = ", ".join(installed) if installed else "none"
        super().__init__(
            f"No provider named {name!r} is installed in the environment of the tool "
            f"(installed: {listed}). A provider must be installed in the environment of "
            "the tool, for example with: uv run --no-project --with-editable "
            "data-providers/cli-test-connector --with-editable <provider dir> cli-test-connector"
        )
        self.name = name
        self.installed = installed


def installed_entry_points() -> list[EntryPoint]:
    """The entry points of the group, as installed in the current environment."""
    return list(entry_points(group=ENTRY_POINT_GROUP))


def installed_provider_names(found: Iterable[EntryPoint]) -> list[str]:
    return sorted(entry_point.name for entry_point in found)


def find_provider_class(name: str, found: Iterable[EntryPoint]) -> ProviderClass:
    """Load the class of the entry point named ``name``; the others are not loaded."""
    entries = list(found)
    for entry_point in entries:
        if entry_point.name == name:
            provider_class: ProviderClass = entry_point.load()
            return provider_class
    raise UnknownProviderError(name, installed_provider_names(entries))
