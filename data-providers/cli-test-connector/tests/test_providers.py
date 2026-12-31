from importlib.metadata import EntryPoint

import pytest

from cli_test_connector.providers import (
    UnknownProviderError,
    find_provider_class,
    installed_provider_names,
)
from tests.fakes import FakeProvider

FAKE = EntryPoint(
    name="fake-provider", value="tests.fakes:FakeProvider", group="stix_data_providers"
)
OTHER = EntryPoint(
    name="another-provider", value="tests.fakes:FakeProvider", group="stix_data_providers"
)


def test_finds_the_class_of_the_named_entry_point() -> None:
    assert find_provider_class("fake-provider", [OTHER, FAKE]) is FakeProvider


def test_unknown_name_lists_the_installed_names() -> None:
    with pytest.raises(UnknownProviderError) as error:
        find_provider_class("missing", [FAKE, OTHER])

    message = str(error.value)
    assert "missing" in message
    assert "another-provider, fake-provider" in message
    assert "must be installed in the environment of the tool" in message
    assert "uv run --no-project --with-editable data-providers/cli-test-connector" in message
    assert error.value.installed == ["another-provider", "fake-provider"]


def test_unknown_name_with_no_provider_installed() -> None:
    with pytest.raises(UnknownProviderError, match="installed: none"):
        find_provider_class("fake-provider", [])


def test_entry_points_of_other_names_are_not_loaded() -> None:
    broken = EntryPoint(
        name="broken", value="no_such_module:Nothing", group="stix_data_providers"
    )

    assert find_provider_class("fake-provider", [broken, FAKE]) is FakeProvider


def test_installed_names_are_sorted() -> None:
    assert installed_provider_names([FAKE, OTHER]) == ["another-provider", "fake-provider"]


def test_no_installed_names_gives_an_empty_list() -> None:
    assert installed_provider_names([]) == []
