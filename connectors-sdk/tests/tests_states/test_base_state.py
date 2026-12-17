"""Unit tests for `BaseConnectorState` shared behavior."""

from datetime import datetime, timezone

import pytest
from connectors_sdk.states._base_state import BaseConnectorState
from pydantic import BaseModel, Field, ValidationError


class DummyConnectorState(BaseConnectorState):
    """Concrete test model used to validate base state behaviors."""

    last_run: datetime | None = None
    test_field: str | None = None


@pytest.fixture
def dummy_state(mock_opencti_connector_helper) -> DummyConnectorState:
    """Provide a `BaseConnectorState` subclass attached to a mocked helper."""
    state = DummyConnectorState()
    state.inject_dependencies(mock_opencti_connector_helper)
    return state


def test_base_connector_state_is_pydantic_model() -> None:
    """Test that `BaseConnectorState` is a Pydantic model."""
    assert issubclass(BaseConnectorState, BaseModel)


def test_base_connector_state_attach_opencti_connector_helper_initializes_client(
    dummy_state: DummyConnectorState,
) -> None:
    """Test that attaching helper initializes the private state client."""
    assert dummy_state._client is not None


def test_base_connector_state_load_requires_helper() -> None:
    """Test that loading without attached helper raises runtime error."""
    state = DummyConnectorState()
    with pytest.raises(RuntimeError, match="inject_dependencies"):
        state.load()


def test_base_connector_state_save_requires_helper() -> None:
    """Test that saving without attached helper raises runtime error."""
    state = DummyConnectorState()
    with pytest.raises(RuntimeError, match="inject_dependencies"):
        state.save()


def test_base_connector_state_accepts_valid_assignment(
    dummy_state: DummyConnectorState,
) -> None:
    """Test that assignment uses model casting and validation."""
    dummy_state.last_run = "2024-01-01T00:00:00+00:00"  # type: ignore[assignment]
    assert dummy_state.last_run == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_base_connector_state_rejects_invalid_assignment(
    dummy_state: DummyConnectorState,
) -> None:
    """Test that invalid assignment is rejected by Pydantic."""
    with pytest.raises(ValidationError):
        dummy_state.last_run = "not a datetime"  # type: ignore[assignment]


def test_base_connector_state_loads_state(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that state values are loaded from OpenCTI."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }

    dummy_state.load()

    mock_opencti_connector_helper.get_state.assert_called_once()
    assert dummy_state.last_run == datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert dummy_state.test_field == "test"


def test_base_connector_state_load_with_force_overwrites_local_changes(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that force-loading bypasses unsaved changes protection."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }

    dummy_state.load()
    dummy_state.last_run = datetime(2024, 1, 2, tzinfo=timezone.utc)
    dummy_state.test_field = "test2"
    mock_opencti_connector_helper.get_state.reset_mock()

    dummy_state.load(force=True)

    mock_opencti_connector_helper.get_state.assert_called_once()
    assert dummy_state.last_run == datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert dummy_state.test_field == "test"


def test_base_connector_state_load_warns_on_potential_unsaved_changes(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that non-forced second load emits warning and does not reload state."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }

    dummy_state.load()
    dummy_state.last_run = datetime(2024, 1, 2, tzinfo=timezone.utc)
    dummy_state.test_field = "test2"
    mock_opencti_connector_helper.get_state.reset_mock()

    with pytest.warns(UserWarning):
        dummy_state.load()

    mock_opencti_connector_helper.get_state.assert_not_called()
    assert dummy_state.last_run == datetime(2024, 1, 2, tzinfo=timezone.utc)
    assert dummy_state.test_field == "test2"


def test_base_connector_state_load_resets_declared_fields_absent_from_stored_state(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that a state reset on OpenCTI also resets the in-memory fields."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }
    dummy_state.load()

    mock_opencti_connector_helper.get_state.return_value = {}
    dummy_state.load(force=True)

    assert dummy_state.last_run is None
    assert dummy_state.test_field is None
    assert dummy_state.model_fields_set == set()


def test_base_connector_state_load_keeps_declared_fields_present_in_stored_state(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that only the fields missing from the stored state are reset."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }
    dummy_state.load()

    mock_opencti_connector_helper.get_state.return_value = {"test_field": "new"}
    dummy_state.load(force=True)

    assert dummy_state.last_run is None
    assert dummy_state.test_field == "new"


def test_base_connector_state_load_resets_default_factory_fields(
    mock_opencti_connector_helper,
) -> None:
    """Test that fields built by a default factory get a fresh default."""

    class FactoryState(BaseConnectorState):
        seen_ids: list[str] = Field(default_factory=list)

    state = FactoryState()
    state.inject_dependencies(mock_opencti_connector_helper)
    mock_opencti_connector_helper.get_state.return_value = {"seen_ids": ["a"]}
    state.load()

    mock_opencti_connector_helper.get_state.return_value = {}
    state.load(force=True)

    assert state.seen_ids == []


def test_base_connector_state_load_resets_fields_whose_default_factory_takes_data(
    mock_opencti_connector_helper,
) -> None:
    """Test that a default factory using the validated data does not break the reset."""

    class DataFactoryState(BaseConnectorState):
        first: int = 1
        second: int = Field(default_factory=lambda data: data["first"] + 1)

    state = DataFactoryState()
    state.inject_dependencies(mock_opencti_connector_helper)
    mock_opencti_connector_helper.get_state.return_value = {"first": 5, "second": 9}
    state.load()

    mock_opencti_connector_helper.get_state.return_value = {"first": 5}
    state.load(force=True)

    assert state.first == 5
    assert state.second == 6


def test_base_connector_state_load_resets_factory_depending_on_a_required_field(
    mock_opencti_connector_helper,
) -> None:
    """Test that a factory using a required field gets the value that is kept."""

    class RequiredFactoryState(BaseConnectorState):
        first: int
        second: int = Field(default_factory=lambda data: data["first"] + 1)

    state = RequiredFactoryState(first=1)
    state.inject_dependencies(mock_opencti_connector_helper)
    mock_opencti_connector_helper.get_state.return_value = {"first": 5, "second": 9}
    state.load()

    mock_opencti_connector_helper.get_state.return_value = {"first": 7}
    state.load(force=True)

    assert state.first == 7
    assert state.second == 8


def test_base_connector_state_load_resets_to_a_default_that_fails_its_constraints(
    mock_opencti_connector_helper,
) -> None:
    """Test that the reset does not validate defaults, like the constructor."""

    class ConstrainedState(BaseConnectorState):
        count: int = Field(default=0, gt=0)

    state = ConstrainedState()
    state.inject_dependencies(mock_opencti_connector_helper)
    mock_opencti_connector_helper.get_state.return_value = {"count": 3}
    state.load()

    mock_opencti_connector_helper.get_state.return_value = {}
    state.load(force=True)

    assert state.count == 0


def test_base_connector_state_load_keeps_fields_untouched_when_a_stored_value_is_invalid(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that a failed load does not leave the state half reset."""
    mock_opencti_connector_helper.get_state.return_value = {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": "test",
    }
    dummy_state.load()

    mock_opencti_connector_helper.get_state.return_value = {"last_run": "invalid"}
    with pytest.raises(ValidationError):
        dummy_state.load(force=True)

    assert dummy_state.test_field == "test"


def test_base_connector_state_load_rejects_required_fields_absent_from_stored_state(
    mock_opencti_connector_helper,
) -> None:
    """Test that a required field missing from the stored state fails the load."""

    class RequiredState(BaseConnectorState):
        cursor: str

    state = RequiredState(cursor="2024-01-01")
    state.inject_dependencies(mock_opencti_connector_helper)
    mock_opencti_connector_helper.get_state.return_value = {}

    with pytest.raises(ValidationError):
        state.load(force=True)

    assert state.cursor == "2024-01-01"


def test_base_connector_state_load_drops_extra_fields_absent_from_stored_state(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that extra fields no longer stored on OpenCTI are not saved back."""
    mock_opencti_connector_helper.get_state.return_value = {"legacy": "value"}
    dummy_state.load()
    assert dummy_state.to_json()["legacy"] == "value"

    mock_opencti_connector_helper.get_state.return_value = {}
    dummy_state.load(force=True)

    assert "legacy" not in dummy_state.to_json()


def test_base_connector_state_load_without_reload_keeps_unsaved_changes(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that nothing is reset when the unsaved changes protection skips the load."""
    mock_opencti_connector_helper.get_state.return_value = {}
    dummy_state.load()
    dummy_state.test_field = "unsaved"

    with pytest.warns(UserWarning):
        dummy_state.load()

    assert dummy_state.test_field == "unsaved"


def test_base_connector_state_load_ignores_private_client_key(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that incoming `_client` key does not override private client attr."""
    mock_opencti_connector_helper.get_state.return_value = {"_client": "invalid"}

    original_client = dummy_state._client
    dummy_state.load(force=True)

    mock_opencti_connector_helper.get_state.assert_called_once()
    assert dummy_state._client is original_client
    assert dummy_state.last_run is None
    assert dummy_state.test_field is None


def test_base_connector_state_to_json_includes_declared_and_extra_fields() -> None:
    """Test that `to_json` returns JSON-serializable declared and extra fields only."""
    state = DummyConnectorState(
        last_run=datetime(2024, 1, 1, tzinfo=timezone.utc),
        extra_field="any value",
    )

    assert state.to_json() == {
        "last_run": "2024-01-01T00:00:00+00:00",
        "test_field": None,
        "extra_field": "any value",
    }


def test_base_connector_state_save_writes_state_and_forces_ping(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that save writes JSON-serialized state and pings immediately."""
    dummy_state.last_run = datetime(2024, 1, 1, tzinfo=timezone.utc)
    dummy_state.test_field = "test"

    dummy_state.save()

    mock_opencti_connector_helper.set_state.assert_called_once_with(
        {
            "last_run": "2024-01-01T00:00:00+00:00",
            "test_field": "test",
        }
    )
    mock_opencti_connector_helper.force_ping.assert_called_once()


def test_base_connector_state_save_includes_extra_fields(
    dummy_state: DummyConnectorState,
    mock_opencti_connector_helper,
) -> None:
    """Test that save preserves undeclared extra fields from state model."""
    dummy_state.last_run = datetime(2024, 1, 1, tzinfo=timezone.utc)
    dummy_state.test_field = "test"
    dummy_state.extra_field = "any value"  # type: ignore[assignment]

    dummy_state.save()

    mock_opencti_connector_helper.set_state.assert_called_once_with(
        {
            "last_run": "2024-01-01T00:00:00+00:00",
            "test_field": "test",
            "extra_field": "any value",
        }
    )
    mock_opencti_connector_helper.force_ping.assert_called_once()
