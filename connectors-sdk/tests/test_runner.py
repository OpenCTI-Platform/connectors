# pragma: no cover # Do not compute coverage on test files
# type: ignore
"""Offer tests for the connector runner."""

import importlib.metadata
import sys
from unittest.mock import MagicMock, patch

import pytest
from connectors_sdk import runner
from connectors_sdk.connectors.external_import.base_data_processor import (
    BaseDataProcessor,
)
from connectors_sdk.connectors.internal_enrichment.base_enrichment_processor import (
    BaseEnrichmentProcessor,
)
from connectors_sdk.runner import (
    ExternalImportDeclaration,
    InternalEnrichmentDeclaration,
    load_declaration,
    main,
    run,
)
from connectors_sdk.settings.base_settings import (
    BaseExternalImportConnectorSettings,
    BaseInternalEnrichmentConnectorSettings,
)
from connectors_sdk.settings.exceptions import ConfigValidationError
from pydantic import BaseModel, ValidationError

CONFIG = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"id": "connector-id", "name": "Test", "scope": "IPv4-Addr"},
}


class Settings(BaseInternalEnrichmentConnectorSettings):
    pass


class ImportSettings(BaseExternalImportConnectorSettings):
    pass


class Processor(BaseEnrichmentProcessor):
    handled_entity_types = frozenset({"IPv4-Addr"})

    def collect(self, message):
        return None

    def transform(self, data, message):
        return []


class DataProcessor(BaseDataProcessor):
    work_name = "Test"

    def collect(self):
        return []

    def transform(self, data):
        return []


class State:
    pass


@pytest.fixture
def enrichment_declaration(monkeypatch):
    for key, value in {
        "OPENCTI_URL": "http://localhost:8080",
        "OPENCTI_TOKEN": "t",
        "CONNECTOR_ID": "i",
        "CONNECTOR_NAME": "n",
        "CONNECTOR_SCOPE": "IPv4-Addr",
    }.items():
        monkeypatch.setenv(key, value)
    return InternalEnrichmentDeclaration(settings=Settings, processors=[Processor])


def test_enrichment_declaration_builds_the_connector(enrichment_declaration):
    connector = enrichment_declaration.build()

    assert isinstance(connector.settings, Settings)
    assert [type(p) for p in connector.enrichment_processors] == [Processor]


def test_external_import_declaration_builds_the_connector(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "t")
    monkeypatch.setenv("CONNECTOR_ID", "i")
    monkeypatch.setenv("CONNECTOR_NAME", "n")
    monkeypatch.setenv("CONNECTOR_SCOPE", "x")
    monkeypatch.setenv("CONNECTOR_DURATION_PERIOD", "PT1H")
    declaration = ExternalImportDeclaration(
        settings=ImportSettings, processors=[DataProcessor], state=State
    )

    connector = declaration.build()

    assert isinstance(connector.state, State)


def test_external_import_declaration_without_custom_state(monkeypatch):
    for key in ("OPENCTI_URL", "OPENCTI_TOKEN", "CONNECTOR_ID", "CONNECTOR_NAME"):
        monkeypatch.setenv(key, "http://localhost:8080")
    monkeypatch.setenv("CONNECTOR_SCOPE", "x")
    monkeypatch.setenv("CONNECTOR_DURATION_PERIOD", "PT1H")
    declaration = ExternalImportDeclaration(
        settings=ImportSettings, processors=[DataProcessor]
    )

    assert declaration.build() is not None


def test_run_starts_the_connector():
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)

    assert run(declaration) == 0
    declaration.build.return_value.start.assert_called_once_with()


def test_run_reports_validation_errors(capsys):
    class Model(BaseModel):
        number: int

    with pytest.raises(ValidationError) as validation_error:
        Model(number="not a number")
    config_error = ConfigValidationError("invalid")
    config_error.__cause__ = validation_error.value
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)
    declaration.build.side_effect = config_error

    assert run(declaration) == 1
    err = capsys.readouterr().err
    assert "Error validating configuration." in err
    assert "number: int_parsing" in err


def test_run_reports_a_configuration_error_without_cause(capsys):
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)
    declaration.build.side_effect = ConfigValidationError("invalid")

    assert run(declaration) == 1
    assert capsys.readouterr().err == "Error validating configuration.\n"


def test_run_prints_the_traceback_of_an_unexpected_error(capsys):
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)
    declaration.build.return_value.start.side_effect = RuntimeError("boom")

    assert run(declaration) == 1
    assert "RuntimeError: boom" in capsys.readouterr().err


def test_load_declaration_from_a_module_reference(enrichment_declaration):
    with patch.object(
        runner.importlib,
        "import_module",
        return_value=MagicMock(declaration=enrichment_declaration),
    ):
        assert load_declaration("some.module:declaration") is enrichment_declaration


def test_load_declaration_rejects_something_else(enrichment_declaration):
    with patch.object(
        runner.importlib, "import_module", return_value=MagicMock(declaration=42)
    ):
        with pytest.raises(LookupError, match="not a connector declaration"):
            load_declaration("some.module:declaration")


def _entry_points(*declarations):
    entries = []
    for name, declaration in declarations:
        entry = MagicMock()
        entry.name = name
        entry.load.return_value = declaration
        entries.append(entry)
    return importlib.metadata.EntryPoints(
        [
            importlib.metadata.EntryPoint(name=e.name, value="m:a", group="g")
            for e in entries
        ]
    ), {e.name: e for e in entries}


def test_load_declaration_from_the_only_entry_point(enrichment_declaration):
    points, _ = _entry_points(("spur", None))
    with patch.object(runner.importlib.metadata, "entry_points", return_value=points):
        with patch.object(
            importlib.metadata.EntryPoint, "load", return_value=enrichment_declaration
        ):
            assert load_declaration() is enrichment_declaration


def test_load_declaration_from_a_named_entry_point(enrichment_declaration):
    points, _ = _entry_points(("spur", None), ("censys", None))
    with patch.object(runner.importlib.metadata, "entry_points", return_value=points):
        with patch.object(
            importlib.metadata.EntryPoint, "load", return_value=enrichment_declaration
        ):
            assert load_declaration("censys") is enrichment_declaration


@pytest.mark.parametrize(
    "reference,message",
    [
        (None, "found 2"),
        ("unknown", "named 'unknown', found 0"),
    ],
)
def test_load_declaration_requires_exactly_one_entry_point(reference, message):
    points, _ = _entry_points(("spur", None), ("censys", None))
    with patch.object(runner.importlib.metadata, "entry_points", return_value=points):
        with pytest.raises(LookupError, match=message):
            load_declaration(reference)


def test_main_runs_a_declaration_and_exits_with_its_code():
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)

    with patch.object(runner, "run", return_value=3) as run_mock:
        with pytest.raises(SystemExit) as exit_info:
            main(declaration)

    assert exit_info.value.code == 3
    run_mock.assert_called_once_with(declaration)


def test_main_loads_the_reference_given_on_the_command_line(monkeypatch):
    declaration = MagicMock(spec=InternalEnrichmentDeclaration)
    monkeypatch.setattr(sys, "argv", ["runner", "connector:declaration"])

    with patch.object(
        runner, "load_declaration", return_value=declaration
    ) as load_mock:
        with patch.object(runner, "run", return_value=0):
            with pytest.raises(SystemExit) as exit_info:
                main()

    load_mock.assert_called_once_with("connector:declaration")
    assert exit_info.value.code == 0


def test_main_without_argument_loads_the_only_connector(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["runner"])

    with patch.object(
        runner, "load_declaration", side_effect=LookupError("none found")
    ) as load_mock:
        with pytest.raises(SystemExit) as exit_info:
            main()

    load_mock.assert_called_once_with(None)
    assert exit_info.value.code == 1


def test_main_reports_a_declaration_that_cannot_be_found(capsys):
    with patch.object(runner, "load_declaration", side_effect=LookupError("nope")):
        with pytest.raises(SystemExit) as exit_info:
            main("missing:declaration")

    assert exit_info.value.code == 1
    assert "nope" in capsys.readouterr().err


@pytest.mark.parametrize("reference", ["no_such_module_xyz:declaration", "json:nope"])
def test_load_declaration_reports_a_reference_that_cannot_be_loaded(reference):
    with pytest.raises(LookupError, match="Cannot load"):
        load_declaration(reference)
