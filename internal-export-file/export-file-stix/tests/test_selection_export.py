"""Tests for the selection export of the export-file-stix connector (#8877).

The connector module (`src/export-file-stix.py`) is loaded by path via
importlib, its filename having a hyphen.
"""

import importlib.util
import os
from unittest.mock import MagicMock

import pytest

_SRC = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "src", "export-file-stix.py")
)
_spec = importlib.util.spec_from_file_location("export_file_stix", _SRC)
if _spec is None or _spec.loader is None:
    raise ImportError(f"Could not load main module from {_SRC}")
export_file_stix = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(export_file_stix)
ExportFileStix = export_file_stix.ExportFileStix


def _make_connector(listed_entities):
    connector = ExportFileStix.__new__(ExportFileStix)
    connector.helper = MagicMock()
    list_selection = (
        connector.helper.api_impersonate.opencti_stix_object_or_stix_relationship.list
    )
    list_selection.return_value = listed_entities
    connector.helper.api.stix2.get_reader.return_value = lambda id: {"id": id}
    connector.helper.api_impersonate.stix2.export_selected.return_value = {
        "type": "bundle",
        "objects": [],
    }
    return connector, list_selection


def _selection_message(entity_type="Indicator"):
    return {
        "entity_id": None,
        "entity_type": entity_type,
        "file_name": "export.json",
        "export_scope": "selection",
        "export_type": "simple",
        "main_filter": {"mode": "and", "filters": [], "filterGroups": []},
        "access_filter": None,
        "file_markings": [],
    }


def test_selection_lists_only_id_and_entity_type():
    # GIVEN a selection of two entities
    connector, list_selection = _make_connector(
        [
            {"id": "id-1", "entity_type": "Indicator"},
            {"id": "id-2", "entity_type": "Malware"},
        ]
    )

    # WHEN exporting it
    connector._process_message(_selection_message())

    # THEN the selection is listed with only the fields the export uses,
    # not pycti's full default field set (#8877)
    custom_attributes = list_selection.call_args.kwargs["customAttributes"]
    fields = custom_attributes.split()
    assert {"id", "entity_type"} <= set(fields)
    assert "externalReferences" not in custom_attributes
    assert list_selection.call_args.kwargs["getAll"] is True


@pytest.mark.parametrize(
    "fragment",
    ["StixObject", "StixCoreRelationship", "StixSightingRelationship"],
)
def test_selection_fields_cover_objects_and_relationships(fragment):
    # The listed union holds objects and relationships: each fragment of
    # pycti's default field set keeps its id and entity_type
    assert f"... on {fragment} {{" in export_file_stix.SELECTION_LIST_ATTRIBUTES


def test_selection_reads_each_entity_with_its_reader():
    # GIVEN a selection of two entities of different types
    connector, _ = _make_connector(
        [
            {"id": "id-1", "entity_type": "Indicator"},
            {"id": "id-2", "entity_type": "Malware"},
        ]
    )

    # WHEN exporting it
    connector._process_message(_selection_message())

    # THEN each entity is read in full with the reader of its type
    get_reader = connector.helper.api.stix2.get_reader
    assert [c.args[0] for c in get_reader.call_args_list] == ["Indicator", "Malware"]
    exported = connector.helper.api_impersonate.stix2.export_selected.call_args.args[0]
    assert exported == [{"id": "id-1"}, {"id": "id-2"}]
