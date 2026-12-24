from unittest.mock import MagicMock

import pytest
from reportimporter.constants import (
    ENTITY_CLASS,
    RESULT_FORMAT_CATEGORY,
    RESULT_FORMAT_MATCH,
    RESULT_FORMAT_TYPE,
)
from reportimporter.core import ReportImporter
from reportimporter.entity_matcher import EntityMatcher
from reportimporter.models import Entity

INTRUSION_SET_ID = "intrusion-set--4e0b7c36-3c3d-5e0e-9d3a-6d1f5f0b1a7e"
MERGED_INTO_ID = "intrusion-set--00000000-0000-5000-8000-000000000000"
# What the export returns when it finds no entity
EMPTY_BUNDLE = {"type": "bundle", "id": "bundle--1", "objects": []}


@pytest.fixture
def importer():
    # The constructor connects to OpenCTI: set only what these methods use.
    importer = ReportImporter.__new__(ReportImporter)
    importer.helper = MagicMock()
    importer.entity_cache = MagicMock()
    importer.observable_config = []
    return importer


def _entity_match(stix_id):
    return {
        RESULT_FORMAT_TYPE: ENTITY_CLASS,
        RESULT_FORMAT_CATEGORY: "intrusion_set",
        RESULT_FORMAT_MATCH: stix_id,
    }


def test_parser_uses_the_cached_entities_and_matcher(importer):
    entity = Entity(
        name="intrusion_set",
        stix_class="intrusion_set",
        stix_id=INTRUSION_SET_ID,
        values=["APT28"],
        patterns=[("APT28", False)],
    )
    matcher = EntityMatcher([entity])
    importer.entity_cache.get.return_value = ([entity], matcher)

    parser = importer._new_parser()

    assert parser.entity_list == [entity]
    assert parser.entity_matcher is matcher


def _analyse_fields(importer, platform_entities):
    entity = Entity(
        name="intrusion_set",
        stix_class="intrusion_set",
        stix_id=INTRUSION_SET_ID,
        values=["APT28"],
        patterns=[("APT28", False)],
    )
    importer.entity_cache.get.return_value = ([entity], EntityMatcher([entity]))
    reader = importer.helper.api.stix2.get_reader.return_value
    reader.return_value = {"description": "Campaign attributed to APT28."}
    importer.helper.api.stix_core_object.list.return_value = platform_entities

    return importer._process_fields_analysis(
        {
            "content_fields": "description",
            "entity_id": "report--1",
            "entity_type": "Report",
        }
    )


def test_fields_analysis_finds_the_cached_entities(importer):
    result = _analyse_fields(importer, [{"standard_id": INTRUSION_SET_ID}])

    assert result == "Analysis finished, found 1 elements"
    pushed = importer.helper.api.stix_core_object.push_analysis.call_args.args
    assert pushed[2] == f'{{"APT28": "{INTRUSION_SET_ID}"}}'
    # One query checks every matched entity at once
    importer.helper.api.stix_core_object.list.assert_called_once_with(
        filters={
            "mode": "and",
            "filters": [{"key": "ids", "values": [INTRUSION_SET_ID]}],
            "filterGroups": [],
        },
        customAttributes="standard_id\nx_opencti_stix_ids",
        getAll=True,
    )


def test_analysis_without_entity_queries_nothing(importer):
    assert importer._extract_elements_id({}) == {}
    importer.helper.api.stix_core_object.list.assert_not_called()


def test_fields_analysis_reports_the_entity_a_matched_one_was_merged_into(importer):
    merged_into = {
        "standard_id": MERGED_INTO_ID,
        "x_opencti_stix_ids": [INTRUSION_SET_ID],
    }

    result = _analyse_fields(importer, [merged_into])

    assert result == "Analysis finished, found 1 elements"
    pushed = importer.helper.api.stix_core_object.push_analysis.call_args.args
    assert pushed[2] == f'{{"APT28": "{MERGED_INTO_ID}"}}'
    importer.entity_cache.invalidate.assert_called_once_with(INTRUSION_SET_ID)


def test_an_entity_found_by_its_own_id_is_not_taken_as_merged(importer):
    # Another entity lists the matched one in its stix ids, the matched one
    # still exists: it is reported as itself.
    listed = [
        {"standard_id": MERGED_INTO_ID, "x_opencti_stix_ids": [INTRUSION_SET_ID]},
        {"standard_id": INTRUSION_SET_ID},
    ]
    importer.helper.api.stix_core_object.list.return_value = listed

    assert importer._current_entity_ids({INTRUSION_SET_ID}) == {
        INTRUSION_SET_ID: INTRUSION_SET_ID
    }
    importer.entity_cache.invalidate.assert_not_called()


def test_matched_entities_are_checked_in_batches(importer):
    entity_ids = {f"malware--{index:04d}" for index in range(1200)}
    importer.helper.api.stix_core_object.list.side_effect = lambda filters, **_: [
        {"standard_id": entity_id} for entity_id in filters["filters"][0]["values"]
    ]

    current = importer._current_entity_ids(entity_ids)

    assert current == {entity_id: entity_id for entity_id in entity_ids}
    calls = importer.helper.api.stix_core_object.list.call_args_list
    batch_sizes = [
        len(call.kwargs["filters"]["filters"][0]["values"]) for call in calls
    ]
    assert batch_sizes == [500, 500, 200]
    importer.entity_cache.invalidate.assert_not_called()


def test_fields_analysis_skips_an_entity_that_can_no_longer_be_read(importer):
    # Deleted since the entity cache was loaded
    result = _analyse_fields(importer, [])

    assert result == "Analysis finished, found 0 elements"
    pushed = importer.helper.api.stix_core_object.push_analysis.call_args.args
    assert pushed[2] == "{}"
    importer.entity_cache.invalidate.assert_called_once_with(INTRUSION_SET_ID)


def _import_matches(importer, exported, still_exists=None):
    export = importer.helper.api.stix2.get_stix_bundle_or_object_from_entity_id
    export.return_value = exported
    importer.helper.api.stix_core_object.read.return_value = still_exists
    return importer._process_parsing_results([_entity_match(INTRUSION_SET_ID)], None)


def test_matched_entity_is_exported_into_the_bundle(importer):
    stix_entity = {"type": "intrusion-set", "id": INTRUSION_SET_ID}

    observables, entities = _import_matches(importer, stix_entity)

    assert (observables, entities) == ([], [stix_entity])
    importer.helper.api.stix2.get_stix_bundle_or_object_from_entity_id.assert_called_once_with(
        entity_type="Intrusion-Set", entity_id=INTRUSION_SET_ID, only_entity=True
    )
    importer.entity_cache.invalidate.assert_not_called()


def test_import_exports_the_entity_a_matched_one_was_merged_into(importer):
    # Read through its old id, the merged entity comes back with its new one.
    stix_entity = {"type": "intrusion-set", "id": MERGED_INTO_ID}

    observables, entities = _import_matches(importer, stix_entity)

    assert (observables, entities) == ([], [stix_entity])
    importer.entity_cache.invalidate.assert_called_once_with(INTRUSION_SET_ID)


def test_matched_entity_deleted_since_the_cache_loaded_it_is_skipped(importer):
    observables, entities = _import_matches(importer, EMPTY_BUNDLE, still_exists=None)

    assert (observables, entities) == ([], [])
    importer.helper.api.stix_core_object.read.assert_called_once_with(
        id=INTRUSION_SET_ID
    )
    importer.entity_cache.invalidate.assert_called_once_with(INTRUSION_SET_ID)
    importer.helper.connector_logger.warning.assert_called_once()


def test_matched_entity_that_still_exists_is_kept_when_the_export_fails(importer):
    observables, entities = _import_matches(
        importer, EMPTY_BUNDLE, still_exists={"standard_id": INTRUSION_SET_ID}
    )

    assert (observables, entities) == ([], [])
    importer.entity_cache.invalidate.assert_not_called()
    importer.helper.connector_logger.error.assert_called_once()
