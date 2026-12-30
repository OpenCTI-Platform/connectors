from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from conftest import TestConnectorSettings
from connector import ConnectorState
from connector.converter_to_stix import ConversionError
from connector.data_processors import ThreatObjectProcessor
from connector.data_processors.threat_object_processor import (
    THREAT_OBJECT_MODELS,
)
from connectors_sdk import ApiServerError
from connectors_sdk.models import IntrusionSet, OrganizationAuthor, TLPMarking
from rst_threat_library_client.models import RstIntrusionSet, RstMalware


def _item(name: str, modified: str, **extra) -> RstIntrusionSet:
    return RstIntrusionSet.model_validate({"name": name, "modified": modified, **extra})


def _transform(processor, pages):
    """Run transform on what collect returns for these API pages."""
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter(pages)
    return processor.transform(processor.collect())


def _build(connector_settings, fake_logger, object_type="intrusion-sets", state=None):
    processor = ThreatObjectProcessor(object_type)
    processor.settings = connector_settings
    processor.state = state or ConnectorState()
    processor.work_manager = MagicMock()
    processor.logger = fake_logger
    processor.post_init()
    return processor


@pytest.fixture
def processor(connector_settings, fake_logger):
    return _build(connector_settings, fake_logger)


def test_work_name_and_checkpoint_field_per_type(connector_settings, fake_logger):
    processor = _build(connector_settings, fake_logger, "intrusion-sets")

    assert processor.work_name == "RST Threat Library [intrusion-sets]"
    assert processor.checkpoint_field == "intrusion_sets_last_modified"
    assert (
        _build(connector_settings, fake_logger, "malware").checkpoint_field
        == "malware_last_modified"
    )


def test_every_object_type_has_a_model():
    assert set(THREAT_OBJECT_MODELS) == {
        "intrusion-sets",
        "malware",
        "tools",
        "campaigns",
    }


def test_post_init_builds_author_and_marking(processor):
    assert isinstance(processor.author, OrganizationAuthor)
    assert isinstance(processor.marking, TLPMarking)
    assert processor.marking.level == "amber"


def test_collect_uses_import_since_on_first_run(processor):
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter([])

    list(processor.collect())

    args, kwargs = processor.client.iter_threat_objects.call_args
    assert args[0] == "intrusion-sets"
    assert kwargs["since"] == datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_collect_uses_the_checkpoint_when_there_is_one(processor):
    checkpoint = datetime(2026, 4, 1, tzinfo=timezone.utc)
    processor.state.intrusion_sets_last_modified = checkpoint
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter([])

    list(processor.collect())

    assert processor.client.iter_threat_objects.call_args.kwargs["since"] == checkpoint


def test_collect_without_any_date_reads_the_whole_catalogue(fake_logger):
    class NoDateSettings(TestConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "connector": {"id": "connector-id"},
                    "rst_threat_library": {"apikey": "k", "import_since": None},
                }
            )

    processor = _build(NoDateSettings(), fake_logger)
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter([])

    list(processor.collect())

    since = processor.client.iter_threat_objects.call_args.kwargs["since"]
    assert since.year == 1


def test_collect_passes_pages_through(processor):
    pages = [[_item("a", "2026-03-02T00:00:00Z")], [_item("b", "2026-03-01T00:00:00Z")]]
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter(pages)

    assert [batch.items for batch in processor.collect()] == pages


def test_collect_lets_api_errors_propagate(processor):
    error = ApiServerError("boom", status_code=500)
    processor.client = MagicMock()
    processor.client.iter_threat_objects.side_effect = error

    with pytest.raises(ApiServerError) as exc_info:
        list(processor.collect())

    assert exc_info.value is error


def test_transform_yields_one_bundle_per_page_with_author_and_marking(processor):
    pages = [
        [_item("a", "2026-03-02T00:00:00Z"), _item("b", "2026-03-01T00:00:00Z")],
        [_item("c", "2026-02-01T00:00:00Z")],
    ]

    bundles = list(_transform(processor, pages))

    assert len(bundles) == 2
    for bundle in bundles:
        assert bundle[0] is processor.author
        assert bundle[1] is processor.marking
    assert [len(b) for b in bundles] == [4, 3]
    assert all(isinstance(o, IntrusionSet) for o in bundles[0][2:])


def test_checkpoint_is_the_newest_modified_and_set_after_the_last_bundle(processor):
    pages = [
        [_item("a", "2026-03-02T00:00:00Z"), _item("b", "2026-03-01T00:00:00Z")],
        [_item("c", "2026-02-01T00:00:00Z")],
    ]
    generator = _transform(processor, pages)

    next(generator)
    next(generator)
    assert processor.state.intrusion_sets_last_modified is None

    with pytest.raises(StopIteration):
        next(generator)
    assert processor.state.intrusion_sets_last_modified == datetime(
        2026, 3, 2, tzinfo=timezone.utc
    )


def test_failed_item_is_skipped_and_checkpoint_does_not_move(connector_settings):
    logger = MagicMock()
    processor = _build(connector_settings, logger)
    bad = _item("bad", "2026-03-03T00:00:00Z")
    good = _item("good", "2026-03-02T00:00:00Z")
    original = processor.converter.to_sdk_model

    def fake_convert(item):
        if item.name == "bad":
            raise ConversionError("nope")
        return original(item)

    processor.converter.to_sdk_model = fake_convert

    bundles = list(_transform(processor, [[bad, good]]))

    assert len(bundles) == 1
    assert len(bundles[0]) == 3
    logger.warning.assert_called_once()
    assert processor.state.intrusion_sets_last_modified is None


def test_checkpoint_stays_when_a_page_fails_to_convert_after_a_previous_one(
    connector_settings, fake_logger
):
    old = datetime(2026, 1, 5, tzinfo=timezone.utc)
    state = ConnectorState(intrusion_sets_last_modified=old)
    processor = _build(connector_settings, fake_logger, state=state)
    processor.converter.to_sdk_model = MagicMock(side_effect=ConversionError("x"))

    list(_transform(processor, [[_item("a", "2026-03-02T00:00:00Z")]]))

    assert processor.state.intrusion_sets_last_modified == old


def test_empty_input_yields_nothing_and_keeps_checkpoint(processor):
    assert list(_transform(processor, [])) == []
    assert processor.state.intrusion_sets_last_modified is None


def test_transform_does_not_save_state(processor):
    with patch.object(ConnectorState, "save") as save_mock:
        list(_transform(processor, [[_item("a", "2026-03-02T00:00:00Z")]]))

    save_mock.assert_not_called()


def test_process_sends_one_bundle_per_page_and_never_saves_state(processor):
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter(
        [
            [_item("a", "2026-03-02T00:00:00Z")],
            [_item("b", "2026-03-01T00:00:00Z")],
        ]
    )

    with patch.object(ConnectorState, "save") as save_mock:
        processor.process()

    save_mock.assert_not_called()
    assert processor.work_manager.send.call_count == 2
    for call in processor.work_manager.send.call_args_list:
        assert call.args[1] == "RST Threat Library [intrusion-sets]"
    assert processor.state.intrusion_sets_last_modified == datetime(
        2026, 3, 2, tzinfo=timezone.utc
    )


def test_process_failure_leaves_checkpoint_untouched(processor):
    processor.client = MagicMock()

    def pages():
        yield [_item("a", "2026-03-02T00:00:00Z")]
        raise ApiServerError("boom", status_code=500)

    processor.client.iter_threat_objects.return_value = pages()

    with pytest.raises(ApiServerError):
        processor.process()

    assert processor.state.intrusion_sets_last_modified is None


def test_malware_processor_uses_the_malware_model(connector_settings, fake_logger):
    processor = _build(connector_settings, fake_logger, "malware")

    assert processor.model is RstMalware
