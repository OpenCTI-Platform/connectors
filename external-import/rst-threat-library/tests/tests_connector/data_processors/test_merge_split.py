"""The import with merge_split enabled: read OpenCTI, plan, then send."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from conftest import TestConnectorSettings
from connector import ConnectorState
from connector.converter_to_stix import ConversionError
from connector.data_processors import ThreatObjectProcessor
from connector.reconcile import OpenCTIEntity
from pycti import OpenCTIStix2Splitter
from rst_threat_library_client.models import RstIntrusionSet

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=90)
RECENT = NOW - timedelta(minutes=5)


class MergeSplitSettings(TestConnectorSettings):
    @classmethod
    def _load_config_dict(cls, _, handler):
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "t"},
                "connector": {"id": "connector-id"},
                "rst_threat_library": {"apikey": "k", "merge_split": True},
            }
        )


def rst(name, *aliases, modified=OLD):
    return RstIntrusionSet.model_validate(
        {"name": name, "aliases": list(aliases), "modified": modified}
    )


def octi(name, *aliases, confidence=75):
    return OpenCTIEntity(f"id-{name}", name, aliases, confidence)


class Harness:
    """Processor connected to a fake RST catalogue and a fake OpenCTI."""

    def __init__(self, catalogue, entities, state=None):
        self.catalogue = catalogue
        self.fetches = []
        processor = ThreatObjectProcessor("intrusion-sets")
        helper = MagicMock(queue_protocol="amqp")
        processor.inject_dependencies(
            MergeSplitSettings(), helper, state or ConnectorState()
        )
        processor.post_init()
        processor.work_manager = MagicMock()
        processor.client = MagicMock()
        processor.client.iter_threat_objects.side_effect = self._fetch
        processor.reader = MagicMock()
        processor.reader.max_confidence.return_value = 75
        processor.reader.find.return_value = entities
        self.processor = processor

    def _fetch(self, _path, _model, *, since):
        self.fetches.append(since)
        items = [i for i in self.catalogue if i.modified >= since]
        if items:
            yield items

    def run(self):
        """Return the bundles, as ``(content, kwargs)``."""
        self.processor.process()
        return [
            ([self._label(o) for o in call.args[0]], call.kwargs)
            for call in self.processor.work_manager.send.call_args_list
        ]

    @staticmethod
    def _label(item):
        if isinstance(item, dict):
            return item["opencti_operation"]
        return getattr(item, "name", None) or type(item).__name__


def checked(**extra):
    """State of a connector whose last full check is recent."""
    return ConnectorState(
        intrusion_sets_last_modified=NOW - timedelta(hours=1),
        last_full_check={"intrusion-sets": NOW - timedelta(hours=1)},
        **extra,
    )


HEAD = ["RST Cloud", "TLPMarking"]


def test_merge_is_sent_before_the_import_in_one_piece():
    bundles = Harness([rst("A", "B"), rst("C")], [octi("A"), octi("B")]).run()

    assert bundles == [
        (["merge", *HEAD, "A"], {"no_split": True}),
        ([*HEAD, "C"], {}),
    ]


def test_split_is_sent_before_the_import_in_one_piece():
    bundles = Harness([rst("X"), rst("Y")], [octi("X", "Y")]).run()

    assert bundles == [(["patch", *HEAD, "X", "Y"], {"no_split": True})]


def test_order_of_the_operations_with_the_real_splitter():
    harness = Harness([rst("X"), rst("Y")], [octi("X", "Y", confidence=50)])
    harness.processor.process()
    objects = [
        o if isinstance(o, dict) else json.loads(o.to_stix2_object().serialize())
        for o in harness.processor.work_manager.send.call_args.args[0]
    ]
    bundle = {"type": "bundle", "id": "bundle--1", "objects": objects}

    _, incompatible, parts = OpenCTIStix2Splitter().split_bundle_with_expectations(
        bundle, False
    )

    order = [o for part in parts for o in part["objects"]]
    assert incompatible == []
    assert len(order) == len(objects)
    assert order[0]["opencti_operation"] == "patch"
    assert order[0]["opencti_field_patch"] == [
        {"key": "aliases", "value": ["Y"], "operation": "remove"}
    ]
    assert [o["name"] for o in order[-3:-1]] == ["X", "Y"]
    assert order[-1]["opencti_field_patch"] == [{"key": "confidence", "value": [75]}]


def test_first_run_checks_everything_and_remembers_it():
    harness = Harness([rst("A", modified=RECENT)], [])

    assert harness.run() == [([*HEAD, "A"], {})]
    state = harness.processor.state
    assert state.intrusion_sets_last_modified == RECENT
    assert state.last_full_check["intrusion-sets"] >= RECENT


def test_unchanged_catalogue_is_not_fetched_between_full_checks():
    harness = Harness([rst("A"), rst("New", modified=RECENT)], [octi("New")], checked())

    assert harness.run() == [([*HEAD, "New"], {})]
    assert len(harness.fetches) == 1


def test_conflict_on_a_changed_object_uses_the_whole_catalogue():
    # X did not change: only the whole catalogue tells that it is another threat.
    harness = Harness(
        [rst("X"), rst("Y", modified=RECENT)], [octi("X", "Y")], checked()
    )

    assert harness.run() == [(["patch", *HEAD, "X", "Y"], {"no_split": True})]
    assert len(harness.fetches) == 2
    assert harness.processor.state.intrusion_sets_last_modified == RECENT


def test_conflict_is_planned_with_the_entities_of_the_whole_catalogue():
    # K did not change, so the first lookup does not find the entity K.
    catalogue = [rst("K", "k1", "k2", "k3"), rst("A", "a2", modified=RECENT)]
    found = [octi("A", "k1", "k2"), octi("a2")]
    harness = Harness(catalogue, [], checked())
    harness.processor.reader.find.side_effect = lambda _type, names: (
        [*found, octi("K")] if "k3" in set(names) else found
    )
    harness.processor.process()

    patch = harness.processor.work_manager.send.call_args_list[0].args[0][0]
    assert patch["opencti_field_patch"] == [
        {"key": "aliases", "value": ["k1", "k2"], "operation": "remove"}
    ]
    assert harness.processor.state.last_full_check["intrusion-sets"] >= NOW


def test_newest_object_does_not_trigger_a_full_check_on_every_run():
    # Y was held back by the previous run, and nothing changed since.
    state = checked(held_back={"intrusion-sets": ["Y"]})
    state.intrusion_sets_last_modified = RECENT
    entities = [octi("X", "Y", confidence=90)]
    harness = Harness([rst("X"), rst("Y", modified=RECENT)], entities, state)

    assert harness.run() == []
    assert len(harness.fetches) == 1
    assert state.held_back == {"intrusion-sets": ["Y"]}


def test_collect_returns_no_bundle_item():
    harness = Harness([rst("X"), rst("Y")], [octi("X", "Y")])

    batches = list(harness.processor.collect())

    assert [r.entity.name for r in batches[0].resolution.removals] == ["X"]


def test_full_check_repairs_unchanged_objects_after_one_day():
    state = checked()
    state.last_full_check = {"intrusion-sets": NOW - timedelta(days=1, minutes=1)}

    bundles = Harness([rst("A", "B"), rst("C")], [octi("A"), octi("B")], state).run()

    # C did not change, so it is not sent again.
    assert bundles == [(["merge", *HEAD, "A"], {"no_split": True})]


def test_object_is_held_back_until_the_protection_is_removed():
    catalogue = [rst("New", modified=RECENT), rst("X"), rst("Y")]
    harness = Harness(catalogue, [octi("X", "Y", confidence=90)])
    assert harness.run() == [([*HEAD, "New", "X"], {})]
    state = harness.processor.state
    assert state.held_back == {"intrusion-sets": ["Y"]}

    # The analyst removed the alias. Y did not change on the RST side.
    state.last_full_check = {}
    harness = Harness(catalogue, [octi("X", confidence=90)], state)
    assert harness.run() == [([*HEAD, "New", "Y"], {})]
    assert harness.processor.state.held_back == {"intrusion-sets": []}


def test_changed_object_is_released_without_waiting_for_the_full_check():
    state = checked(held_back={"intrusion-sets": ["Y", "Z"]})
    harness = Harness([rst("Y", modified=RECENT), rst("Z")], [], state)

    assert harness.run() == [([*HEAD, "Y"], {})]
    assert state.held_back == {"intrusion-sets": ["Z"]}


def test_failure_saves_no_reconcile_state():
    harness = Harness([rst("A", "B")], [octi("A"), octi("B")])
    harness.processor.work_manager.send.side_effect = RuntimeError("queue down")

    with pytest.raises(RuntimeError):
        harness.processor.process()

    assert harness.processor.state.last_full_check == {}
    assert harness.processor.state.intrusion_sets_last_modified is None


def test_no_opencti_access_when_merge_split_is_off(connector_settings):
    helper = MagicMock(queue_protocol="amqp")
    processor = ThreatObjectProcessor("intrusion-sets")
    processor.inject_dependencies(connector_settings, helper, ConnectorState())
    processor.post_init()
    processor.client = MagicMock()
    processor.client.iter_threat_objects.return_value = iter([[rst("A")]])

    list(processor.transform(processor.collect()))

    assert processor.reader is None
    assert helper.api.mock_calls == []


def test_merge_split_is_ignored_when_bundles_cannot_stay_in_one_piece():
    processor = ThreatObjectProcessor("intrusion-sets")
    processor.inject_dependencies(
        MergeSplitSettings(), MagicMock(queue_protocol="api"), ConnectorState()
    )

    assert processor.reader is None


def test_legacy_cursor_is_used_then_replaced():
    state = ConnectorState(**{"cursor_intrusion-sets": RECENT.isoformat()})
    state.last_full_check = {"intrusion-sets": NOW}
    harness = Harness([rst("Old"), rst("New", modified=RECENT)], [], state)

    assert harness.run() == [([*HEAD, "New"], {})]
    assert state.intrusion_sets_last_modified == RECENT
    assert "cursor_intrusion-sets" not in state.to_json()


def test_updated_entity_gets_the_confidence_of_the_connector_after_the_import():
    entities = [octi("A", confidence=50), octi("B", confidence=75)]
    bundles = Harness([rst("A"), rst("B"), rst("C")], entities).run()

    assert bundles == [
        ([*HEAD, "A", "patch"], {"no_split": True}),
        ([*HEAD, "B", "C"], {}),
    ]


def test_changed_object_raises_the_confidence_between_full_checks():
    harness = Harness(
        [rst("A", modified=RECENT)], [octi("A", confidence=50)], checked()
    )

    assert harness.run() == [([*HEAD, "A", "patch"], {"no_split": True})]
    assert len(harness.fetches) == 1


def fail_conversion_of(harness, name):
    convert = harness.processor.converter.to_sdk_model

    def to_sdk_model(item):
        if item.name == name:
            raise ConversionError(name)
        return convert(item)

    harness.processor.converter.to_sdk_model = to_sdk_model


def test_confidence_is_not_raised_when_the_object_is_not_converted():
    entities = [octi("A", confidence=50), octi("B", confidence=50)]
    harness = Harness([rst("A"), rst("B")], entities)
    fail_conversion_of(harness, "A")

    harness.processor.process()

    sent = harness.processor.work_manager.send.call_args.args[0]
    patched = [o for o in sent if isinstance(o, dict)]
    assert [next(iter(p["extensions"].values()))["id"] for p in patched] == ["id-B"]


def test_released_object_that_fails_to_convert_is_tried_again():
    # Y is older than the checkpoint: only held_back can bring it back.
    state = checked(held_back={"intrusion-sets": ["Y"]})
    state.last_full_check = {}
    catalogue = [rst("X"), rst("Y")]
    harness = Harness(catalogue, [octi("X", confidence=90)], state)
    fail_conversion_of(harness, "Y")
    harness.processor.process()
    assert state.held_back == {"intrusion-sets": ["Y"]}

    state.last_full_check = {}
    harness = Harness(catalogue, [octi("X", confidence=90)], state)
    assert harness.run() == [([*HEAD, "Y"], {})]
    assert state.held_back == {"intrusion-sets": []}


def test_merged_entity_gets_the_confidence_of_the_connector_once():
    entities = [octi("A", confidence=50), octi("B", confidence=50)]
    bundles = Harness([rst("A", "B")], entities).run()

    assert bundles == [(["merge", *HEAD, "A", "patch"], {"no_split": True})]
