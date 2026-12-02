from datetime import timedelta
from unittest.mock import MagicMock

import connector.processor as processor_module
import pytest
from connector import Converter, FeedProcessor, SnapshotStore
from connectors_sdk import ProviderApiTimeoutError
from connectors_sdk.models import DomainName, Malware, Relationship
from connectors_sdk.models.enums import TLPLevel
from csis_client import CSISClient


@pytest.fixture
def make_processor(fake_logger):
    def _make(feed_types: list[str], min_confidence_score: int = 0) -> FeedProcessor:
        processor = FeedProcessor(
            client=MagicMock(spec=CSISClient),
            converter=Converter(tlp_level=TLPLevel.AMBER),
            feed_types=feed_types,
            min_confidence_score=min_confidence_score,
        )
        processor.logger = fake_logger
        return processor

    return _make


def test_collect_fetches_every_feed(make_processor, raw_row) -> None:
    processor = make_processor(["essential", "advanced"])
    processor.client.fetch_feed.return_value = [raw_row]

    assert [feed for feed, _ in processor.collect()] == ["essential", "advanced"]


def test_collect_skips_failing_feed(make_processor, raw_row) -> None:
    processor = make_processor(["essential", "advanced"])
    processor.client.fetch_feed.side_effect = [
        ProviderApiTimeoutError("timed out"),
        [raw_row],
    ]

    assert [feed for feed, _ in processor.collect()] == ["advanced"]
    # SDK logger: details only reach the log as meta=, a positional dict is dropped
    assert processor.logger.warning.call_args.kwargs["meta"] == {
        "feed_type": "essential",
        "code": "api.timeout",
        "error": "timed out",
    }


def test_collect_lets_unexpected_errors_fail_the_run(make_processor) -> None:
    processor = make_processor(["essential"])
    processor.client.fetch_feed.side_effect = RuntimeError("bug")

    with pytest.raises(RuntimeError):
        list(processor.collect())


def test_transform_prefixes_bundle_with_author_and_marking(
    make_processor, raw_row
) -> None:
    processor = make_processor(["advanced"])

    (bundle,) = processor.transform(iter([("advanced", [raw_row])]))

    assert bundle[:2] == processor.converter.bootstrap_objects
    assert len(bundle) > 2
    assert processor.work_name == "CSIS Cyber Data Feed - advanced"


def test_transform_skips_malformed_rows(make_processor, raw_row) -> None:
    processor = make_processor(["advanced"])

    bundles = list(
        processor.transform(iter([("advanced", [{"kind": "domain"}, raw_row])]))
    )

    assert len(bundles) == 1
    processor.logger.warning.assert_called_once()


def test_transform_filters_low_confidence(make_processor, raw_row) -> None:
    processor = make_processor(["advanced"], min_confidence_score=95)

    assert list(processor.transform(iter([("advanced", [raw_row])]))) == []


def test_transform_dedupes_shared_threats_within_bundle(
    make_processor, raw_row
) -> None:
    processor = make_processor(["advanced"])
    rows = [raw_row | {"value": f"evil-{i}.example.com"} for i in range(3)]

    (bundle,) = processor.transform(iter([("advanced", rows)]))

    assert sum(isinstance(o, Malware) for o in bundle) == 1
    assert len({o.id for o in bundle}) == len(bundle)


def test_transform_batches_are_self_contained(
    make_processor, raw_row, monkeypatch
) -> None:
    monkeypatch.setattr(processor_module, "BATCH_SIZE", 2)
    processor = make_processor(["advanced"])
    rows = [raw_row | {"value": f"evil-{i}.example.com"} for i in range(3)]

    bundles = list(processor.transform(iter([("advanced", rows)])))

    assert len(bundles) == 3
    for bundle in bundles:
        ids = {o.id for o in bundle}
        for rel in (o for o in bundle if isinstance(o, Relationship)):
            assert rel.source.id in ids and rel.target.id in ids


# --- Changes-only runs (local snapshot) ---


@pytest.fixture
def make_diff_processor(make_processor, tmp_path):
    def _make(full_sync_period: timedelta = timedelta(days=7)) -> FeedProcessor:
        processor = make_processor(["advanced"])
        processor.snapshots = SnapshotStore(str(tmp_path), settings_key="tlp=amber")
        processor.full_sync_period = full_sync_period
        return processor

    return _make


def _run(processor: FeedProcessor, rows: list[dict]) -> list[str]:
    """Observable values sent by one run."""
    bundles = list(processor.transform(iter([("advanced", rows)])))
    return sorted(
        o.value for bundle in bundles for o in bundle if isinstance(o, DomainName)
    )


def _rows(raw_row: dict, *values: str) -> list[dict]:
    return [raw_row | {"value": value} for value in values]


def test_first_run_sends_the_full_feed(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()

    assert _run(processor, _rows(raw_row, "a.example", "b.example")) == [
        "a.example",
        "b.example",
    ]


def test_next_run_sends_only_new_and_changed_rows(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    _run(processor, _rows(raw_row, "a.example", "b.example", "gone.example"))

    rows = _rows(raw_row, "a.example", "new.example") + [
        raw_row | {"value": "b.example", "confidence_score": 40}
    ]

    assert _run(processor, rows) == ["b.example", "new.example"]
    meta = processor.logger.info.call_args.kwargs["meta"]
    assert meta["mode"] == "changes only"
    assert [meta[k] for k in ("new", "changed", "unchanged", "removed")] == [1, 1, 1, 1]


def test_unchanged_feed_sends_nothing(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    _run(processor, _rows(raw_row, "a.example"))

    assert (
        list(processor.transform(iter([("advanced", _rows(raw_row, "a.example"))])))
        == []
    )


def test_full_sync_period_resends_everything(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor(full_sync_period=timedelta(0))
    _run(processor, _rows(raw_row, "a.example"))

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_snapshot_from_other_settings_is_ignored(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    _run(processor, _rows(raw_row, "a.example"))
    processor.snapshots.settings_key = "tlp=red"

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_unreadable_snapshot_sends_the_full_feed(
    make_diff_processor, raw_row, tmp_path
) -> None:
    processor = make_diff_processor()
    (tmp_path / "advanced.json.gz").write_bytes(b"not gzip")

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]
    processor.logger.warning.assert_called_once()


def test_snapshot_not_saved_when_a_bundle_fails(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    bundles = processor.transform(iter([("advanced", _rows(raw_row, "a.example"))]))

    next(bundles)  # bundle produced, but send() fails and never asks for more
    bundles.close()

    assert processor.snapshots.load("advanced") is None
    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_failed_snapshot_write_does_not_fail_the_run(
    make_diff_processor, raw_row, tmp_path
) -> None:
    processor = make_diff_processor()
    processor.snapshots.cache_dir = tmp_path / "file-not-dir"
    processor.snapshots.cache_dir.write_text("")

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]
    processor.logger.warning.assert_called_once()
