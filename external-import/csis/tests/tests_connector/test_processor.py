import gzip
import json
from datetime import timedelta
from unittest.mock import MagicMock

import connector.processor as processor_module
import pytest
from connector import Converter, FeedProcessor, SnapshotStore
from connectors_sdk import ProviderApiTimeoutError
from connectors_sdk.models import DomainName, Indicator, Malware, Relationship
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
        # Injected by the SDK in a run; nothing stored by default
        processor.api = MagicMock()
        processor.api.indicator.list.return_value = []
        processor.api.stix_cyber_observable.list.return_value = []
        return processor

    return _make


def _lines(*rows: dict) -> list[str]:
    """NDJSON lines, as returned by CSISClient.fetch_feed()."""
    return [json.dumps(row) for row in rows]


def _transform(processor: FeedProcessor, lines: list[str]) -> list[list]:
    return list(processor.transform(iter([("advanced", lines)])))


def test_collect_fetches_every_feed(make_processor, raw_row) -> None:
    processor = make_processor(["essential", "advanced"])
    processor.client.fetch_feed.return_value = _lines(raw_row)

    assert [feed for feed, _ in processor.collect()] == ["essential", "advanced"]


def test_collect_skips_failing_feed(make_processor, raw_row) -> None:
    processor = make_processor(["essential", "advanced"])
    processor.client.fetch_feed.side_effect = [
        ProviderApiTimeoutError("timed out"),
        _lines(raw_row),
    ]

    assert [feed for feed, _ in processor.collect()] == ["advanced"]
    # SDK logger: details only reach the log as meta=, a positional dict is dropped
    assert processor.logger.warning.call_args.kwargs["meta"] == {
        "feed_type": "essential",
        "code": "api.timeout",
        "error": "timed out",
    }


def test_failed_feed_fails_the_run_after_the_other_feeds(
    make_processor, raw_row
) -> None:
    processor = make_processor(["essential", "advanced"])
    processor.client.fetch_feed.side_effect = [
        ProviderApiTimeoutError("timed out"),
        _lines(raw_row),
    ]
    bundles = processor.transform(processor.collect())

    assert len(next(bundles)) > 2  # 'advanced' still sent
    with pytest.raises(ProviderApiTimeoutError):
        next(bundles)


def test_collect_lets_unexpected_errors_fail_the_run(make_processor) -> None:
    processor = make_processor(["essential"])
    processor.client.fetch_feed.side_effect = RuntimeError("bug")

    with pytest.raises(RuntimeError):
        list(processor.collect())


def test_transform_prefixes_bundle_with_author_and_marking(
    make_processor, raw_row
) -> None:
    processor = make_processor(["advanced"])

    (bundle,) = _transform(processor, _lines(raw_row))

    assert bundle[:2] == processor.converter.bootstrap_objects
    assert len(bundle) > 2
    assert processor.work_name == "CSIS Cyber Data Feed - advanced"


@pytest.mark.parametrize(
    "bad_line",
    ['{"kind": "domain"}', '{"kind": "domain", "value": ', '["not", "an", "object"]'],
)
def test_transform_skips_malformed_lines_and_keeps_the_rest(
    make_processor, raw_row, bad_line
) -> None:
    processor = make_processor(["advanced"])

    bundles = _transform(processor, [bad_line, *_lines(raw_row)])

    assert len(bundles) == 1
    processor.logger.warning.assert_called_once()
    assert processor.logger.info.call_args.kwargs["meta"]["skipped"] == 1


def test_transform_skips_rows_that_fail_conversion(make_processor, raw_row) -> None:
    processor = make_processor(["advanced"])
    convert = processor.converter.from_row

    def from_row(row):
        if row.value == "bad.example":
            raise ValueError("rejected by the SDK model")
        return convert(row)

    processor.converter.from_row = from_row
    rows = [raw_row | {"value": "bad.example"}, raw_row | {"value": "ok.example"}]

    (bundle,) = _transform(processor, _lines(*rows))

    assert [o.value for o in bundle if isinstance(o, DomainName)] == ["ok.example"]
    assert processor.logger.warning.call_args.kwargs["meta"]["value"] == "bad.example"


def test_transform_filters_low_confidence(make_processor, raw_row) -> None:
    processor = make_processor(["advanced"], min_confidence_score=95)

    assert _transform(processor, _lines(raw_row)) == []


def test_transform_dedupes_shared_threats_within_bundle(
    make_processor, raw_row
) -> None:
    processor = make_processor(["advanced"])
    rows = [raw_row | {"value": f"evil-{i}.example.com"} for i in range(3)]

    (bundle,) = _transform(processor, _lines(*rows))

    assert sum(isinstance(o, Malware) for o in bundle) == 1
    assert len({o.id for o in bundle}) == len(bundle)


def test_transform_batches_are_self_contained(
    make_processor, raw_row, monkeypatch
) -> None:
    monkeypatch.setattr(processor_module, "BATCH_SIZE", 2)
    processor = make_processor(["advanced"])
    rows = [raw_row | {"value": f"evil-{i}.example.com"} for i in range(3)]

    bundles = _transform(processor, _lines(*rows))

    assert len(bundles) == 3
    for bundle in bundles:
        ids = {o.id for o in bundle}
        for rel in (o for o in bundle if isinstance(o, Relationship)):
            assert rel.source.id in ids and rel.target.id in ids


def test_transform_keeps_stored_text_from_other_sources(
    make_processor, raw_row
) -> None:
    processor = make_processor(["advanced"])
    (first,) = _transform(processor, _lines(raw_row))
    observable = next(o for o in first if isinstance(o, DomainName))
    indicator = next(o for o in first if isinstance(o, Indicator))
    processor.api.stix_cyber_observable.list.return_value = [
        {
            "standard_id": observable.id,
            "x_opencti_description": "Seen by another feed.\n\n### CSIS\n\nOld text.",
        }
    ]
    processor.api.indicator.list.return_value = [
        {"standard_id": indicator.id, "description": "Analyst note."}
    ]

    (bundle,) = _transform(processor, _lines(raw_row))

    observable = next(o for o in bundle if isinstance(o, DomainName))
    indicator = next(o for o in bundle if isinstance(o, Indicator))
    assert observable.description.startswith("Seen by another feed.\n\n### CSIS\n\n")
    assert "Old text." not in observable.description
    assert indicator.description.startswith("Analyst note.\n\n### CSIS\n\nCSIS Cyber")
    filters = processor.api.indicator.list.call_args.kwargs["filters"]
    assert filters["filters"][0]["values"] == [indicator.id]


# --- Changes-only runs (local snapshot) ---


@pytest.fixture
def make_diff_processor(make_processor, tmp_path):
    def _make(
        full_sync_period: timedelta = timedelta(days=7), namespace: str = "connector-a"
    ) -> FeedProcessor:
        processor = make_processor(["advanced"])
        processor.snapshots = SnapshotStore(
            str(tmp_path), namespace=namespace, settings_key="tlp=amber"
        )
        processor.full_sync_period = full_sync_period
        return processor

    return _make


def _run(processor: FeedProcessor, rows: list[dict]) -> list[str]:
    """Observable values sent by one run."""
    bundles = _transform(processor, _lines(*rows))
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

    assert _transform(processor, _lines(*_rows(raw_row, "a.example"))) == []


def test_row_that_failed_conversion_is_retried(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    convert = processor.converter.from_row
    processor.converter.from_row = MagicMock(side_effect=ValueError("rejected"))
    _run(processor, _rows(raw_row, "a.example"))

    processor.converter.from_row = convert

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_full_sync_period_resends_everything(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor(full_sync_period=timedelta(0))
    _run(processor, _rows(raw_row, "a.example"))

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_snapshot_from_other_settings_is_ignored(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    _run(processor, _rows(raw_row, "a.example"))
    processor.snapshots.settings_key = "tlp=red"

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]


def test_snapshots_are_namespaced_per_connector(make_diff_processor, raw_row) -> None:
    _run(make_diff_processor(namespace="connector-a"), _rows(raw_row, "a.example"))

    other = make_diff_processor(namespace="connector-b")

    assert _run(other, _rows(raw_row, "a.example")) == ["a.example"]


@pytest.mark.parametrize(
    "content",
    [
        b"not gzip",
        gzip.compress(b"{}" * 100)[:20],  # truncated
        gzip.compress(b"x" * 100)[:10] + b"\xff" * 30,  # damaged deflate (zlib.error)
    ],
)
def test_unreadable_snapshot_sends_the_full_feed(
    make_diff_processor, raw_row, content
) -> None:
    processor = make_diff_processor()
    processor.snapshots.cache_dir.mkdir(parents=True)
    (processor.snapshots.cache_dir / "advanced.json.gz").write_bytes(content)

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]
    processor.logger.warning.assert_called_once()


def test_snapshot_not_saved_when_a_bundle_fails(make_diff_processor, raw_row) -> None:
    processor = make_diff_processor()
    bundles = processor.transform(iter([("advanced", _lines(raw_row))]))

    next(bundles)  # bundle produced, but send() fails and never asks for more
    bundles.close()

    assert processor.snapshots.load("advanced") is None
    assert _run(processor, [raw_row]) == [raw_row["value"]]


def test_failed_snapshot_write_does_not_fail_the_run(
    make_diff_processor, raw_row, tmp_path
) -> None:
    processor = make_diff_processor()
    processor.snapshots.cache_dir = tmp_path / "file-not-dir"
    processor.snapshots.cache_dir.write_text("")

    assert _run(processor, _rows(raw_row, "a.example")) == ["a.example"]
    processor.logger.warning.assert_called_once()
