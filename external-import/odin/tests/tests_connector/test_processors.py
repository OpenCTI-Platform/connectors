"""Tests for the 0DIN data processors."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from connector import ConnectorState
from connector.client import ThreatFeedPage, ThreatFeedReport
from connector.converter import OdinConversionError
from connector.processors import (
    PublicDisclosuresProcessor,
    ThreatFeedProcessor,
)
from test_converter import make_public_page


def make_processor(processor_cls, settings):
    processor = processor_cls()
    processor.inject_dependencies(
        settings=settings,
        helper=MagicMock(),
        state=ConnectorState(),
    )
    processor.post_init()
    return processor


def test_public_processor_transform_yields_author_marking_and_objects(
    connector_settings, fake_logger
):
    processor = make_processor(PublicDisclosuresProcessor, connector_settings)
    processor.logger = fake_logger

    bundles = list(processor.transform(iter([make_public_page()])))

    assert len(bundles) == 1
    bundle = bundles[0]
    assert bundle[0]["id"] == "identity--7e3852d0-b29b-57cd-bc67-dd73d6b86806"
    assert bundle[1] is processor.tlp_marking
    assert len(bundle) > 4
    marking_id = processor.tlp_marking.id
    for obj in bundle:
        if isinstance(obj, dict):
            assert marking_id in obj["object_marking_refs"]
    vulnerability = next(
        obj
        for obj in bundle
        if isinstance(obj, dict) and obj.get("type") == "vulnerability"
    )
    assert vulnerability["modified"] == "2026-12-22T19:04:00.187104Z"
    assert vulnerability["description"] == "Long detail."
    assert any(
        extension.get("detail") == "Long detail."
        for extension in vulnerability["extensions"].values()
    )
    report = next(
        obj for obj in bundle if isinstance(obj, dict) and obj.get("type") == "report"
    )
    assert report["published"] == report["created"]
    assert any(
        isinstance(obj, dict) and obj.get("type") == "extension-definition"
        for obj in bundle
    )


def test_public_processor_vulnerability_description_falls_back_to_summary(
    connector_settings, fake_logger
):
    processor = make_processor(PublicDisclosuresProcessor, connector_settings)
    processor.logger = fake_logger
    page = make_public_page()
    vulnerability = next(obj for obj in page if obj.get("type") == "vulnerability")
    extension_id = next(iter(vulnerability["extensions"]))
    vulnerability["extensions"][extension_id]["detail"] = None

    bundles = list(processor.transform(iter([page])))
    transformed = next(
        obj
        for obj in bundles[0]
        if isinstance(obj, dict) and obj.get("type") == "vulnerability"
    )

    assert transformed["description"] == "A summary."


def test_public_processor_skips_malformed_report_item(connector_settings, fake_logger):
    processor = make_processor(PublicDisclosuresProcessor, connector_settings)
    processor.logger = fake_logger
    page = make_public_page()
    page.append({"type": "report"})
    page.append("not-an-object")

    bundles = list(processor.transform(iter([page])))

    assert len(bundles) == 1
    assert (
        sum(
            1
            for level, message, _ in fake_logger.records
            if level == "warning" and "malformed public" in message
        )
        == 2
    )


def test_public_processor_empty_feed_yields_nothing(connector_settings, fake_logger):
    processor = make_processor(PublicDisclosuresProcessor, connector_settings)
    processor.logger = fake_logger

    assert list(processor.transform(iter([]))) == []


def test_public_processor_collect_delegates_to_client(connector_settings):
    processor = make_processor(PublicDisclosuresProcessor, connector_settings)
    with patch.object(
        processor.client, "iter_public_disclosures", return_value=iter([[{"id": "1"}]])
    ) as iter_public:
        result = list(processor.collect())

    iter_public.assert_called_once()
    assert result == [[{"id": "1"}]]


def test_threat_feed_processor_requires_api_key(connector_settings_no_key):
    processor = ThreatFeedProcessor()
    processor.inject_dependencies(
        settings=connector_settings_no_key,
        helper=MagicMock(),
        state=ConnectorState(),
    )
    with pytest.raises(Exception) as err:
        processor.post_init()
    assert "ODIN_API_KEY" in str(err.value)


@pytest.mark.parametrize(
    "checkpoint",
    [
        datetime(2026, 3, 1, tzinfo=timezone.utc),
        None,
    ],
)
def test_threat_feed_processor_collect_uses_checkpoint_or_import_since(
    connector_settings, checkpoint
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    processor.state.threat_feed_last_updated = checkpoint
    processor.state.last_run = datetime(2026, 2, 1, tzinfo=timezone.utc)
    with patch.object(
        processor.client, "iter_threat_feed", return_value=iter([])
    ) as iter_feed:
        processor.collect()

    expected = checkpoint or connector_settings.odin.import_since
    assert iter_feed.call_args.kwargs["since"] == expected


def test_threat_feed_processor_collect_uses_import_since_on_first_run(
    connector_settings,
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    with patch.object(
        processor.client, "iter_threat_feed", return_value=iter([])
    ) as iter_feed:
        processor.collect()

    assert iter_feed.call_args.kwargs["since"] == connector_settings.odin.import_since


def test_threat_feed_processor_transform_updates_checkpoint_past_converted_items(
    connector_settings, fake_logger
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    processor.logger = fake_logger
    good = ThreatFeedReport(
        uuid="good",
        title="Good",
        disclosed_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    bad = ThreatFeedReport(
        uuid="bad",
        title="Bad",
        disclosed_at=datetime(2026, 1, 3, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 4, tzinfo=timezone.utc),
    )

    def convert(report):
        if report.uuid == "bad":
            raise OdinConversionError("bad item")
        return [MagicMock()]

    with patch.object(
        processor.converter, "convert_threat_feed_report", side_effect=convert
    ):
        bundles = list(processor.transform(iter([ThreatFeedPage(reports=[good, bad])])))

    assert len(bundles) == 1
    assert bundles[0][0] is processor.author
    assert bundles[0][1] is processor.tlp_marking
    assert processor.state.threat_feed_last_updated == datetime(
        2026, 1, 2, tzinfo=timezone.utc
    )
    assert any(
        level == "warning" and "threat feed report" in message
        for level, message, _ in fake_logger.records
    )


def test_threat_feed_processor_does_not_advance_past_earlier_failed_report(
    connector_settings, fake_logger
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    processor.logger = fake_logger
    baseline = datetime(2026, 1, 1, tzinfo=timezone.utc)
    processor.state.threat_feed_last_updated = baseline
    failed = ThreatFeedReport(
        uuid="failed",
        title="Failed",
        disclosed_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    succeeded = ThreatFeedReport(
        uuid="succeeded",
        title="Succeeded",
        disclosed_at=datetime(2026, 1, 4, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 4, tzinfo=timezone.utc),
    )

    def convert(report):
        if report.uuid == "failed":
            raise OdinConversionError("bad item")
        return [MagicMock()]

    with patch.object(
        processor.converter, "convert_threat_feed_report", side_effect=convert
    ):
        bundles = list(
            processor.transform(
                iter(
                    [
                        ThreatFeedPage(reports=[failed]),
                        ThreatFeedPage(reports=[succeeded]),
                    ]
                )
            )
        )

    assert len(bundles) == 1
    assert processor.state.threat_feed_last_updated == baseline


def test_threat_feed_processor_does_not_advance_past_validation_failure(
    connector_settings, fake_logger
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    processor.logger = fake_logger
    baseline = datetime(2026, 1, 1, tzinfo=timezone.utc)
    processor.state.threat_feed_last_updated = baseline
    succeeded = ThreatFeedReport(
        uuid="succeeded",
        title="Succeeded",
        disclosed_at=datetime(2026, 1, 4, tzinfo=timezone.utc),
        updated_at=datetime(2026, 1, 4, tzinfo=timezone.utc),
    )

    with patch.object(
        processor.converter,
        "convert_threat_feed_report",
        return_value=[MagicMock()],
    ):
        bundles = list(
            processor.transform(
                iter(
                    [
                        ThreatFeedPage(
                            reports=[succeeded],
                            failed_timestamps=[
                                datetime(2026, 1, 3, tzinfo=timezone.utc)
                            ],
                        )
                    ]
                )
            )
        )

    assert len(bundles) == 1
    assert processor.state.threat_feed_last_updated == baseline


def test_threat_feed_processor_empty_feed_yields_nothing(
    connector_settings, fake_logger
):
    processor = make_processor(ThreatFeedProcessor, connector_settings)
    processor.logger = fake_logger

    assert list(processor.transform(iter([]))) == []
    assert processor.state.threat_feed_last_updated is None
