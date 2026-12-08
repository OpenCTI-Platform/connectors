from datetime import UTC, date, datetime

import pytest
from pydantic import ValidationError

from rosti_reports.models import RostiReport

RECORD = {
    "id": "r1xSdqAy",
    "title": "FortiMail Path Traversal Vulnerability Actively Exploited",
    "date": "2026-10-02",
    "url": "https://example.com/report",
    "last_updated": "2026-10-02T12:10:39Z",
    "count": {"iocs": 16, "yara_rules": 0, "mitre_ids": 0},
    "cve": [{"id": "CVE-2026-104286", "timestamp": "2026-10-01T20:17:24Z"}],
    "checksum": "944e089d7502ac89561db364fe60f63e",
}

FULL_RECORD = {
    "id": "r1xSdqAy",
    "title": "Campaign report",
    "last_updated": "2026-10-02T12:10:39Z",
    "date": "2026-10-02",
    "url": "https://example.com/report",
    "authors": ["Alice", "Bob"],
    "tags": ["apt", "phishing"],
    "checksum": "944e089d7502ac89561db364fe60f63e",
    "count": {"iocs": 1, "yara_rules": 1, "mitre_ids": 1},
    "source": {
        "id": "src1",
        "name": "Example Blog",
        "url": "https://example.com",
        "artwork": {"favicon": "https://example.com/f.ico", "logo": "https://example.com/l.png"},
        "status": {"active": False, "deactivated_at": "2026-09-01T00:00:00Z", "reason": "gone"},
        "stats": {"count": 42, "most_recent_date": "2026-10-01"},
    },
    "artwork": {"favicon": "https://example.com/f.ico", "logo": "https://example.com/l.png"},
    "mitre_ids": [{"id": "T1566", "description": "Phishing", "object_type": "techniques"}],
    "cve": [{"id": "CVE-2026-1", "description": "A flaw", "timestamp": "2026-10-01T20:17:24Z"}],
    "notes": [{"action": "hide_yara", "comment": "rules are wrong"}],
    "exports": [
        {
            "id": "e1",
            "filename": "r1xSdqAy.csv",
            "path": "reports/r1xSdqAy.csv",
            "bucket": "exports",
            "size": 1024,
            "timestamp": "2026-10-02T12:00:00Z",
            "type": {
                "id": "csv",
                "name": "CSV",
                "description": "Comma separated values",
                "mime_type": "text/csv",
                "extension": ".csv",
            },
            "category": "report-export",
            "tags": ["export"],
        }
    ],
    "iocs": [
        {
            "id": "i1",
            "type": "ip",
            "value": "192.0.2.1",
            "category": "network_activity",
            "date": "2026-10-02",
            "ids": True,
            "report": "r1xSdqAy",
            "comment": "C2 server",
            "tags": ["c2"],
            "risk": {"level": 2, "meaning": "low", "msg": "seen in a list", "disclaimer": "estimate"},
            "timestamp": "2026-10-02T12:00:00Z",
            "entity_ref": "e-1",
        }
    ],
    "yara_rules": [
        {
            "id": "y1",
            "name": "Rule_1",
            "rule": "rule Rule_1 { condition: true }",
            "filename": "rule_1.yar",
            "tags": ["loader"],
            "hash": "28c7580b266a467f4d07670f09e4d043",
            "keyword": "private",
            "report": "r1xSdqAy",
        }
    ],
}


def test_valid_record() -> None:
    report = RostiReport.model_validate(RECORD)

    assert report.id == "r1xSdqAy"
    assert report.title.startswith("FortiMail")
    assert report.last_updated.year == 2026
    assert report.count.iocs == 16
    assert report.iocs == []
    assert report.yara_rules == []
    assert not report.hide_yara


def test_valid_record_with_every_typed_field() -> None:
    report = RostiReport.model_validate(FULL_RECORD)

    assert report.date == date(2026, 10, 2)
    assert report.authors == ["Alice", "Bob"]
    assert report.tags == ["apt", "phishing"]
    assert report.checksum == "944e089d7502ac89561db364fe60f63e"
    assert report.count.mitre_ids == 1
    assert report.source is not None
    assert report.source.name == "Example Blog"
    assert report.source.artwork is not None and report.source.artwork.logo == "https://example.com/l.png"
    assert report.source.status is not None and report.source.status.active is False
    assert report.source.status.deactivated_at == datetime(2026, 9, 1, tzinfo=UTC)
    assert report.source.stats is not None and report.source.stats.most_recent_date == date(2026, 10, 1)
    assert report.artwork is not None and report.artwork.favicon == "https://example.com/f.ico"
    assert report.mitre_ids is not None and report.mitre_ids[0].object_type == "techniques"
    assert report.cve is not None and report.cve[0].timestamp == datetime(2026, 10, 1, 20, 17, 24, tzinfo=UTC)
    assert report.notes is not None and report.notes[0].comment == "rules are wrong"
    assert report.hide_yara
    assert report.exports is not None and report.exports[0].size == 1024
    assert report.exports[0].type is not None and report.exports[0].type.mime_type == "text/csv"
    ioc = report.iocs[0]
    assert ioc.date == date(2026, 10, 2)
    assert ioc.ids is True
    assert ioc.risk is not None and ioc.risk.level == 2 and ioc.risk.disclaimer == "estimate"
    assert ioc.timestamp == datetime(2026, 10, 2, 12, tzinfo=UTC)
    assert ioc.entity_ref == "e-1"
    rule = report.yara_rules[0]
    assert rule.hash == "28c7580b266a467f4d07670f09e4d043"
    assert rule.keyword == "private"
    assert rule.tags == ["loader"]
    for model in (report, report.source, report.mitre_ids[0], report.cve[0], report.exports[0], ioc, ioc.risk, rule):
        assert model.model_extra == {}


def test_valid_record_with_only_required_fields() -> None:
    report = RostiReport.model_validate(
        {
            "id": "r1",
            "title": "T",
            "last_updated": "2026-10-02T12:10:39Z",
            "iocs": [{"id": "i1", "type": "ip", "value": "192.0.2.1"}],
            "yara_rules": [{"id": "y1", "name": "R", "rule": "rule R { condition: true }"}],
        }
    )

    assert report.date is None and report.url is None and report.source is None
    assert report.count.iocs == 0
    assert report.mitre_ids is None and report.cve is None and report.notes is None
    assert report.iocs[0].risk is None and report.iocs[0].date is None and report.iocs[0].ids is None
    assert report.yara_rules[0].tags is None and report.yara_rules[0].hash is None


def test_missing_title_raises() -> None:
    record = {key: value for key, value in RECORD.items() if key != "title"}

    with pytest.raises(ValidationError):
        RostiReport.model_validate(record)


@pytest.mark.parametrize(
    ("key", "items"),
    [("iocs", [{"id": "i1", "type": "ip"}]), ("yara_rules", [{"id": "y1", "name": "R"}])],
)
def test_missing_required_nested_field_raises(key: str, items: list[dict[str, str]]) -> None:
    with pytest.raises(ValidationError):
        RostiReport.model_validate({**RECORD, key: items})


def test_unknown_field_is_kept() -> None:
    report = RostiReport.model_validate({**RECORD, "new_field": 1})

    assert report.model_extra == {"new_field": 1}


def test_enrichments_are_typed() -> None:
    report = RostiReport.model_validate(
        {
            **RECORD,
            "notes": [{"action": "hide_yara"}],
            "iocs": [{"id": "i1", "type": "ip", "value": "192.0.2.1", "ids": True, "extra": "x"}],
            "yara_rules": [{"id": "y1", "name": "Rule_1", "rule": "rule Rule_1 { condition: true }"}],
        }
    )

    assert report.hide_yara
    assert report.iocs[0].value == "192.0.2.1"
    assert report.iocs[0].ids is True
    assert report.iocs[0].model_extra == {"extra": "x"}
    assert report.yara_rules[0].name == "Rule_1"
