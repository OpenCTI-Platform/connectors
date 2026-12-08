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


def test_valid_record() -> None:
    report = RostiReport.model_validate(RECORD)

    assert report.id == "r1xSdqAy"
    assert report.title.startswith("FortiMail")
    assert report.last_updated.year == 2026
    assert report.count.iocs == 16
    assert report.iocs == []
    assert report.yara_rules == []
    assert not report.hide_yara


def test_missing_title_raises() -> None:
    record = {key: value for key, value in RECORD.items() if key != "title"}

    with pytest.raises(ValidationError):
        RostiReport.model_validate(record)


def test_unknown_field_is_kept() -> None:
    report = RostiReport.model_validate(RECORD)

    assert report.model_extra is not None
    assert report.model_extra["cve"][0]["id"] == "CVE-2026-104286"
    assert report.model_extra["checksum"] == "944e089d7502ac89561db364fe60f63e"


def test_enrichments_are_typed() -> None:
    report = RostiReport.model_validate(
        {
            **RECORD,
            "notes": [{"action": "hide_yara"}],
            "iocs": [{"id": "i1", "type": "ip", "value": "192.0.2.1", "ids": True}],
            "yara_rules": [{"id": "y1", "name": "Rule_1", "rule": "rule Rule_1 { condition: true }"}],
        }
    )

    assert report.hide_yara
    assert report.iocs[0].value == "192.0.2.1"
    assert report.iocs[0].model_extra == {"ids": True}
    assert report.yara_rules[0].name == "Rule_1"
