import pytest
from pydantic import ValidationError

from cvelistv5_cve.models import CveRecord
from tests.fakes import record

RECORD = {**record("CVE-2024-12345"), "x_generator": {"engine": "Vulnogram 0.2"}}


def test_valid_record() -> None:
    cve = CveRecord.model_validate(RECORD)

    assert cve.id == "CVE-2024-12345"
    assert cve.cve_metadata.state == "PUBLISHED"
    assert cve.cve_metadata.date_updated is not None
    assert cve.cve_metadata.date_updated.year == 2026
    assert cve.containers["cna"]["descriptions"][0]["value"] == "A flaw."


def test_missing_cve_id_raises() -> None:
    metadata = {key: value for key, value in RECORD["cveMetadata"].items() if key != "cveId"}

    with pytest.raises(ValidationError):
        CveRecord.model_validate({**RECORD, "cveMetadata": metadata})


def test_missing_metadata_raises() -> None:
    with pytest.raises(ValidationError):
        CveRecord.model_validate({"containers": {}})


def test_unknown_field_is_kept() -> None:
    cve = CveRecord.model_validate(RECORD)

    assert cve.model_extra is not None
    assert cve.model_extra["x_generator"]["engine"] == "Vulnogram 0.2"
