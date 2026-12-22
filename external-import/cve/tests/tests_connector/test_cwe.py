import json

from tests.conftest import make_vulnerability
from tests.tests_connector.test_cvss_metrics import _build_converter_for_unit


def _weakness(source: str, *values: str) -> dict:
    return {
        "source": source,
        "type": "Secondary",
        "description": [{"lang": "en", "value": value} for value in values],
    }


def _convert(weaknesses: list) -> dict:
    converter = _build_converter_for_unit()
    vulnerability = make_vulnerability("CVE-2026-145863")
    vulnerability["cve"]["weaknesses"] = weaknesses
    stix_vulnerability = converter._vulnerability_to_stix2(vulnerability)
    return json.loads(stix_vulnerability.serialize())


def test_all_cwes_of_one_weakness_are_imported():
    """One weakness entry can list several CWEs in its description array."""
    stix_dict = _convert([_weakness("cna@vuldb.com", "CWE-74", "CWE-89")])

    assert stix_dict["x_opencti_cwe"] == ["CWE-74", "CWE-89"]


def test_cwe_after_nvd_placeholder_is_kept():
    """NVD-CWE-noinfo / NVD-CWE-Other first must not hide a real CWE."""
    stix_dict = _convert(
        [
            _weakness("nvd@nist.gov", "NVD-CWE-noinfo", "CWE-79"),
            _weakness("cna@example.com", "NVD-CWE-Other", "CWE-20"),
        ]
    )

    assert stix_dict["x_opencti_cwe"] == ["CWE-79", "CWE-20"]


def test_cwes_are_deduplicated_across_weaknesses():
    stix_dict = _convert(
        [
            _weakness("nvd@nist.gov", "CWE-89"),
            _weakness("cna@vuldb.com", "CWE-74", "CWE-89"),
        ]
    )

    assert stix_dict["x_opencti_cwe"] == ["CWE-89", "CWE-74"]


def test_only_placeholders_give_no_cwe():
    stix_dict = _convert([_weakness("nvd@nist.gov", "NVD-CWE-noinfo")])

    assert not stix_dict.get("x_opencti_cwe")


def test_no_weaknesses_does_not_set_cwe():
    stix_dict = _convert([])

    assert "x_opencti_cwe" not in stix_dict


def test_weakness_without_description_is_ignored():
    stix_dict = _convert(
        [{"source": "nvd@nist.gov", "type": "Primary"}, _weakness("x", "CWE-22")]
    )

    assert stix_dict["x_opencti_cwe"] == ["CWE-22"]
