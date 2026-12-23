"""Tests for CVEProcessor utility methods."""

from unittest.mock import MagicMock

import pytest
import stix2
from cve_processor import CVEProcessor
from pycti import Vulnerability


class TestNormalizeDate:
    def test_none_returns_none(self):
        assert CVEProcessor._normalize_date(None) is None

    def test_empty_string_returns_none(self):
        assert CVEProcessor._normalize_date("") is None

    def test_already_z_suffix_unchanged(self):
        assert (
            CVEProcessor._normalize_date("2024-01-15T10:00:00Z")
            == "2024-01-15T10:00:00Z"
        )

    def test_plus_zero_offset_normalized(self):
        assert (
            CVEProcessor._normalize_date("2024-01-15T10:00:00+00:00")
            == "2024-01-15T10:00:00Z"
        )

    def test_bare_datetime_gets_z_appended(self):
        assert (
            CVEProcessor._normalize_date("2024-01-15T10:00:00")
            == "2024-01-15T10:00:00Z"
        )


class TestExtractDescription:
    def test_english_description_preferred(self):
        cna = {
            "descriptions": [
                {"lang": "fr", "value": "Description en français"},
                {"lang": "en", "value": "English description"},
            ]
        }
        assert CVEProcessor._extract_description(cna) == "English description"

    def test_en_prefix_matches(self):
        cna = {"descriptions": [{"lang": "en-US", "value": "US English"}]}
        assert CVEProcessor._extract_description(cna) == "US English"

    def test_falls_back_to_first_entry(self):
        cna = {"descriptions": [{"lang": "fr", "value": "Seule description"}]}
        assert CVEProcessor._extract_description(cna) == "Seule description"

    def test_no_descriptions_returns_none(self):
        assert CVEProcessor._extract_description({}) is None
        assert CVEProcessor._extract_description({"descriptions": []}) is None


ORACLE_SENTENCE = (
    "Easily exploitable vulnerability allows unauthenticated attacker with "
    "network access via HTTP to compromise Oracle WebLogic Server."
)


def _problem_types(*descriptions: dict) -> dict:
    return {"problemTypes": [{"descriptions": [entry]} for entry in descriptions]}


class TestExtractCweIds:
    @pytest.mark.parametrize(
        "descriptions, expected",
        [
            (
                [{"cweId": "CWE-79", "description": "CWE-79 Cross-site Scripting"}],
                ["CWE-79"],
            ),
            ([{"description": "CWE-89 SQL Injection", "lang": "en"}], ["CWE-89"]),
            ([{"cweId": "CWE-20"}], ["CWE-20"]),
            ([{"description": "CWE-79, CWE-352"}], ["CWE-79", "CWE-352"]),
            (
                [{"cweId": "CWE-79", "description": "CWE-79, CWE-352"}],
                ["CWE-79", "CWE-352"],
            ),
            ([{"description": ORACLE_SENTENCE, "lang": "en"}], []),
            ([{"description": "n/a"}, {"description": None}], []),
            (
                [
                    {"cweId": "CWE-79", "description": "CWE-79 XSS"},
                    {"description": ORACLE_SENTENCE},
                    {"description": "CWE-79: XSS"},
                    {"cweId": "CWE-22", "description": "Path traversal"},
                ],
                ["CWE-79", "CWE-22"],
            ),
        ],
    )
    def test_returns_only_the_distinct_cwe_ids(self, descriptions, expected):
        cna = _problem_types(*descriptions)
        assert CVEProcessor._extract_cwe_ids(cna, []) == expected

    @pytest.mark.parametrize(
        "cna_description, expected",
        [
            ({"description": ORACLE_SENTENCE}, ["CWE-306"]),
            ({"cweId": "CWE-79"}, ["CWE-79"]),
        ],
    )
    def test_adp_is_used_only_when_the_cna_gives_no_cwe_id(
        self, cna_description, expected
    ):
        adp_containers = [
            {"title": "CVE Program Container"},
            _problem_types({"description": "CWE-noinfo Not enough information"}),
            _problem_types({"cweId": "CWE-306", "description": "CWE-306 Missing"}),
        ]
        cna = _problem_types(cna_description)
        assert CVEProcessor._extract_cwe_ids(cna, adp_containers) == expected

    def test_empty_problem_types(self):
        assert CVEProcessor._extract_cwe_ids({}, []) == []
        assert CVEProcessor._extract_cwe_ids({"problemTypes": []}, []) == []


class TestVulnerabilityWeaknesses:
    @staticmethod
    def _vulnerability(*descriptions: dict) -> dict:
        record = {
            "cveMetadata": {"cveId": "CVE-2026-0001"},
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "A vulnerability."}],
                    **_problem_types(*descriptions),
                }
            },
        }
        objects = CVEProcessor(MagicMock())._cve_record_to_stix(record)
        return next(o for o in objects if o["type"] == "vulnerability")

    def test_cwe_ids_are_the_labels_and_the_cwe_property(self):
        vulnerability = self._vulnerability(
            {"cweId": "CWE-79", "description": "CWE-79 Cross-site Scripting"},
            {"description": ORACLE_SENTENCE},
        )
        assert vulnerability["labels"] == ["CWE-79"]
        assert vulnerability["x_opencti_cwe"] == ["CWE-79"]

    def test_free_text_alone_adds_no_label_and_no_cwe_property(self):
        vulnerability = self._vulnerability({"description": ORACLE_SENTENCE})
        assert "labels" not in vulnerability
        assert "x_opencti_cwe" not in vulnerability


class TestExtractCpeVersion:
    def test_full_cpe_with_update(self):
        cpe = "cpe:2.3:a:vendor:product:1.0:update1:*:*:*:*:*:*"
        assert CVEProcessor._extract_cpe_version(cpe) == "1.0-update1"

    def test_full_cpe_without_update(self):
        cpe = "cpe:2.3:a:vendor:product:2.5:*:*:*:*:*:*:*"
        assert CVEProcessor._extract_cpe_version(cpe) == "2.5"

    def test_short_cpe(self):
        cpe = "cpe:2.3:a:vendor:product:3.0"
        assert CVEProcessor._extract_cpe_version(cpe) == "3.0"

    def test_very_short_cpe(self):
        cpe = "cpe:2.3:a:vendor"
        assert CVEProcessor._extract_cpe_version(cpe) == ""


class TestFormatVersion:
    def test_less_than(self):
        assert CVEProcessor._format_version({"lessThan": "2.0"}) == "<2.0"

    def test_less_than_or_equal(self):
        assert CVEProcessor._format_version({"lessThanOrEqual": "3.5"}) == "<=3.5"

    def test_exact_version(self):
        assert CVEProcessor._format_version({"version": "1.2.3"}) == "1.2.3"

    def test_empty_dict(self):
        assert CVEProcessor._format_version({}) == ""


class TestExtractFixedVersions:
    def test_less_than_upper_bound_is_a_fix(self):
        product = {
            "versions": [{"version": "1.0", "status": "affected", "lessThan": "1.25.5"}]
        }
        assert CVEProcessor._extract_fixed_versions(product) == ["1.25.5"]

    def test_less_than_or_equal_is_not_a_fix(self):
        product = {
            "versions": [
                {"version": "1.0", "status": "affected", "lessThanOrEqual": "1.4"}
            ]
        }
        assert CVEProcessor._extract_fixed_versions(product) == []

    def test_unaffected_version_is_a_fix(self):
        product = {
            "versions": [
                {"version": "2.3.1", "status": "affected"},
                {"version": "2.3.2", "status": "unaffected"},
            ]
        }
        assert CVEProcessor._extract_fixed_versions(product) == ["2.3.2"]

    def test_change_to_unaffected_is_a_fix(self):
        product = {
            "versions": [
                {
                    "version": "5.0",
                    "status": "affected",
                    "lessThan": "5.*",
                    "changes": [{"at": "5.0.3", "status": "unaffected"}],
                }
            ]
        }
        assert CVEProcessor._extract_fixed_versions(product) == ["5.0.3"]

    def test_wildcards_zero_and_git_are_skipped(self):
        product = {
            "versions": [
                {"version": "0", "status": "unaffected", "lessThan": "1.0"},
                {"version": "1.0", "status": "affected", "lessThan": "1.*"},
                {
                    "version": "abc123",
                    "status": "affected",
                    "lessThan": "def456",
                    "versionType": "git",
                },
            ]
        }
        assert CVEProcessor._extract_fixed_versions(product) == []

    def test_duplicates_are_removed(self):
        product = {
            "versions": [
                {"version": "1.0", "status": "affected", "lessThan": "1.2"},
                {"version": "1.2", "status": "unaffected"},
            ]
        }
        assert CVEProcessor._extract_fixed_versions(product) == ["1.2"]


class TestRemediatesRelationship:
    @staticmethod
    def _vulnerability():
        return stix2.Vulnerability(
            id=Vulnerability.generate_id("CVE-2026-0001"), name="CVE-2026-0001"
        )

    def test_fixed_version_writes_software_remediates_vulnerability(self):
        processor = CVEProcessor(MagicMock())
        vulnerability = self._vulnerability()
        product = {
            "vendor": "Acme",
            "product": "widget",
            "versions": [
                {"version": "1.0", "status": "affected", "lessThan": "1.25.5"}
            ],
        }
        objects = processor._build_affected_objects(product, vulnerability)

        softwares = {o["id"]: o for o in objects if o["type"] == "software"}
        remediates = [
            o
            for o in objects
            if o["type"] == "relationship" and o["relationship_type"] == "remediates"
        ]
        assert len(remediates) == 1
        fixed = softwares[remediates[0]["source_ref"]]
        assert fixed["version"] == "1.25.5"
        assert fixed["name"] == "widget 1.25.5"
        assert remediates[0]["target_ref"] == vulnerability.id
        # The affected range keeps its existing `has` relationship.
        has = [
            o
            for o in objects
            if o["type"] == "relationship" and o["relationship_type"] == "has"
        ]
        assert len(has) == 1
        assert softwares[has[0]["source_ref"]]["version"] == "<1.25.5"

    def test_cpes_path_also_writes_remediates(self):
        processor = CVEProcessor(MagicMock())
        product = {
            "vendor": "Acme",
            "product": "widget",
            "cpes": ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"],
            "versions": [{"version": "2.0", "status": "unaffected"}],
        }
        objects = processor._build_affected_objects(product, self._vulnerability())
        types = [o["relationship_type"] for o in objects if o["type"] == "relationship"]
        assert types.count("remediates") == 1

    def test_no_fix_named_writes_no_remediates(self):
        processor = CVEProcessor(MagicMock())
        product = {
            "vendor": "Acme",
            "product": "widget",
            "versions": [{"version": "1.0", "status": "affected"}],
        }
        objects = processor._build_affected_objects(product, self._vulnerability())
        assert not any(
            o["type"] == "relationship" and o["relationship_type"] == "remediates"
            for o in objects
        )


class TestPlaceholderAffectedEntries:
    """Placeholder vendor/product/version values never create a Software (#8883)."""

    @staticmethod
    def _record(vendor, product, version):
        return {
            "cveMetadata": {
                "cveId": "CVE-2026-75160",
                "datePublished": "2026-01-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "A flaw."}],
                    "affected": [
                        {
                            "vendor": vendor,
                            "product": product,
                            "versions": [{"version": version, "status": "affected"}],
                        }
                    ],
                }
            },
        }

    @staticmethod
    def _of_type(objects, stix_type):
        return [o for o in objects if o["type"] == stix_type]

    @staticmethod
    def _relationships(objects, relationship_type):
        return [
            o
            for o in objects
            if o["type"] == "relationship"
            and o["relationship_type"] == relationship_type
        ]

    def _vendor_names(self, objects):
        return {
            o["name"]
            for o in self._of_type(objects, "identity")
            if o["name"] != "The CVE Program"
        }

    def test_all_placeholder_record_writes_only_the_vulnerability(self):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record("n/a", "n/a", "n/a"))

        assert len(self._of_type(objects, "vulnerability")) == 1
        assert self._of_type(objects, "software") == []
        assert self._relationships(objects, "has") == []
        assert self._relationships(objects, "related-to") == []
        assert self._vendor_names(objects) == set()

    @pytest.mark.parametrize(
        "product",
        ["N/A", " n/a ", "", "-", "unknown", "unspecified", "Not Applicable", None],
    )
    def test_placeholder_product_writes_no_software(self, product):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record("n/a", product, "n/a"))

        assert len(self._of_type(objects, "vulnerability")) == 1
        assert self._of_type(objects, "software") == []
        assert self._relationships(objects, "has") == []
        assert self._vendor_names(objects) == set()

    def test_placeholder_product_with_real_vendor_writes_nothing(self):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record("acme", "n/a", "1.0"))

        assert self._of_type(objects, "software") == []
        assert self._relationships(objects, "has") == []
        assert self._vendor_names(objects) == set()

    @pytest.mark.parametrize("vendor", ["n/a", "Unknown", "", None])
    def test_placeholder_vendor_keeps_software_without_vendor(self, vendor):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record(vendor, "foo", "1.2"))

        softwares = self._of_type(objects, "software")
        assert len(softwares) == 1
        assert softwares[0]["name"] == "foo 1.2"
        assert softwares[0]["version"] == "1.2"
        assert "vendor" not in softwares[0]
        has = self._relationships(objects, "has")
        assert len(has) == 1
        assert has[0]["source_ref"] == softwares[0]["id"]
        assert self._relationships(objects, "related-to") == []
        assert self._vendor_names(objects) == set()

    @pytest.mark.parametrize("version", ["n/a", "N/A", "unknown", "-", ""])
    def test_placeholder_version_is_unspecified(self, version):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record("acme", "foo", version))

        softwares = self._of_type(objects, "software")
        assert len(softwares) == 1
        assert softwares[0]["name"] == "foo"
        assert softwares[0]["version"] == "unspecified"
        assert softwares[0]["vendor"] == "acme"
        assert len(self._relationships(objects, "has")) == 1
        assert self._vendor_names(objects) == {"acme"}

    def test_real_entry_is_unchanged(self):
        processor = CVEProcessor(MagicMock())
        objects = processor._cve_record_to_stix(self._record("Acme", "widget", "2.0"))

        softwares = self._of_type(objects, "software")
        assert [(s["name"], s["version"], s["vendor"]) for s in softwares] == [
            ("widget 2.0", "2.0", "Acme")
        ]
        assert len(self._relationships(objects, "has")) == 1
        assert len(self._relationships(objects, "related-to")) == 1

    def test_placeholder_product_writes_no_remediates(self):
        processor = CVEProcessor(MagicMock())
        vulnerability = stix2.Vulnerability(
            id=Vulnerability.generate_id("CVE-2026-0002"), name="CVE-2026-0002"
        )
        product = {
            "vendor": "n/a",
            "product": "n/a",
            "versions": [{"version": "1.0", "status": "affected", "lessThan": "2.0"}],
        }
        assert processor._build_remediating_objects(product, None, vulnerability) == []

    def test_placeholder_vendor_remediates_without_vendor(self):
        processor = CVEProcessor(MagicMock())
        vulnerability = stix2.Vulnerability(
            id=Vulnerability.generate_id("CVE-2026-0003"), name="CVE-2026-0003"
        )
        product = {
            "vendor": "n/a",
            "product": "widget",
            "versions": [{"version": "1.0", "status": "affected", "lessThan": "2.0"}],
        }
        objects = processor._build_affected_objects(product, vulnerability)

        remediates = self._relationships(objects, "remediates")
        assert len(remediates) == 1
        assert self._relationships(objects, "related-to") == []
        assert self._vendor_names(objects) == set()
