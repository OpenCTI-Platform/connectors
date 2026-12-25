"""Parsing of the CAPEv2 report fields the connector turns into knowledge."""

import pytest


class TestGetTtpPairs:
    def test_current_cape_format_lists_ttps_per_signature(self, cape_module):
        """CAPEv2 now groups the ATT&CK IDs of a signature in a "ttps" list (#3062)."""
        report = {
            "ttps": [
                {"signature": "antivm_generic", "ttps": ["T1497", "T1082"], "mbcs": []},
                {"signature": "injection_rwx", "ttps": ["T1055"], "mbcs": []},
            ]
        }

        assert cape_module.get_ttp_pairs(report) == [
            ("antivm_generic", "T1497"),
            ("antivm_generic", "T1082"),
            ("injection_rwx", "T1055"),
        ]

    def test_legacy_cape_format_has_one_ttp_per_entry(self, cape_module):
        report = {"ttps": [{"signature": "antivm_generic", "ttp": "T1497"}]}

        assert cape_module.get_ttp_pairs(report) == [("antivm_generic", "T1497")]

    @pytest.mark.parametrize(
        "report",
        [
            {},
            {"ttps": None},
            {"ttps": []},
            {"ttps": [{"signature": "no_ttp"}]},
            {"ttps": [{"signature": "empty", "ttps": []}]},
            {"ttps": [{"ttps": ["T1497"]}]},
        ],
    )
    def test_entries_without_signature_or_id_give_nothing(self, cape_module, report):
        assert cape_module.get_ttp_pairs(report) == []


class TestGetDetectionFamilies:
    def test_current_cape_format_is_a_list_of_families(self, cape_module):
        """CAPEv2 now returns detections as [{"family": ..., "details": [...]}]."""
        detections = [
            {"family": "Formbook", "details": [{"Yara": "Formbook"}]},
            {"family": "AgentTesla", "details": [{"ClamAV": "Win.Trojan"}]},
        ]

        assert cape_module.get_detection_families(detections) == [
            "Formbook",
            "AgentTesla",
        ]

    def test_legacy_cape_format_is_a_string(self, cape_module):
        assert cape_module.get_detection_families("Formbook") == ["Formbook"]

    def test_duplicates_and_entries_without_family_are_dropped(self, cape_module):
        detections = [
            {"family": "Formbook", "details": []},
            {"family": "Formbook", "details": []},
            {"details": []},
            {"family": "", "details": []},
        ]

        assert cape_module.get_detection_families(detections) == ["Formbook"]

    @pytest.mark.parametrize("detections", [None, "", []])
    def test_no_detection_gives_no_family(self, cape_module, detections):
        assert cape_module.get_detection_families(detections) == []
