"""The ATT&CK label parsing and the matching of a technique to a MITRE attack pattern."""

from typing import Any

import pytest
from stix2 import MemoryStore
from stix2.v21 import AttackPattern

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import attack_pattern_values
from crowdstrike_indicator.transform.mitre_attack import mitre_attack_index


def pattern(name: str, mitre_id: str | None = None, **extra: Any) -> AttackPattern:
    references = (
        [{"source_name": "mitre-attack", "external_id": mitre_id}] if mitre_id else None
    )
    return AttackPattern(
        name=name, external_references=references, allow_custom=True, **extra
    )


def labelled(*names: str) -> CrowdStrikeIndicator:
    return CrowdStrikeIndicator.model_validate({"id": "domain_x", "indicator": "x", "last_updated": 1765000100, "labels": [{"name": n} for n in names]})


# --- label parsing


@pytest.mark.parametrize(
    "label, expected",
    [
        ("Mitre ATTCK/Command and Control/Data Obfuscation", ["Data Obfuscation"]),
        ("mitre att&ck/Execution/PowerShell", ["PowerShell"]),
        ("MITRE ATTACK/Execution/Command and Scripting Interpreter", ["Command and Scripting Interpreter"]),
        ("Mitre ATTCK/Execution/T1059.001 PowerShell", ["T1059.001"]),
        ("Mitre ATTCK/Execution/t1059 whatever", ["T1059"]),
        ("Mitre ATTCK/Execution", ["Execution"]),
        ("Mitre ATTCK/", []),
        ("Malware/Emotet", []),
    ],
)
def test_attack_pattern_values(label: str, expected: list[str]) -> None:
    assert attack_pattern_values(labelled(label)) == expected


def test_attack_pattern_values_once_each_case_aside() -> None:
    item = labelled(
        "Mitre ATTCK/Execution/PowerShell",
        "Mitre ATTCK/Other/powershell",
        "Mitre ATTCK/Execution/T1059.001",
    )
    assert attack_pattern_values(item) == ["PowerShell", "T1059.001"]


def test_indicator_without_attack_label_has_no_value() -> None:
    assert attack_pattern_values(labelled("MaliciousConfidence/High")) == []


# --- matching


def test_find_by_name_without_case_or_spaces() -> None:
    technique = pattern("Command and Scripting Interpreter", "T1059")
    index = mitre_attack_index(MemoryStore(stix_data=[technique]))
    assert index.find(" command and scripting interpreter ") == technique


def test_find_by_id() -> None:
    technique = pattern("PowerShell", "T1059.001")
    index = mitre_attack_index(MemoryStore(stix_data=[technique]))
    assert index.find("T1059.001") == technique
    assert index.find("t1059.001") == technique


def test_unknown_value_is_not_found() -> None:
    index = mitre_attack_index(MemoryStore(stix_data=[pattern("PowerShell", "T1059.001")]))
    assert index.find("Nothing") is None
    assert index.find("T9999") is None


def test_revoked_pattern_is_ignored() -> None:
    revoked = pattern("Old", "T1000", revoked=True)
    index = mitre_attack_index(MemoryStore(stix_data=[revoked]))
    assert index.find("Old") is None
    assert index.find("T1000") is None


def test_current_pattern_wins_over_a_revoked_one_of_the_same_name() -> None:
    revoked = pattern("Same", "T1000", revoked=True)
    current = pattern("Same", "T2000")
    index = mitre_attack_index(MemoryStore(stix_data=[revoked, current]))
    assert index.find("Same") == current


def test_pattern_reached_by_name_and_by_id_is_the_same_object() -> None:
    technique = pattern("PowerShell", "T1059.001")
    index = mitre_attack_index(MemoryStore(stix_data=[technique]))
    assert index.find("PowerShell") is index.find("T1059.001")


def test_index_is_built_once_per_store() -> None:
    store = MemoryStore(stix_data=[pattern("PowerShell", "T1059.001")])
    assert mitre_attack_index(store) is mitre_attack_index(store)
