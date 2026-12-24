"""Attack patterns of the ATT&CK labels, taken from the MITRE ATT&CK store, and their links."""

import logging
from pathlib import Path
from typing import Any

import pytest
from stix2 import Bundle, Filter, MemoryStore, parse

from crowdstrike_indicator.provider import CrowdStrikeIndicatorsDataProvider
from crowdstrike_indicator.transform import (
    IndicatorCreator,
    MitreAttackCreator,
    link_attack_patterns_to_indicator,
)
from crowdstrike_indicator.transform import mitre_attack
from tests.test_transform import indicator, links, of_type, run

FIXTURE = Path(__file__).parent / "fixtures" / "mitre_attack.json"


def mitre_store() -> MemoryStore:
    return MemoryStore(stix_data=parse(FIXTURE.read_text(), allow_custom=True))


def labelled(*names: str, **changes: Any) -> Any:
    labels = [{"name": name} for name in names]
    return indicator("full", labels=labels, **changes)


DATA_OBFUSCATION = "Mitre ATTCK/Command and Control/Data Obfuscation"


# --- creator


def test_pattern_is_mitres_own_object_unchanged() -> None:
    store = mitre_store()
    (pattern,) = MitreAttackCreator(store).transform(labelled(DATA_OBFUSCATION))
    (original,) = store.query([Filter("name", "=", "Data Obfuscation")])
    assert pattern == original
    assert pattern["id"] == "attack-pattern--ad255bfe-a9e6-4b52-a258-8d3462abe842"
    assert pattern["x_mitre_version"] == "1.2"


def test_pattern_found_by_technique_id() -> None:
    (pattern,) = MitreAttackCreator(mitre_store()).transform(
        labelled("Mitre ATTCK/Execution/T1059.001 PowerShell")
    )
    assert pattern["name"] == "PowerShell"


def test_unknown_technique_builds_nothing() -> None:
    assert MitreAttackCreator(mitre_store()).transform(labelled("Mitre ATTCK/Execution/Nope")) == []


def test_revoked_technique_builds_nothing() -> None:
    creator = MitreAttackCreator(mitre_store())
    assert creator.transform(labelled("Mitre ATTCK/Execution/Old Technique")) == []
    assert creator.transform(labelled("Mitre ATTCK/Execution/T1000")) == []


def test_one_pattern_reached_by_name_and_by_id_is_built_once() -> None:
    item = labelled("Mitre ATTCK/Execution/PowerShell", "Mitre ATTCK/Execution/T1059.001")
    assert len(MitreAttackCreator(mitre_store()).transform(item)) == 1


class UnreadableStore(MemoryStore):  # type: ignore[misc]
    def query(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the store must not be read")


def test_indicator_without_attack_label_does_not_read_the_store() -> None:
    creator = MitreAttackCreator(UnreadableStore())
    assert creator.transform(labelled("Malware/Emotet")) == []


def test_unsupported_indicator_type_builds_nothing() -> None:
    item = labelled(DATA_OBFUSCATION, type="username")
    assert MitreAttackCreator(UnreadableStore()).transform(item) == []


# --- link


def bundle_with_pattern(item: Any) -> Bundle:
    objects = [*IndicatorCreator().transform(item), *MitreAttackCreator(mitre_store()).transform(item)]
    return Bundle(objects=objects, allow_custom=True)


def test_indicator_indicates_its_pattern() -> None:
    item = labelled(DATA_OBFUSCATION)
    bundle = bundle_with_pattern(item)
    (rel,) = link_attack_patterns_to_indicator(item, bundle, mitre_store())
    assert rel["relationship_type"] == "indicates"
    assert rel["target_ref"] == of_type(bundle, "attack-pattern")[0]["id"]


def test_one_link_per_pattern_reached_twice() -> None:
    item = labelled("Mitre ATTCK/Execution/PowerShell", "Mitre ATTCK/Execution/T1059.001")
    bundle = bundle_with_pattern(item)
    assert len(link_attack_patterns_to_indicator(item, bundle, mitre_store())) == 1


def test_no_link_without_pattern_or_indicator() -> None:
    item = labelled(DATA_OBFUSCATION)
    store = mitre_store()
    assert link_attack_patterns_to_indicator(item, Bundle(objects=IndicatorCreator().transform(item)), store) == []
    patterns = MitreAttackCreator(store).transform(item)
    assert link_attack_patterns_to_indicator(item, Bundle(objects=patterns, allow_custom=True), store) == []


# --- provider


def test_provider_bundle_holds_the_pattern_and_its_link() -> None:
    bundle = run(labelled(DATA_OBFUSCATION))
    assert [p["name"] for p in of_type(bundle, "attack-pattern")] == ["Data Obfuscation"]
    assert ("evil.example", "Data Obfuscation") in links(bundle, "indicates")


def test_failed_load_keeps_the_rest_and_is_logged_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", str(tmp_path / "missing.json"))
    provider = CrowdStrikeIndicatorsDataProvider(client=None)  # type: ignore[arg-type]
    item = labelled(DATA_OBFUSCATION)

    with caplog.at_level(logging.WARNING):
        first, second = provider.transform(item), provider.transform(item)

    for bundle in (first, second):
        assert len(of_type(bundle, "indicator")) == 1
        assert of_type(bundle, "attack-pattern") == []
    assert len([r for r in caplog.records if "MITRE ATT&CK dataset unavailable" in r.message]) == 1


def test_the_store_is_scanned_once_across_several_elements(monkeypatch: pytest.MonkeyPatch) -> None:
    scans: list[int] = []
    real = mitre_attack._build

    def counting(store: MemoryStore) -> Any:
        scans.append(1)
        return real(store)

    monkeypatch.setattr(mitre_attack, "_build", counting)
    mitre_attack.mitre_attack_index.cache_clear()
    provider = CrowdStrikeIndicatorsDataProvider(client=None)  # type: ignore[arg-type]

    for _ in range(3):
        provider.transform(labelled(DATA_OBFUSCATION))

    assert len(scans) == 1
