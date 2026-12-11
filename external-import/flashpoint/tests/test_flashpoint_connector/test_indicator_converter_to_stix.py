from datetime import timedelta
from unittest.mock import Mock

import pytest
from connectors_sdk.models import (
    URL,
    AttackPattern,
    AutonomousSystem,
    DomainName,
    EmailAddress,
    File,
    Indicator,
    IntrusionSet,
    IPV4Address,
    IPV6Address,
    Malware,
    Note,
    Organization,
    Relationship,
    Sighting,
    Text,
)
from connectors_sdk.models.enums import RelationshipType
from flashpoint_connector.indicator_converter_to_stix import IndicatorConverterToStix
from flashpoint_connector.indicator_filter import Verdict


def _build_converter(
    import_extracted_config_domains_urls: bool = False,
    import_attack_patterns: bool = True,
    exclude_types: list[str] | None = None,
    import_related_iocs: bool = True,
    min_verdict: str | None = None,
    keep_no_verdict: bool = False,
    max_age: timedelta | None = None,
    require_attribution: bool = False,
) -> IndicatorConverterToStix:
    helper = Mock()
    helper.connector_logger = Mock()
    return IndicatorConverterToStix(
        helper=helper,
        import_extracted_config_domains_urls=import_extracted_config_domains_urls,
        import_attack_patterns=import_attack_patterns,
        exclude_types=exclude_types,
        import_related_iocs=import_related_iocs,
        min_verdict=min_verdict,
        keep_no_verdict=keep_no_verdict,
        max_age=max_age,
        require_attribution=require_attribution,
    )


def _build_extracted_config(value: str, tags: list[str] | None = None) -> dict:
    sighting = {
        "id": "sight-ec-001",
        "source": "flashpoint_extraction",
        "sighted_at": "2026-03-06T11:00:00Z",
        "tags": tags or ["extracted_config:true", "malware:mirai", "type:botnet"],
    }
    return {
        "id": "ind-ec-001",
        "type": "extracted_config",
        "value": value,
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "score": {"value": "informational"},
        "sightings": [sighting],
        "latest_sighting": sighting,
    }


def test_convert_extracted_config_should_not_create_indicator_or_text():
    converter = _build_converter()
    indicator = _build_extracted_config('{"type": "botnet", "Domains": "tyzoh.us"}')

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, (Indicator, Text)) for obj in octi_objects)


def test_convert_extracted_config_should_create_malware_observables_and_relationships():
    converter = _build_converter(import_extracted_config_domains_urls=True)
    indicator = _build_extracted_config(
        '{"type": "botnet", "Domains": "mir.anonplus.org,rep.anonplus.org"}'
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    malwares = [obj for obj in octi_objects if isinstance(obj, Malware)]
    domains = [obj for obj in octi_objects if isinstance(obj, DomainName)]
    communicates_with = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship)
        and obj.type == RelationshipType.COMMUNICATES_WITH
    ]
    assert [malware.name for malware in malwares] == ["mirai"]
    assert sorted(domain.value for domain in domains) == [
        "mir.anonplus.org",
        "rep.anonplus.org",
    ]
    assert len(communicates_with) == 2


def test_convert_extracted_config_should_handle_host_key_variants_and_lists():
    converter = _build_converter(import_extracted_config_domains_urls=True)
    indicator = _build_extracted_config(
        '{"HOSTS": "Example.COM,,example.com", "ip": ["162.216.243.56"], '
        '"gateway": ["172.86.117.36"], "urls": ["http://example.net/c"], '
        '"Server": "not a host"}',
        tags=["malware:strrat", "type:trojan"],
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    domains = [obj.value for obj in octi_objects if isinstance(obj, DomainName)]
    ips = [obj.value for obj in octi_objects if isinstance(obj, IPV4Address)]
    urls = [obj.value for obj in octi_objects if isinstance(obj, URL)]
    assert domains == ["example.com"]
    assert sorted(ips) == ["162.216.243.56", "172.86.117.36"]
    assert urls == ["http://example.net/c"]


def test_convert_extracted_config_should_keep_parameters_in_note():
    converter = _build_converter(import_extracted_config_domains_urls=True)
    indicator = _build_extracted_config(
        '{"Ports": "443,80", "Mutex": "DcRatMutex_x", "Empty": "", '
        '"Hosts": ["example.com"], "type": "trojan"}',
        tags=["malware:dcrat"],
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    note = octi_objects[0]
    assert isinstance(note, Note)
    assert "- **Ports**: `443,80`" in note.content
    assert "- **Mutex**: `DcRatMutex_x`" in note.content
    assert "Empty" not in note.content
    assert "Hosts" not in note.content
    assert {obj.id for obj in note.objects} == {
        obj.id for obj in octi_objects if isinstance(obj, (Malware, DomainName))
    }


def test_convert_extracted_config_should_skip_domains_and_urls_by_default():
    converter = _build_converter()
    indicator = _build_extracted_config(
        '{"Hosts": ["example.com", "203.0.113.10"], "urls": ["http://example.net/c"]}',
        tags=["malware:strrat", "type:trojan"],
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, (DomainName, URL)) for obj in octi_objects)
    ips = [obj.value for obj in octi_objects if isinstance(obj, IPV4Address)]
    assert ips == ["203.0.113.10"]


def test_convert_extracted_config_should_read_c2s_keys_and_flag_dga_domains():
    converter = _build_converter(import_extracted_config_domains_urls=True)
    indicator = _build_extracted_config(
        '{"C2s": ["http://203.0.113.5/gate.php"], '
        '"dga_c2s": ["https://dga.example.org", "https://203.0.113.9/"]}',
        tags=["malware:prometai", "type:trojan"],
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    urls = [obj.value for obj in octi_objects if isinstance(obj, URL)]
    domains = [obj for obj in octi_objects if isinstance(obj, DomainName)]
    ips = [obj for obj in octi_objects if isinstance(obj, IPV4Address)]
    assert urls == ["http://203.0.113.5/gate.php"]
    assert [domain.value for domain in domains] == ["dga.example.org"]
    assert "dga" in domains[0].labels
    assert [ip.value for ip in ips] == ["203.0.113.9"]
    assert "dga" in ips[0].labels
    assert "dga" not in next(obj for obj in octi_objects if isinstance(obj, URL)).labels


def test_convert_extracted_config_note_id_should_be_deterministic():
    converter = _build_converter(import_extracted_config_domains_urls=True)
    first = _build_extracted_config(
        '{"Ports": "443", "lst": ["b", "a"], "Hosts": ["example.com"]}',
        tags=["malware:dcrat"],
    )
    second = _build_extracted_config(
        '{"lst": ["a", "b"], "Hosts": ["example.com"], "Ports": "443"}',
        tags=["malware:dcrat"],
    )

    first_note = converter.convert_indicator_to_stix(first)[0]
    second_note = converter.convert_indicator_to_stix(second)[0]

    assert first_note.created is None
    assert first_note.content == second_note.content
    assert first_note.to_stix2_object().id == second_note.to_stix2_object().id


def test_convert_extracted_config_should_skip_invalid_json():
    converter = _build_converter()

    assert (
        converter.convert_indicator_to_stix(_build_extracted_config("not json")) == []
    )
    assert converter.convert_indicator_to_stix(_build_extracted_config("[1, 2]")) == []


def test_convert_extracted_config_should_return_nothing_without_malware_or_hosts():
    converter = _build_converter()
    indicator = _build_extracted_config('{"Ports": "443"}', tags=["type:trojan"])

    assert converter.convert_indicator_to_stix(indicator) == []


def test_convert_indicator_to_stix_should_use_md5_pattern_for_file_hash():
    converter = _build_converter()
    md5_hash = "44d88612fea8a8f36de82e1278abb02f"
    indicator = {
        "id": "ind-file-md5",
        "type": "file",
        "value": md5_hash,
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert "hashes.MD5" in indicator_obj.pattern
    assert "hashes.'SHA-256'" not in indicator_obj.pattern


def test_convert_indicator_to_stix_should_use_sha1_pattern_for_file_hash():
    converter = _build_converter()
    sha1_hash = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    indicator = {
        "id": "ind-file-sha1",
        "type": "file",
        "value": sha1_hash,
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert (
        "hashes.'SHA-1'" in indicator_obj.pattern
        or "hashes.SHA-1" in indicator_obj.pattern
    )
    assert "hashes.'SHA-256'" not in indicator_obj.pattern


def test_convert_indicator_to_stix_should_use_sha256_pattern_for_file_hash():
    converter = _build_converter()
    sha256_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    indicator = {
        "id": "ind-file-sha256",
        "type": "file",
        "value": sha256_hash,
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert (
        "hashes.'SHA-256'" in indicator_obj.pattern
        or "hashes.SHA-256" in indicator_obj.pattern
    )


def test_convert_indicator_to_stix_should_return_empty_for_unknown_type():
    converter = _build_converter()
    indicator = {
        "id": "ind-fallback-001",
        "ioc_type": "ipv4",
        "ioc_value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) == 0


def test_convert_indicator_to_stix_should_build_email_observable_and_relationship():
    converter = _build_converter()
    indicator = {
        "id": "ind-email-001",
        "type": "email",
        "value": "user@example.com",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert any(isinstance(obj, EmailAddress) for obj in octi_objects)
    assert any(
        isinstance(obj, Relationship) and obj.type == RelationshipType.BASED_ON
        for obj in octi_objects
    )


def _build_mitre_indicator(
    value: str = "198.51.100.10", tags: list[str] | None = None
) -> dict:
    return {
        "id": f"ind-mitre-{value}",
        "type": "ipv4",
        "value": value,
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {
            "id": f"sight-{value}",
            "source": "flashpoint_detection",
            "sighted_at": "2026-03-06T11:30:00Z",
            "tags": tags if tags is not None else [],
        },
        "mitre_attack_ids": [
            {
                "id": "T1059",
                "name": "Command and Scripting Interpreter",
                "tactic": "Execution",
            },
            {"id": "T1125", "name": "Video Capture", "tactic": "Collection"},
        ],
    }


def _relationships(octi_objects: list, rel_type: RelationshipType) -> list:
    return [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == rel_type
    ]


def test_convert_indicator_to_stix_should_not_link_indicator_to_attack_patterns():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["malware:darkcomet", "actor:apt41"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(
        isinstance(rel.target, AttackPattern)
        for rel in _relationships(octi_objects, RelationshipType.INDICATES)
    )


def test_convert_indicator_to_stix_should_attach_attack_patterns_to_malware():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["malware:darkcomet", "infrastructure:c2"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    uses = _relationships(octi_objects, RelationshipType.USES)
    assert len(uses) == 2
    assert all(isinstance(rel.source, Malware) for rel in uses)
    assert {rel.source.name for rel in uses} == {"darkcomet"}
    assert {rel.target.mitre_id for rel in uses} == {"T1059", "T1125"}


def test_convert_indicator_to_stix_should_attach_attack_patterns_to_actor_without_malware():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["actor:sandworm"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    uses = _relationships(octi_objects, RelationshipType.USES)
    assert len(uses) == 2
    assert all(isinstance(rel.source, IntrusionSet) for rel in uses)
    assert {rel.source.name for rel in uses} == {"sandworm"}


def test_convert_indicator_to_stix_should_prefer_malware_over_actor_for_attack_patterns():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["malware:cobaltstrike", "actor:apt41"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    uses = _relationships(octi_objects, RelationshipType.USES)
    assert len(uses) == 2
    assert all(isinstance(rel.source, Malware) for rel in uses)


def test_convert_indicator_to_stix_should_drop_attack_patterns_with_several_families():
    """The techniques are the profile of only one family, which is not identified."""
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["malware:cobaltstrike", "malware:dcrat"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, AttackPattern) for obj in octi_objects)
    assert not _relationships(octi_objects, RelationshipType.USES)
    assert len(_relationships(octi_objects, RelationshipType.INDICATES)) == 2


def test_convert_indicator_to_stix_should_skip_attack_patterns_when_disabled():
    converter = _build_converter(import_attack_patterns=False)
    indicator = _build_mitre_indicator(tags=["malware:darkcomet"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, AttackPattern) for obj in octi_objects)
    assert not _relationships(octi_objects, RelationshipType.USES)
    assert any(isinstance(obj, Malware) for obj in octi_objects)


def test_convert_indicator_to_stix_should_drop_attack_patterns_without_owner():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["infrastructure:c2"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, AttackPattern) for obj in octi_objects)
    assert not _relationships(octi_objects, RelationshipType.USES)


def test_convert_indicator_to_stix_should_not_copy_indicator_labels_on_attack_patterns():
    converter = _build_converter()
    indicator = _build_mitre_indicator(tags=["malware:darkcomet", "infrastructure:c2"])

    octi_objects = converter.convert_indicator_to_stix(indicator)

    attack_patterns = [obj for obj in octi_objects if isinstance(obj, AttackPattern)]
    assert len(attack_patterns) == 2
    assert all(not attack_pattern.labels for attack_pattern in attack_patterns)


def test_convert_indicator_to_stix_should_produce_same_uses_for_same_family():
    converter = _build_converter()
    first = converter.convert_indicator_to_stix(
        _build_mitre_indicator("198.51.100.10", ["malware:cobaltstrike"])
    )
    second = converter.convert_indicator_to_stix(
        _build_mitre_indicator("198.51.100.11", ["malware:cobaltstrike"])
    )

    first_ids = {rel.id for rel in _relationships(first, RelationshipType.USES)}
    second_ids = {rel.id for rel in _relationships(second, RelationshipType.USES)}
    assert len(first_ids) == 2
    assert first_ids == second_ids


def test_convert_indicator_to_stix_should_not_create_sighting():
    """Sightings are disabled because sighting sources are not real organizations."""
    converter = _build_converter()
    indicator = {
        "id": "ind-sighting-001",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {
            "id": "sight-001",
            "source": "flashpoint_detection",
            "sighted_at": "2026-03-06T11:30:00Z",
            "description": "Observation: sample",
        },
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    sighting_objects = [obj for obj in octi_objects if isinstance(obj, Sighting)]
    assert len(sighting_objects) == 0
    assert not any(
        isinstance(obj, Organization) and obj.name == "flashpoint_detection"
        for obj in octi_objects
    )


def test_convert_indicator_to_stix_should_create_malware_from_sighting_tags():
    converter = _build_converter()
    indicator = {
        "id": "ind-tag-malware-001",
        "type": "file",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-m-001",
                "source": "flashpoint_extraction",
                "sighted_at": "2026-03-06T11:00:00Z",
                "tags": [
                    "extracted_config:true",
                    "malware:cobaltstrike",
                    "source:flashpoint_extraction",
                    "type:backdoor",
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    malware_objects = [obj for obj in octi_objects if isinstance(obj, Malware)]
    assert len(malware_objects) == 1
    assert malware_objects[0].name == "cobaltstrike"
    assert malware_objects[0].is_family is True

    indicates_malware = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship)
        and obj.type == RelationshipType.INDICATES
        and isinstance(obj.target, Malware)
    ]
    assert len(indicates_malware) == 1


def test_convert_indicator_to_stix_should_create_intrusion_set_from_sighting_tags():
    converter = _build_converter()
    indicator = {
        "id": "ind-tag-actor-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {
            "id": "sight-a-001",
            "source": "flashpoint_detection",
            "sighted_at": "2026-03-06T11:30:00Z",
            "tags": [
                "actor:apt29",
                "malware:cobaltstrike",
                "source:flashpoint_detection",
            ],
        },
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    intrusion_set_objects = [
        obj for obj in octi_objects if isinstance(obj, IntrusionSet)
    ]
    assert len(intrusion_set_objects) == 1
    assert intrusion_set_objects[0].name == "apt29"

    malware_objects = [obj for obj in octi_objects if isinstance(obj, Malware)]
    assert len(malware_objects) == 1
    assert malware_objects[0].name == "cobaltstrike"

    indicates_rels = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == RelationshipType.INDICATES
    ]
    assert len(indicates_rels) >= 2


def test_convert_indicator_to_stix_should_add_malware_description_from_html():
    converter = _build_converter()
    indicator = {
        "id": "ind-mw-desc-001",
        "type": "file",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "malware_description": "<p>A <b>backdoor</b> trojan used by APT groups.</p>",
        "sightings": [
            {
                "id": "sight-desc-001",
                "source": "flashpoint_extraction",
                "sighted_at": "2026-03-06T11:00:00Z",
                "tags": ["malware:cobaltstrike"],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    malware_objects = [obj for obj in octi_objects if isinstance(obj, Malware)]
    assert len(malware_objects) == 1
    assert malware_objects[0].description == "A backdoor trojan used by APT groups."


@pytest.mark.parametrize("placeholder", ["N/A", "n/a", " N/A ", "<p>N/A</p>"])
def test_convert_indicator_to_stix_should_ignore_placeholder_malware_description(
    placeholder,
):
    """The "N/A" placeholder must not become the description of the Malware."""
    converter = _build_converter()
    indicator = {
        "id": "ind-mw-desc-na",
        "type": "file",
        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "malware_description": placeholder,
        "sightings": [
            {
                "id": "sight-desc-na",
                "source": "flashpoint_extraction",
                "sighted_at": "2026-03-06T11:00:00Z",
                "tags": ["malware:cobaltstrike"],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    malware_objects = [obj for obj in octi_objects if isinstance(obj, Malware)]
    assert len(malware_objects) == 1
    assert malware_objects[0].description is None


def test_resolve_malware_description_keeps_real_text_containing_na():
    """Only the whole placeholder is dropped, not a description mentioning it."""
    assert (
        IndicatorConverterToStix._resolve_malware_description(
            {"malware_description": "Loader, N/A for macOS."}
        )
        == "Loader, N/A for macOS."
    )


def test_convert_indicator_to_stix_should_add_ignite_url_as_external_reference():
    converter = _build_converter()
    indicator = {
        "id": "ind-ignite-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "platform_urls": {
            "ignite": "https://app.flashpoint.io/indicators/simple/abc123",
        },
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    ext_refs = indicator_obj.external_references or []
    ignite_refs = [ref for ref in ext_refs if ref.source_name == "Flashpoint Ignite"]
    assert len(ignite_refs) == 1
    assert ignite_refs[0].url == "https://app.flashpoint.io/indicators/simple/abc123"


def test_convert_indicator_to_stix_should_create_related_iocs_with_related_to():
    converter = _build_converter()
    indicator = {
        "id": "ind-related-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-rel-001",
                "source": "flashpoint_detection",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {
                        "type": "file",
                        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    },
                    {"type": "domain", "value": "related.example.com"},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    related_to_rels = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
    ]
    assert len(related_to_rels) == 2

    file_objects = [obj for obj in octi_objects if isinstance(obj, File)]
    assert len(file_objects) == 1

    domain_objects = [
        obj
        for obj in octi_objects
        if isinstance(obj, DomainName) and obj.value == "related.example.com"
    ]
    assert len(domain_objects) == 1


def test_convert_indicator_to_stix_should_not_import_related_iocs_when_disabled():
    converter = _build_converter(import_related_iocs=False)
    indicator = {
        "id": "ind-related-disabled-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-rel-disabled-001",
                "source": "flashpoint_detection",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {"type": "domain", "value": "related.example.com"},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert octi_objects[0].name == "example.org"
    assert not any(isinstance(obj, Indicator) for obj in octi_objects[1:])
    assert not any(
        isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
        for obj in octi_objects
    )


def test_convert_indicator_to_stix_should_ignore_extracted_config_related_ioc():
    converter = _build_converter()
    indicator = {
        "id": "ind-related-ec-001",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-rel-ec-001",
                "source": "flashpoint_detection",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {"type": "extracted_config", "value": '{"c2":"evil.example.com"}'},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert not any(isinstance(obj, (Text, Indicator)) for obj in octi_objects[1:])
    assert not any(
        isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
        for obj in octi_objects
    )


def test_convert_indicator_to_stix_should_handle_tactics_plural():
    converter = _build_converter()
    indicator = {
        "id": "ind-tactics-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {
            "id": "sight-tactics-001",
            "source": "flashpoint_detection",
            "sighted_at": "2026-03-06T11:30:00Z",
            "tags": ["malware:emotet"],
        },
        "mitre_attack_ids": [
            {
                "id": "T1071",
                "name": "Application Layer Protocol",
                "tactics": ["Command and Control", "Exfiltration"],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    attack_pattern_objects = [
        obj for obj in octi_objects if isinstance(obj, AttackPattern)
    ]
    assert len(attack_pattern_objects) == 1

    kill_chain_phases = attack_pattern_objects[0].kill_chain_phases or []
    phase_names = [phase.phase_name for phase in kill_chain_phases]
    assert "command-and-control" in phase_names
    assert "exfiltration" in phase_names
    assert len(phase_names) == 2


def test_parse_datetime_returns_none_for_invalid_string():
    result = IndicatorConverterToStix._parse_datetime("not-a-date")
    assert result is None


def test_parse_datetime_returns_none_for_empty_string():
    result = IndicatorConverterToStix._parse_datetime("")
    assert result is None


def test_parse_datetime_returns_none_for_none():
    result = IndicatorConverterToStix._parse_datetime(None)
    assert result is None


def test_extract_ioc_value_file_hash_fallback():
    indicator = {"hashes": {"sha256": "abc123"}}
    result = IndicatorConverterToStix._extract_ioc_value(indicator, "file")
    assert result == "abc123"


def test_extract_ioc_value_file_hash_fallback_sha1():
    indicator = {"hashes": {"sha1": "def456"}}
    result = IndicatorConverterToStix._extract_ioc_value(indicator, "file")
    assert result == "def456"


def test_extract_ioc_value_file_hash_fallback_md5():
    indicator = {"hashes": {"md5": "aabb"}}
    result = IndicatorConverterToStix._extract_ioc_value(indicator, "file")
    assert result == "aabb"


def test_extract_ioc_value_file_no_hashes_returns_none():
    indicator = {}
    result = IndicatorConverterToStix._extract_ioc_value(indicator, "file")
    assert result is None


def test_extract_ioc_value_non_file_no_value_returns_none():
    indicator = {}
    result = IndicatorConverterToStix._extract_ioc_value(indicator, "ipv4")
    assert result is None


def test_extract_file_ioc_from_hashes_dict_sha256():
    indicator = {"hashes": {"sha256": "a" * 64}}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.SHA-256", "a" * 64)


def test_extract_file_ioc_from_hashes_dict_sha1():
    indicator = {"hashes": {"sha1": "b" * 40}}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.SHA-1", "b" * 40)


def test_extract_file_ioc_from_hashes_dict_md5():
    indicator = {"hashes": {"md5": "c" * 32}}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.MD5", "c" * 32)


def test_extract_file_ioc_md5_prefix():
    indicator = {"value": "md5:44d88612fea8a8f36de82e1278abb02f"}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.MD5", "44d88612fea8a8f36de82e1278abb02f")


def test_extract_file_ioc_sha1_prefix():
    indicator = {"value": "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709"}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.SHA-1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")


def test_extract_file_ioc_sha256_prefix():
    indicator = {"value": "sha256:" + "a" * 64}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("hashes.SHA-256", "a" * 64)


def test_extract_file_ioc_filename_fallback():
    indicator = {"value": "malware.exe"}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result == ("name", "malware.exe")


def test_extract_file_ioc_returns_none_when_empty():
    indicator = {}
    result = IndicatorConverterToStix._extract_file_ioc(indicator)
    assert result is None


def test_convert_asn_indicator():
    converter = _build_converter()
    indicator = {
        "id": "ind-asn-001",
        "type": "asn",
        "value": "AS12345",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) > 0
    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert "autonomous-system:number" in indicator_obj.pattern
    as_objects = [obj for obj in octi_objects if isinstance(obj, AutonomousSystem)]
    assert len(as_objects) == 1
    assert as_objects[0].number == 12345


def test_convert_asn_indicator_invalid_number():
    converter = _build_converter()
    indicator = {
        "id": "ind-asn-bad",
        "type": "asn",
        "value": "ASnotanumber",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)
    assert len(octi_objects) == 0


def test_convert_ipv6_indicator():
    converter = _build_converter()
    indicator = {
        "id": "ind-ipv6-001",
        "type": "ipv6",
        "value": "2001:db8::1",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) > 0
    assert any(isinstance(obj, IPV6Address) for obj in octi_objects)


def test_convert_url_indicator():
    converter = _build_converter()
    indicator = {
        "id": "ind-url-001",
        "type": "url",
        "value": "https://example.com/malicious",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) > 0
    assert any(isinstance(obj, URL) for obj in octi_objects)


def test_convert_domain_with_invalid_value_returns_empty():
    converter = _build_converter()
    indicator = {
        "id": "ind-domain-bad",
        "type": "domain",
        "value": "not a domain!",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)
    assert len(octi_objects) == 0
    converter.helper.connector_logger.warning.assert_called_once()


def test_convert_file_with_hashes_dict():
    converter = _build_converter()
    indicator = {
        "id": "ind-file-hashes",
        "type": "file",
        "hashes": {"sha256": "a" * 64},
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) > 0
    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert (
        "hashes.'SHA-256'" in indicator_obj.pattern
        or "hashes.SHA-256" in indicator_obj.pattern
    )
    file_objects = [obj for obj in octi_objects if isinstance(obj, File)]
    assert len(file_objects) == 1


def test_convert_file_with_name_value():
    converter = _build_converter()
    indicator = {
        "id": "ind-filename-001",
        "type": "file",
        "value": "malware.exe",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    assert len(octi_objects) > 0
    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert "file:name" in indicator_obj.pattern
    file_objects = [obj for obj in octi_objects if isinstance(obj, File)]
    assert len(file_objects) == 1
    assert file_objects[0].name == "malware.exe"


def test_convert_indicator_no_value_returns_empty():
    converter = _build_converter()
    indicator = {
        "id": "ind-no-value",
        "type": "ipv4",
        "created_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)
    assert len(octi_objects) == 0


def test_convert_indicator_no_type_returns_empty():
    converter = _build_converter()
    indicator = {
        "id": "ind-no-type",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)
    assert len(octi_objects) == 0


def test_normalize_attack_pattern_id_whitespace_only():
    result = IndicatorConverterToStix._normalize_attack_pattern_id("   ")
    assert result is None


def test_normalize_attack_pattern_id_no_technique():
    result = IndicatorConverterToStix._normalize_attack_pattern_id("not-a-technique")
    assert result is None


def test_normalize_attack_pattern_id_valid():
    result = IndicatorConverterToStix._normalize_attack_pattern_id("  t1059.001  ")
    assert result == "T1059.001"


def test_strip_html():
    result = IndicatorConverterToStix._strip_html("<p>Hello &amp; <b>world</b></p>")
    assert result == "Hello & world"


def test_normalize_kill_chain_phase_name_special_chars():
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name(
        "Command & Control!!!"
    )
    assert result == "command-control"


def test_normalize_kill_chain_phase_name_whitespace_only():
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name("   ")
    assert result is None


def test_normalize_kill_chain_phase_name_empty_after_strip():
    """Cover line 409: normalized_value is empty after strip().lower()."""
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name("\t \n")
    assert result is None


def test_normalize_kill_chain_phase_name_none_input():
    """Cover line 409: value is None (falsy first guard)."""
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name(None)
    assert result is None


def test_normalize_kill_chain_phase_name_empty_string():
    """Cover line 409: value is '' (falsy first guard)."""
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name("")
    assert result is None


def test_normalize_kill_chain_phase_name_symbols_only():
    result = IndicatorConverterToStix._normalize_kill_chain_phase_name("---")
    assert result is None


def test_extract_attack_patterns_with_description_and_technique_name():
    indicator = {
        "mitre_attack_ids": [
            {
                "technique_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "description": "A technique description",
                "tactic": "Execution",
            }
        ]
    }
    result = IndicatorConverterToStix._extract_attack_patterns(indicator)
    assert len(result) == 1
    assert result[0]["mitre_id"] == "T1059"
    assert result[0]["name"] == "Command and Scripting Interpreter"
    assert result[0]["description"] == "A technique description"


def test_extract_attack_patterns_deduplication():
    indicator = {
        "mitre_attack_ids": [
            {"id": "T1059", "name": "CSI"},
            {"id": "T1059", "name": "CSI"},
        ]
    }
    result = IndicatorConverterToStix._extract_attack_patterns(indicator)
    assert len(result) == 1


def test_extract_attack_patterns_skips_entry_without_name_or_id():
    indicator = {
        "mitre_attack_ids": [
            {"description": "some desc"},
        ]
    }
    result = IndicatorConverterToStix._extract_attack_patterns(indicator)
    assert len(result) == 0


def test_extract_attack_patterns_name_only_no_mitre_id():
    indicator = {
        "mitre_attack_ids": [
            {"title": "Custom Technique"},
        ]
    }
    result = IndicatorConverterToStix._extract_attack_patterns(indicator)
    assert len(result) == 1
    assert result[0]["name"] == "Custom Technique"
    assert result[0]["mitre_id"] is None


def test_sighting_with_invalid_date_is_skipped():
    converter = _build_converter()
    indicator = {
        "id": "ind-sight-bad",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {
            "id": "sight-bad",
            "source": "test_source",
            "sighted_at": "invalid-date",
        },
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    sighting_objects = [obj for obj in octi_objects if isinstance(obj, Sighting)]
    assert len(sighting_objects) == 0


def test_related_ioc_same_as_parent_is_skipped():
    converter = _build_converter()
    indicator = {
        "id": "ind-rel-dup",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-1",
                "source": "test",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {"type": "ipv4", "value": "198.51.100.42"},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    related_to = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
    ]
    assert len(related_to) == 0


def test_related_ioc_unknown_type_is_skipped():
    converter = _build_converter()
    indicator = {
        "id": "ind-rel-unk",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-1",
                "source": "test",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {"type": "unknown_type", "value": "something"},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    related_to = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
    ]
    assert len(related_to) == 0


def test_related_ioc_empty_type_or_value_is_skipped():
    result = IndicatorConverterToStix._extract_related_iocs(
        {
            "sightings": [
                {
                    "related_iocs": [
                        {"type": "", "value": "x"},
                        {"type": "ipv4", "value": ""},
                        {"type": None, "value": "y"},
                    ],
                }
            ]
        }
    )
    assert len(result) == 0


def test_extract_sightings_deduplication():
    result = IndicatorConverterToStix._extract_sightings(
        {
            "sightings": [
                {"id": "s1", "source": "src", "sighted_at": "2026-01-01T00:00:00Z"},
            ],
            "latest_sighting": {
                "id": "s1",
                "source": "src",
                "sighted_at": "2026-01-01T00:00:00Z",
            },
        }
    )
    assert len(result) == 1


def test_extract_sightings_skips_empty_source():
    result = IndicatorConverterToStix._extract_sightings(
        {
            "sightings": [
                {"id": "s1", "source": "", "sighted_at": "2026-01-01T00:00:00Z"},
                {"id": "s2", "source": "  ", "sighted_at": "2026-01-01T00:00:00Z"},
            ]
        }
    )
    assert len(result) == 0


def test_extract_sightings_skips_empty_sighted_at():
    result = IndicatorConverterToStix._extract_sightings(
        {
            "sightings": [
                {"id": "s1", "source": "src", "sighted_at": ""},
            ]
        }
    )
    assert len(result) == 0


def test_collect_sighting_tags_from_both_sources():
    tags = IndicatorConverterToStix._collect_sighting_tags(
        {
            "sightings": [{"tags": ["a", "b"]}],
            "latest_sighting": {"tags": ["c"]},
        }
    )
    assert set(tags) == {"a", "b", "c"}


def test_collect_sighting_tags_should_skip_null_and_non_string_tags():
    tags = IndicatorConverterToStix._collect_sighting_tags(
        {
            "sightings": [{"tags": None}, {"tags": ["a", None, 42]}, {}],
            "latest_sighting": {"tags": [{"name": "b"}, "c"]},
        }
    )
    assert tags == ["a", "c"]


def test_collect_sighting_tags_should_accept_null_sightings():
    tags = IndicatorConverterToStix._collect_sighting_tags(
        {"sightings": None, "latest_sighting": None}
    )
    assert tags == []


def test_extract_entities_from_tags_empty_names_ignored():
    actors, malware = IndicatorConverterToStix._extract_entities_from_tags(
        {
            "sightings": [
                {
                    "tags": [
                        "actor:",
                        "actor:  ",
                        "malware:",
                        "malware: ",
                        "other:tag",
                    ]
                }
            ]
        }
    )
    assert len(actors) == 0
    assert len(malware) == 0


def test_convert_indicator_to_stix_should_not_send_entity_tags_as_labels():
    """Issue #8160: malware: and actor: tags become entities, not labels."""
    converter = _build_converter()
    indicator = _build_mitre_indicator(
        tags=["malware:berbew", "actor:apt27", "type:trojan", "source:feed"]
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicators = [obj for obj in octi_objects if isinstance(obj, Indicator)]
    observables = [obj for obj in octi_objects if isinstance(obj, IPV4Address)]
    assert len(indicators) == 1
    assert len(observables) == 1
    assert indicators[0].labels == ["type:trojan"]
    assert observables[0].labels == ["type:trojan"]
    # The entities and their indicates relationships are still created.
    assert [obj.name for obj in octi_objects if isinstance(obj, Malware)] == ["berbew"]
    assert [obj.name for obj in octi_objects if isinstance(obj, IntrusionSet)] == [
        "apt27"
    ]
    targets = {
        type(rel.target)
        for rel in _relationships(octi_objects, RelationshipType.INDICATES)
    }
    assert {Malware, IntrusionSet} <= targets


def test_convert_indicator_to_stix_should_only_send_type_tags_as_labels():
    """Issue #8655: sample parameters and unknown prefixes are not labels."""
    converter = _build_converter()
    indicator = _build_mitre_indicator(
        tags=[
            "port:4444",
            "mutex:abc",
            "aes_key:00ff",
            "unknown_prefix:value",
            "malware:",
            "actor: ",
            "type:",
            "type: ",
            "type:backdoor",
            " type: backdoor ",
            "type:RAT",
        ]
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    octi_indicator = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    observable = next(obj for obj in octi_objects if isinstance(obj, IPV4Address))
    assert sorted(octi_indicator.labels) == ["type:RAT", "type:backdoor"]
    assert sorted(observable.labels) == ["type:RAT", "type:backdoor"]
    # Empty entity tags create no entity.
    assert not any(isinstance(obj, (Malware, IntrusionSet)) for obj in octi_objects)


def test_convert_extracted_config_should_not_send_malware_tags_as_labels():
    """Issue #8160: config observables keep type: labels, not malware: ones."""
    converter = _build_converter(import_extracted_config_domains_urls=True)
    indicator = _build_extracted_config(
        '{"Hosts": "example.com", "ip": ["162.216.243.56"]}',
        tags=["malware:strrat", "type:trojan"],
    )

    octi_objects = converter.convert_indicator_to_stix(indicator)

    observables = [
        obj for obj in octi_objects if isinstance(obj, (DomainName, IPV4Address))
    ]
    assert len(observables) == 2
    assert all(observable.labels == ["type:trojan"] for observable in observables)
    assert [obj.name for obj in octi_objects if isinstance(obj, Malware)] == ["strrat"]
    assert len(_relationships(octi_objects, RelationshipType.COMMUNICATES_WITH)) == 2


def test_build_external_references_with_href_and_id():
    converter = _build_converter()
    refs = converter._build_external_references(
        {
            "href": "https://fp.example.com/ind/1",
            "id": "fp-123",
        }
    )
    # Only Ignite URL is kept; href and external_id are no longer included
    assert len(refs) == 0


def test_extract_ignite_url_returns_none_when_missing():
    assert IndicatorConverterToStix._extract_ignite_url({}) is None
    assert (
        IndicatorConverterToStix._extract_ignite_url({"platform_urls": {"ignite": ""}})
        is None
    )


def test_resolve_score_informational():
    score = IndicatorConverterToStix._resolve_score(
        {"score": {"value": "informational"}}
    )
    assert score == 60


def test_resolve_score_suspicious():
    score = IndicatorConverterToStix._resolve_score({"score": {"value": "Suspicious"}})
    assert score == 80


def test_resolve_score_unknown_value():
    score = IndicatorConverterToStix._resolve_score({"score": {"value": "unknown"}})
    assert score == 50


def test_resolve_score_strips_verdict():
    score = IndicatorConverterToStix._resolve_score({"score": {"value": " Malicious "}})
    assert score == 100


def test_resolve_score_no_score_key():
    score = IndicatorConverterToStix._resolve_score({})
    assert score == 50


def test_resolve_observable_definition_unknown_type():
    result = IndicatorConverterToStix._resolve_observable_definition("unknown")
    assert result is None


def test_normalize_labels_deduplicates():
    result = IndicatorConverterToStix._normalize_labels(["a", "b", "a"])
    assert set(result) == {"a", "b"}
    assert len(result) == 2


def test_normalize_labels_empty():
    assert IndicatorConverterToStix._normalize_labels(None) == []
    assert IndicatorConverterToStix._normalize_labels([]) == []


def test_convert_indicator_valid_from_fallback_chain():
    converter = _build_converter()
    indicator = {
        "id": "ind-fallback-dates",
        "type": "ipv4",
        "value": "198.51.100.42",
        "modified_at": "2026-03-06T12:00:00Z",
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    indicator_obj = next(obj for obj in octi_objects if isinstance(obj, Indicator))
    assert indicator_obj.valid_from is not None


def test_convert_indicator_with_malware_description_no_tags():
    converter = _build_converter()
    indicator = {
        "id": "ind-no-malware-tag",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "malware_description": "<b>Desc</b>",
    }
    octi_objects = converter.convert_indicator_to_stix(indicator)
    malware_objects = [obj for obj in octi_objects if isinstance(obj, Malware)]
    assert len(malware_objects) == 0


def test_create_observable_returns_none_for_unknown_type():
    converter = _build_converter()
    result = converter._create_observable(
        stix_type="unknown",
        stix_path="value",
        ioc_value="test",
        labels=[],
        score=50,
    )
    assert result is None


def test_create_observable_domain_invalid():
    converter = _build_converter()
    result = converter._create_observable(
        stix_type="domain-name",
        stix_path="value",
        ioc_value="not a valid domain!!",
        labels=[],
        score=50,
    )
    assert result is None


def test_create_observable_as_invalid_number():
    converter = _build_converter()
    result = converter._create_observable(
        stix_type="autonomous-system",
        stix_path="number",
        ioc_value="ASnotanumber",
        labels=[],
        score=50,
    )
    assert result is None


def test_create_observable_file_unknown_hash_algorithm():
    converter = _build_converter()
    result = converter._create_observable(
        stix_type="file",
        stix_path="hashes.UNKNOWN",
        ioc_value="abcdef",
        labels=[],
        score=50,
    )
    assert result is None


def test_build_pattern_text_escaping():
    result = IndicatorConverterToStix._build_pattern(
        "text", "value", "hello\\world'test"
    )
    assert result == "[text:value = 'hello\\\\world\\'test']"


def test_tlp_levels():
    for tlp in ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]:
        helper = Mock()
        helper.connector_logger = Mock()
        converter = IndicatorConverterToStix(helper=helper, tlp_definition=tlp)
        assert converter.marking is not None


def test_related_iocs_from_latest_sighting():
    result = IndicatorConverterToStix._extract_related_iocs(
        {
            "latest_sighting": {
                "related_iocs": [
                    {"type": "ipv4", "value": "1.2.3.4"},
                ]
            }
        }
    )
    assert len(result) == 1


def test_related_iocs_deduplication():
    result = IndicatorConverterToStix._extract_related_iocs(
        {
            "sightings": [
                {
                    "related_iocs": [
                        {"type": "ipv4", "value": "1.2.3.4"},
                    ]
                }
            ],
            "latest_sighting": {
                "related_iocs": [
                    {"type": "ipv4", "value": "1.2.3.4"},
                ]
            },
        }
    )
    assert len(result) == 1


def test_build_attack_pattern_with_single_tactic_fallback():
    converter = _build_converter()
    indicator = {
        "id": "ind-tactic-single",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {"tags": ["malware:emotet"]},
        "mitre_attack_ids": [
            {
                "id": "T1071",
                "name": "App Layer Protocol",
                "tactic": "command-and-control",
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    ap_objects = [obj for obj in octi_objects if isinstance(obj, AttackPattern)]
    assert len(ap_objects) == 1
    assert ap_objects[0].kill_chain_phases is not None
    assert len(ap_objects[0].kill_chain_phases) == 1


def test_build_attack_pattern_tactics_all_invalid():
    """Cover line 519: all tactics normalize to None → kill_chain_phases = None."""
    converter = _build_converter()
    indicator = {
        "id": "ind-tactic-bad",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "latest_sighting": {"tags": ["malware:emotet"]},
        "mitre_attack_ids": [
            {
                "id": "T1071",
                "name": "App Layer Protocol",
                "tactics": ["---", "***"],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    ap_objects = [obj for obj in octi_objects if isinstance(obj, AttackPattern)]
    assert len(ap_objects) == 1
    assert ap_objects[0].kill_chain_phases is None


def test_convert_file_indicator_with_no_file_ioc_falls_back():
    """Cover line 891: file type where _extract_file_ioc returns None."""
    converter = _build_converter()
    indicator = {
        "id": "ind-file-empty",
        "type": "file",
        # no value, no hashes → _extract_file_ioc returns None
    }
    result = converter.convert_indicator_to_stix(indicator)
    assert result == []


def test_convert_indicator_unknown_observable_definition():
    """Cover line 900: type found but _resolve_observable_definition returns None."""
    converter = _build_converter()
    indicator = {
        "id": "ind-unknown-obs",
        "type": "unknown_type_xyz",
        "value": "some-value",
        "created_at": "2026-03-06T12:00:00Z",
    }
    result = converter.convert_indicator_to_stix(indicator)
    assert result == []


def test_related_ioc_with_invalid_asn_pattern_skipped():
    """Cover line 766: related IoC where _build_pattern returns None."""
    converter = _build_converter()
    indicator = {
        "id": "ind-rel-bad-asn",
        "type": "ipv4",
        "value": "198.51.100.42",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-1",
                "source": "test",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {"type": "asn", "value": "invalid_not_a_number"},
                ],
            }
        ],
    }
    octi_objects = converter.convert_indicator_to_stix(indicator)
    related_to = [
        obj
        for obj in octi_objects
        if isinstance(obj, Relationship) and obj.type == RelationshipType.RELATED_TO
    ]
    assert len(related_to) == 0


def test_create_observable_file_sha256_hash():
    """Cover line 409: File observable with hash algorithm."""
    converter = _build_converter()
    result = converter._create_observable(
        stix_type="file",
        stix_path="hashes.SHA-256",
        ioc_value="a" * 64,
        labels=[],
        score=50,
    )
    assert result is not None
    assert isinstance(result, File)


# --- Indicator filters ---


def test_convert_indicator_to_stix_skips_and_counts_excluded_types():
    converter = _build_converter(exclude_types=["ipv4"])

    for indicator_type in ["ipv4", "ipv4-addr"]:
        indicator = _build_mitre_indicator()
        indicator["type"] = indicator_type
        assert converter.convert_indicator_to_stix(indicator) == []

    assert converter.pop_skipped_indicators() == {"excluded_type": 2}


def test_convert_indicator_to_stix_converts_types_not_excluded():
    converter = _build_converter(exclude_types=["domain"])

    result = converter.convert_indicator_to_stix(_build_mitre_indicator())

    assert len(result) > 0
    assert converter.pop_skipped_indicators() == {}


def test_pop_skipped_indicators_starts_again_from_zero():
    converter = _build_converter(exclude_types=["ipv4"])
    converter.convert_indicator_to_stix(_build_mitre_indicator())

    assert converter.pop_skipped_indicators() == {"excluded_type": 1}
    assert converter.pop_skipped_indicators() == {}


def test_convert_indicator_to_stix_should_skip_related_iocs_of_excluded_types():
    converter = _build_converter(exclude_types=["file", "ipv4"])
    indicator = {
        "id": "ind-related-excluded-001",
        "type": "domain",
        "value": "example.org",
        "created_at": "2026-03-06T12:00:00Z",
        "modified_at": "2026-03-06T12:00:00Z",
        "sightings": [
            {
                "id": "sight-rel-excluded-001",
                "source": "flashpoint_detection",
                "sighted_at": "2026-03-06T11:00:00Z",
                "related_iocs": [
                    {
                        "type": "sha256",
                        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    },
                    {"type": "IPv4", "value": "198.51.100.42"},
                    {"type": "domain", "value": "related.example.com"},
                ],
            }
        ],
    }

    octi_objects = converter.convert_indicator_to_stix(indicator)

    related_indicator_names = [
        obj.name for obj in octi_objects[1:] if isinstance(obj, Indicator)
    ]
    assert related_indicator_names == ["related.example.com"]
    assert not any(isinstance(obj, (File, IPV4Address)) for obj in octi_objects)
    assert converter.pop_skipped_indicators() == {}


def test_convert_indicator_to_stix_skips_and_counts_indicators_below_min_verdict():
    converter = _build_converter(min_verdict=Verdict.MALICIOUS)
    indicator = _build_mitre_indicator()
    indicator["score"] = {"value": "suspicious"}

    assert converter.convert_indicator_to_stix(indicator) == []
    assert converter.pop_skipped_indicators() == {"below_min_verdict": 1}


def test_convert_indicator_to_stix_skips_and_counts_indicators_too_old():
    converter = _build_converter(max_age=timedelta(days=90))
    indicator = _build_mitre_indicator()
    indicator["last_seen_at"] = "2020-01-01T00:00:00Z"

    assert converter.convert_indicator_to_stix(indicator) == []
    assert converter.pop_skipped_indicators() == {"too_old": 1}


def test_convert_indicator_to_stix_skips_and_counts_indicators_without_attribution():
    converter = _build_converter(require_attribution=True)
    indicator = _build_mitre_indicator(tags=["source:osint"])

    assert converter.convert_indicator_to_stix(indicator) == []
    assert converter.pop_skipped_indicators() == {"no_attribution": 1}
