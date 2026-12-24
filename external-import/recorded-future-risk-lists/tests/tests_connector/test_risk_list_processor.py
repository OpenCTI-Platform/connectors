import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pycti
import pytest
from connector import ConnectorState, RiskListProcessor
from connector import risk_list_processor as module
from connector.settings import RelatedEntityType, RiskList
from connectors_sdk import (
    ApiForbiddenError,
    ApiNotFoundError,
    ApiServerError,
    BaseDataProcessor,
    ErrorStore,
    UnknownError,
)


def _processor(settings, risk_list=RiskList.IP, state=None):
    processor = RiskListProcessor(risk_list)
    processor.inject_dependencies(settings, MagicMock(), state or ConnectorState())
    processor.post_init()
    processor.client = MagicMock()
    return processor


def _with(settings, **config):
    """Return the settings with some `recorded_future_risk_lists` fields changed."""
    risk_lists = settings.recorded_future_risk_lists.model_copy(update=config)
    return settings.model_copy(update={"recorded_future_risk_lists": risk_lists})


def _links(type_name, name, wrapped=True):
    hits = [
        {
            "sections": [
                {
                    "section_id": {"name": "Indicators"},
                    "lists": [
                        {"type": {"name": type_name}, "entities": [{"name": name}]}
                    ],
                }
            ]
        }
    ]
    return json.dumps({"hits": hits} if wrapped else hits)


def _ioc_row(
    name="1.2.3.4", risk="80", links="{}", last_seen="2026-11-01T00:00:00.000Z"
):
    return {
        "Name": name,
        "Risk": risk,
        "RiskRules": '["Recent C&C Server", "Historical Botnet"]',
        "RuleCriticality": "[3, 1]",
        "FirstSeen": "2025-01-01T00:00:00.000Z",
        "LastSeen": last_seen,
        "Links": links,
    }


def _objects(processor, rows):
    return [obj for chunk in processor.transform(rows) for obj in chunk]


def test_ip_row_becomes_indicator_observable_and_related_malware(connector_settings):
    processor = _processor(connector_settings)

    objects = _objects(processor, [_ioc_row(links=_links("Malware", "Emotet"))])
    stix_objects = [o.to_stix2_object() for o in objects]
    stix = {s["type"]: s for s in stix_objects}

    # Same id as the legacy connector, so switching connectors does not duplicate
    assert stix["indicator"]["id"] == pycti.Indicator.generate_id(
        "[ipv4-addr:value = '1.2.3.4']"
    )
    assert stix["indicator"]["x_opencti_score"] == 80
    assert "|Recent C&C Server|Malicious|65-89|" in stix["indicator"]["description"]
    assert stix["ipv4-addr"]["value"] == "1.2.3.4"
    assert stix["malware"]["name"] == "Emotet"
    relationship_types = {
        s["relationship_type"] for s in stix_objects if s["type"] == "relationship"
    }
    assert relationship_types == {"based-on", "indicates"}
    assert {"identity", "marking-definition"} <= set(stix)


def test_rows_below_threshold_are_skipped(connector_settings):
    processor = _processor(connector_settings)

    assert _objects(processor, [_ioc_row(name="1.1.1.1", risk="10")]) == []


def test_every_row_of_a_changed_file_is_imported_whatever_its_last_seen(
    connector_settings,
):
    """A score can change without `LastSeen` moving: the ETag is the only filter."""
    processor = _processor(connector_settings, state=ConnectorState(ip_etag='"v1"'))

    objects = _objects(
        processor,
        [
            _ioc_row(name="1.1.1.1", last_seen="2026-11-03T00:00:00.000Z"),
            _ioc_row(name="2.2.2.2", risk="90", last_seen="2026-11-01T00:00:00.000Z"),
        ],
    )

    assert {"1.1.1.1", "2.2.2.2"} <= {getattr(o, "value", None) for o in objects}


def test_last_run_does_not_filter_rows(connector_settings):
    """`last_run` is the end of the previous run: rows seen during it count."""
    state = ConnectorState(last_run=datetime(2026, 12, 1, tzinfo=timezone.utc))
    processor = _processor(connector_settings, state=state)

    assert _objects(processor, [_ioc_row()]) != []


def test_malformed_row_is_skipped_and_others_are_kept(connector_settings):
    processor = _processor(connector_settings)

    objects = _objects(
        processor, [_ioc_row(name="not-an-ip"), _ioc_row(name="3.3.3.3")]
    )

    assert "3.3.3.3" in {getattr(o, "value", None) for o in objects}


@pytest.mark.parametrize(
    "risk_list, row",
    [
        (RiskList.IP, _ioc_row(name="9.9.9.9", links='{"hits": [null]}')),
        (
            RiskList.VULNERABILITY,
            {"Name": "CVE-2025-0002", "Risk": "80", "EvidenceDetails": "[null]"},
        ),
    ],
)
def test_row_with_a_null_entry_is_skipped_and_others_are_kept(
    connector_settings, risk_list, row
):
    processor = _processor(connector_settings, risk_list)
    good = (
        _ioc_row(name="3.3.3.3")
        if risk_list == RiskList.IP
        else {"Name": "CVE-2025-0003", "Risk": "80"}
    )

    objects = _objects(processor, [row, good])

    names = {getattr(o, "value", None) or getattr(o, "name", None) for o in objects}
    assert good["Name"] in names
    assert row["Name"] not in names


def test_row_without_risk_score_is_imported_when_no_threshold(connector_settings):
    processor = _processor(_with(connector_settings, risk_list_threshold=None))
    row = _ioc_row(risk="")
    row["RiskRules"] = row["RuleCriticality"] = ""

    indicator = next(
        o for o in _objects(processor, [row]) if type(o).__name__ == "Indicator"
    )

    assert indicator.score is None


def test_row_without_risk_score_is_below_any_threshold(connector_settings):
    processor = _processor(connector_settings)

    assert _objects(processor, [_ioc_row(risk="")]) == []


def test_pipes_and_newlines_are_escaped_in_the_rules_table(connector_settings):
    processor = _processor(connector_settings, RiskList.VULNERABILITY)
    row = {
        "Name": "CVE-2025-0001",
        "Risk": "99",
        "EvidenceDetails": json.dumps(
            [{"rule": "R", "criticality": 4, "evidenceString": "a | b\nc"}]
        ),
        "LastSeen": "2026-11-01T00:00:00.000Z",
    }

    vulnerability = _objects(processor, [row])[2]

    assert vulnerability.description.splitlines()[-1] == "|R|Very Malicious|a \\| b c||"


def test_unreadable_risk_list_is_skipped(connector_settings):
    processor = _processor(connector_settings)
    processor.client.get_etag.side_effect = ApiNotFoundError("Not found")

    assert list(processor.collect()) == []


@pytest.mark.parametrize(
    "error", [ApiServerError("Server error"), ApiForbiddenError("Forbidden")]
)
def test_skipped_risk_list_keeps_the_saved_etag(connector_settings, error):
    state = ConnectorState(ip_etag='"v1"')
    processor = _processor(connector_settings, state=state)
    processor.client.get_etag.side_effect = error

    assert list(processor.transform(processor.collect())) == []
    assert state.ip_etag == '"v1"'


def test_failed_download_keeps_rows_read_but_not_the_etag(connector_settings):
    state = ConnectorState(ip_etag='"v1"')
    processor = _processor(connector_settings, state=state)
    processor._etag = '"v2"'

    def rows():
        yield _ioc_row()
        raise ApiServerError("Server error")

    objects = _objects(processor, rows())

    assert "1.2.3.4" in {getattr(o, "value", None) for o in objects}
    assert state.ip_etag == '"v1"'


def test_hash_and_url_related_entities_are_ignored(connector_settings):
    settings = _with(
        connector_settings,
        risklist_related_entities=[RelatedEntityType.MALWARE, RelatedEntityType.HASH],
    )
    processor = _processor(settings)

    assert processor.related_entity_types == {RelatedEntityType.MALWARE}


def test_sha256_pattern_quotes_the_hash_key(connector_settings):
    processor = _processor(connector_settings, RiskList.HASH)

    objects = _objects(processor, [_ioc_row(name="a" * 64)])

    indicator = next(o for o in objects if type(o).__name__ == "Indicator")
    assert indicator.pattern == f"[file:hashes.'SHA-256' = '{'a' * 64}']"


def test_vulnerability_row_is_targeted_by_related_threat_actor(connector_settings):
    processor = _processor(connector_settings, RiskList.VULNERABILITY)
    row = {
        "Name": "CVE-2025-0001",
        "Risk": "99",
        "EvidenceDetails": json.dumps(
            [{"rule": "Exploited in the Wild", "criticality": 4, "evidenceString": "x"}]
        ),
        "FirstSeen": "2025-01-01T00:00:00.000Z",
        "LastSeen": "2026-11-01T00:00:00.000Z",
        "Links": _links("Threat Actor", "APT28", wrapped=False),
    }

    stix = [o.to_stix2_object() for o in _objects(processor, [row])]

    vulnerability = next(s for s in stix if s["type"] == "vulnerability")
    actor = next(s for s in stix if s["type"] == "threat-actor")
    relationship = next(s for s in stix if s["type"] == "relationship")
    assert vulnerability["id"] == pycti.Vulnerability.generate_id("CVE-2025-0001")
    assert (relationship["source_ref"], relationship["target_ref"]) == (
        actor["id"],
        vulnerability["id"],
    )


def test_bundles_are_split_and_shared_entities_deduplicated(
    connector_settings, monkeypatch
):
    monkeypatch.setattr(module, "MAX_BUNDLE_OBJECTS", 10)
    processor = _processor(connector_settings)
    links = _links("Malware", "Emotet")

    chunks = list(
        processor.transform(
            [_ioc_row(name=f"10.0.0.{i}", links=links) for i in range(5)]
        )
    )

    assert len(chunks) > 1
    for chunk in chunks:
        ids = [o.id for o in chunk]
        assert len(ids) == len(set(ids))


def test_unchanged_risk_list_is_not_downloaded(connector_settings):
    state = ConnectorState(ip_etag='"v1"')
    processor = _processor(connector_settings, state=state)
    state.ip_settings = processor._settings_fingerprint
    processor.client.get_etag.return_value = '"v1"'

    assert list(processor.collect()) == []
    processor.client.iter_csv_rows.assert_not_called()


def test_list_is_imported_again_when_the_settings_changed(connector_settings):
    """The same file builds other objects with another threshold, label or TLP."""
    state = ConnectorState(ip_etag='"v1"')
    before = _processor(connector_settings, state=state)
    state.ip_settings = before._settings_fingerprint
    processor = _processor(
        _with(connector_settings, risk_list_threshold=25), state=state
    )
    processor.client.get_etag.return_value = '"v1"'
    processor.client.iter_csv_rows.return_value = iter([_ioc_row()])

    assert list(processor.collect()) != []
    processor.client.iter_csv_rows.assert_called_once()


def test_list_saved_before_the_fingerprint_existed_is_imported_again(
    connector_settings,
):
    processor = _processor(connector_settings, state=ConnectorState(ip_etag='"v1"'))
    processor.client.get_etag.return_value = '"v1"'

    list(processor.collect())

    processor.client.iter_csv_rows.assert_called_once()


@pytest.mark.parametrize(
    "change",
    [
        {"tlp": "red"},
        {"risk_list_threshold": 25},
        {"riskrules_as_label": True},
        {"risklist_as_label": True},
        {"risklist_related_entities": [RelatedEntityType.MALWARE]},
    ],
)
def test_every_setting_shaping_the_objects_changes_the_fingerprint(
    connector_settings, change
):
    base = _processor(connector_settings)._settings_fingerprint

    assert _processor(_with(connector_settings, **change))._settings_fingerprint != base


def test_ignored_related_entities_do_not_change_the_fingerprint(connector_settings):
    """`Hash` and `URL` are ignored, so adding them builds the same objects."""
    base = _processor(connector_settings)._settings_fingerprint
    settings = _with(
        connector_settings,
        risklist_related_entities=[
            *connector_settings.recorded_future_risk_lists.risklist_related_entities,
            RelatedEntityType.HASH,
        ],
    )

    assert _processor(settings)._settings_fingerprint == base


def test_changed_risk_list_stores_its_etag_once_imported(connector_settings):
    state = ConnectorState(ip_etag='"v1"')
    processor = _processor(connector_settings, state=state)
    processor.client.get_etag.return_value = '"v2"'
    processor.client.iter_csv_rows.return_value = iter([_ioc_row()])

    _objects(processor, processor.collect())

    assert state.ip_etag == '"v2"'
    assert state.ip_settings == processor._settings_fingerprint


def test_risk_list_outside_the_subscription_is_skipped(connector_settings):
    processor = _processor(connector_settings, RiskList.VULNERABILITY)
    processor.client.get_etag.side_effect = ApiForbiddenError("Forbidden")

    assert _objects(processor, processor.collect()) == []


@pytest.mark.parametrize("risk_list", list(RiskList))
def test_every_risk_list_has_a_fusion_path(risk_list):
    assert module.FUSION_PATHS[risk_list].startswith("/public/")


def test_vulnerability_list_is_skipped_without_the_vulnerability_module(
    connector_settings,
):
    processor = _processor(connector_settings, RiskList.VULNERABILITY)
    processor.client.has_vulnerability_module.return_value = False

    assert list(processor.collect()) == []
    processor.client.get_etag.assert_not_called()
    processor.client.iter_csv_rows.assert_not_called()


def test_module_check_only_applies_to_the_vulnerability_list(connector_settings):
    processor = _processor(connector_settings, RiskList.IP)
    processor.client.get_etag.return_value = '"v1"'

    processor.collect()

    processor.client.has_vulnerability_module.assert_not_called()


def test_blank_rows_are_ignored(connector_settings):
    processor = _processor(connector_settings)
    blank_row = {key: "" for key in _ioc_row()}

    assert _objects(processor, [blank_row]) == []


def test_only_the_first_links_hit_is_read_as_in_the_legacy_connector(
    connector_settings,
):
    processor = _processor(connector_settings)
    first = json.loads(_links("Malware", "Emotet"))["hits"]
    second = json.loads(_links("Malware", "TrickBot"))["hits"]
    links = json.dumps({"hits": first + second})

    names = {
        getattr(o, "name", None) for o in _objects(processor, [_ioc_row(links=links)])
    }

    assert "Emotet" in names and "TrickBot" not in names


def test_no_risk_list_label_by_default(connector_settings):
    processor = _processor(connector_settings)

    stix = [o.to_stix2_object() for o in _objects(processor, [_ioc_row()])]

    assert all("labels" not in s for s in stix if s["type"] != "relationship")


@pytest.mark.parametrize("risk_list", list(RiskList))
def test_risk_list_name_is_a_label_when_enabled(connector_settings, risk_list):
    processor = _processor(_with(connector_settings, risklist_as_label=True), risk_list)
    row = {
        RiskList.IP: _ioc_row(),
        RiskList.DOMAIN: _ioc_row(name="example.com"),
        RiskList.URL: _ioc_row(name="http://example.com/a"),
        RiskList.HASH: _ioc_row(name="a" * 64),
        RiskList.VULNERABILITY: {
            "Name": "CVE-2025-0001",
            "Risk": "99",
            "EvidenceDetails": "[]",
            "LastSeen": "2026-11-01T00:00:00.000Z",
        },
    }[risk_list]

    stix = [o.to_stix2_object() for o in _objects(processor, [row])]

    labelled = {
        s["type"]
        for s in stix
        if f"risk-list:{risk_list}" in s.get("labels", s.get("x_opencti_labels", []))
    }
    expected = (
        {"vulnerability"} if risk_list == RiskList.VULNERABILITY else {"indicator"}
    )
    assert expected <= labelled
    if risk_list != RiskList.VULNERABILITY:
        assert len(labelled) == 2  # the indicator and its observable


def test_risk_list_label_is_added_to_the_risk_rule_labels(connector_settings):
    processor = _processor(
        _with(connector_settings, risklist_as_label=True, riskrules_as_label=True)
    )

    stix = [o.to_stix2_object() for o in _objects(processor, [_ioc_row()])]

    indicator = next(s for s in stix if s["type"] == "indicator")
    assert set(indicator["labels"]) == {
        "Recent C&C Server",
        "Historical Botnet",
        "risk-list:ip",
    }


def _recorded():
    return [(e.code, str(e)) for e in ErrorStore().get_errors()]


def test_unreadable_risk_list_is_reported_with_its_standard_code(connector_settings):
    processor = _processor(connector_settings)
    processor.client.get_etag.side_effect = ApiNotFoundError("Not found")

    list(processor.collect())

    assert _recorded() == [("api.not_found", "Not found")]


def test_risk_list_outside_the_subscription_is_not_reported(connector_settings):
    processor = _processor(connector_settings, RiskList.VULNERABILITY)
    processor.client.get_etag.side_effect = ApiForbiddenError("Forbidden")

    list(processor.collect())

    assert _recorded() == []


def test_failed_download_is_reported_with_its_standard_code(connector_settings):
    processor = _processor(connector_settings)
    processor._etag = '"v2"'

    def rows():
        yield _ioc_row()
        raise ApiServerError("Server error")

    _objects(processor, rows())

    assert _recorded() == [("api.server", "Server error")]


def test_rows_that_fail_are_reported_once_per_list(connector_settings):
    processor = _processor(connector_settings)

    _objects(
        processor,
        [_ioc_row(name="not-an-ip"), _ioc_row(name="also-not-an-ip")],
    )

    assert _recorded() == [
        ("data.conversion", "2 rows of the ip risk list could not be converted")
    ]


def test_unexpected_failure_is_reported_and_propagates(connector_settings):
    processor = _processor(connector_settings)

    with patch.object(BaseDataProcessor, "process", side_effect=KeyError("Name")):
        with pytest.raises(UnknownError) as raised:
            processor.process()

    assert isinstance(raised.value.__cause__, KeyError)
    assert _recorded() == [("other.unknown", "[KeyError] 'Name'")]


def test_file_that_is_not_utf8_keeps_rows_read_and_is_reported(connector_settings):
    state = ConnectorState(ip_etag='"v1"')
    processor = _processor(connector_settings, state=state)
    processor._etag = '"v2"'

    def rows():
        yield _ioc_row()
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    objects = _objects(processor, rows())

    assert "1.2.3.4" in {getattr(o, "value", None) for o in objects}
    assert state.ip_etag == '"v1"'
    assert state.ip_settings is None
    assert [e.code for e in ErrorStore().get_errors()] == ["api.invalid_response"]
