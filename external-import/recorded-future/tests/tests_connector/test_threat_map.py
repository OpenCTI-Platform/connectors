import json
from unittest.mock import MagicMock

from rflib.threat_map import ThreatMap

SHA512_HASH = (
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
)
UNSUPPORTED_HASH = "a" * 96

# ── Tests ─────────────────────────────────────────────────────────────────────


# Scenario: A malware linked to a SHA-512 hash is imported with its indicator (issue #7343)
def test_threat_map_imports_malware_linked_to_sha512_hash():
    # Given a malware threat map whose malware is linked to a SHA-512 hash
    threat_map = _given_threat_map([_given_malware_with_hash("Malware A", SHA512_HASH)])

    # When the threat maps are imported
    _when_threat_map_run(threat_map)

    # Then the malware bundle is sent with the SHA-512 file observable
    bundles = _sent_bundles(threat_map)
    assert len(bundles) == 1
    files = [obj for obj in bundles[0]["objects"] if obj["type"] == "file"]
    assert [file["hashes"] for file in files] == [{"SHA-512": SHA512_HASH}]
    # And the run completes
    threat_map.helper.api.work.to_processed.assert_called_once()


# Scenario: An unconvertible entity is skipped without aborting the run (issue #7343)
def test_threat_map_skips_unconvertible_entity_and_imports_the_others():
    # Given a malware threat map where the first malware is linked to a hash of
    # unsupported length and the second one to a supported hash
    threat_map = _given_threat_map(
        [
            _given_malware_with_hash("Malware A", UNSUPPORTED_HASH),
            _given_malware_with_hash("Malware B", SHA512_HASH),
        ]
    )

    # When the threat maps are imported
    _when_threat_map_run(threat_map)

    # Then only the second malware is sent
    bundles = _sent_bundles(threat_map)
    assert [_malware_names(bundle) for bundle in bundles] == [["Malware B"]]
    # And the skip is logged as a warning with its context
    warning_calls = threat_map.helper.connector_logger.warning.call_args_list
    assert len(warning_calls) == 1
    assert warning_calls[0].args == (
        "[THREAT MAPS] Skipping entity that could not be converted",
    )
    assert warning_calls[0].kwargs["meta"]["entity"] == "Malware A"
    assert warning_calls[0].kwargs["meta"]["threat_map"] == "malware"
    # And the run completes and saves its state
    threat_map.helper.api.work.to_processed.assert_called_once()
    threat_map.helper.set_state.assert_called_once()
    threat_map.helper.connector_logger.error.assert_not_called()


# Scenario: A failing threat map import closes its work in error (issue #8942)
def test_threat_map_failure_closes_work_in_error_and_keeps_checkpoint():
    # Given a threat map whose API call fails after the work was opened
    threat_map = _given_threat_map([])
    threat_map.rfapi.get_threat_maps.side_effect = RuntimeError("API down")

    # When the threat maps are imported
    _when_threat_map_run(threat_map)

    # Then the work is closed in error with the reason
    threat_map.helper.api.work.to_processed.assert_called_once_with(
        threat_map.helper.api.work.initiate_work.return_value,
        "API down",
        in_error=True,
    )
    # And the checkpoint is not advanced
    threat_map.helper.set_state.assert_not_called()


# Scenario: the original error is kept when the work cannot be closed either (issue #8942)
def test_threat_map_failure_survives_a_failing_work_closing():
    # Given a failing threat map import and a platform that cannot close the work
    threat_map = _given_threat_map([])
    threat_map.rfapi.get_threat_maps.side_effect = RuntimeError("API down")
    threat_map.helper.api.work.to_processed.side_effect = ConnectionError("down")

    # When the threat maps are imported, then no exception escapes the run
    _when_threat_map_run(threat_map)

    # And the closing failure is logged as a warning
    threat_map.helper.connector_logger.error.assert_called_once_with("API down")
    threat_map.helper.connector_logger.warning.assert_called_once()


# Scenario: When Links API returns None (all batches failed), ThreatMap marks work in_error=True
def test_threat_map_marks_work_in_error_when_links_retrieval_returns_none():
    helper = MagicMock()
    helper.get_state.return_value = {}
    rfapi = MagicMock()
    rfapi.get_threat_maps.return_value = [
        {"type": "malware", "url": "/threat/map/malware"}
    ]
    rfapi.get_entities_mapped.return_value = [{"id": "id-1"}]
    rfapi.get_entities_links.return_value = None
    rfapi.last_links_batch_failed = True

    threat_map = ThreatMap(helper, rfapi, "amber+strict")
    _when_threat_map_run(threat_map)

    helper.send_stix2_bundle.assert_not_called()
    helper.api.work.to_processed.assert_called_once()
    assert helper.api.work.to_processed.call_args.kwargs.get("in_error") is True


# Scenario: When some Links API batches fail, ThreatMap ingests partial data and marks work in_error=True
def test_threat_map_marks_work_in_error_on_partial_links_batch_failure():
    threat_map = _given_threat_map([_given_malware_with_hash("Malware A", SHA512_HASH)])
    threat_map.rfapi.last_links_batch_failed = True

    _when_threat_map_run(threat_map)

    bundles = _sent_bundles(threat_map)
    assert len(bundles) == 1
    threat_map.helper.api.work.to_processed.assert_called_once()
    assert (
        threat_map.helper.api.work.to_processed.call_args.kwargs.get("in_error") is True
    )


# ── Given helpers ────────────────────────────────────────────────────────────


def _given_threat_map(entities_with_links):
    helper = MagicMock()
    helper.get_state.return_value = {}
    rfapi = MagicMock()
    rfapi.get_threat_maps.return_value = [
        {"type": "malware", "url": "/threat/map/malware"}
    ]
    rfapi.get_entities_mapped.return_value = [
        {"id": entity["entity"]["id"]} for entity in entities_with_links
    ]
    rfapi.get_entities_links.return_value = entities_with_links
    return ThreatMap(helper, rfapi, "amber+strict")


def _given_malware_with_hash(malware_name, file_hash):
    return {
        "entity": {
            "id": f"id-{malware_name}",
            "name": malware_name,
            "type": "type:Malware",
        },
        "links": [
            {
                "type": "type:Hash",
                "name": file_hash,
                "attributes": [{"id": "risk_score", "value": 90}],
            }
        ],
    }


# ── When helpers ─────────────────────────────────────────────────────────────


def _when_threat_map_run(threat_map):
    threat_map.run()


# ── Then helpers ─────────────────────────────────────────────────────────────


def _sent_bundles(threat_map):
    return [
        json.loads(call.args[0])
        for call in threat_map.helper.send_stix2_bundle.call_args_list
    ]


def _malware_names(bundle):
    return [obj["name"] for obj in bundle["objects"] if obj["type"] == "malware"]
