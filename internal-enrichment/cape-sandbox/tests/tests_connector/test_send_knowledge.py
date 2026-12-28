"""`_send_knowledge` on a report in the current CAPEv2 format (#3062)."""

from unittest.mock import MagicMock

import pytest

OBSERVABLE = {
    "id": "observable-internal-id",
    "standard_id": "file--5c7d3b5c-1f8b-4a0a-9a4e-6f0a7e1b2c3d",
}

REPORT = {
    "target": {"file": {"md5": "m", "sha1": "s1", "sha256": "s256"}},
    "info": {"id": 42},
    "malscore": 7.5,
    "detections": [{"family": "Formbook", "details": [{"Yara": "Formbook"}]}],
    "ttps": [
        {"signature": "antivm_generic", "ttps": ["T1497", "T1082"], "mbcs": []},
    ],
}


@pytest.fixture
def connector(cape_module):
    """A connector with a mocked helper, without reading any configuration."""
    connector = cape_module.CapeSandboxConnector.__new__(
        cape_module.CapeSandboxConnector
    )
    connector.helper = MagicMock()
    connector.helper.api.stix_cyber_observable.update_field.return_value = OBSERVABLE
    connector.helper.api.label.create.side_effect = lambda value, color: {
        "id": f"label-{value}"
    }
    connector.identity = "identity--6f3c9a1e-2b4d-4c8e-9f0a-1b2c3d4e5f60"
    connector.cape_api_url = "http://cape.local"
    connector.less_noise = False
    return connector


def test_attack_patterns_are_created_for_every_ttp(connector):
    connector._send_knowledge(OBSERVABLE, REPORT)

    bundle_objects = connector.helper.stix2_create_bundle.call_args.args[0]
    attack_patterns = [o for o in bundle_objects if o["type"] == "attack-pattern"]
    uses = [o for o in bundle_objects if o["type"] == "relationship"]

    assert sorted(ap["x_mitre_id"] for ap in attack_patterns) == ["T1082", "T1497"]
    assert {ap["name"] for ap in attack_patterns} == {"antivm_generic"}
    assert {r["target_ref"] for r in uses} == {ap["id"] for ap in attack_patterns}
    connector.helper.send_stix2_bundle.assert_called_once()


def test_detected_family_becomes_a_label(connector):
    connector._send_knowledge(OBSERVABLE, REPORT)

    connector.helper.api.label.create.assert_called_once_with(
        value="Formbook", color="#0059f7"
    )
    connector.helper.api.stix_cyber_observable.add_label.assert_called_once_with(
        id=OBSERVABLE["id"], label_id="label-Formbook"
    )
