"""Regression coverage for reuse of one scheduled connector instance."""

from unittest.mock import MagicMock

import pytest
from malpedia_connector import MalpediaConnector


@pytest.fixture
def connector():
    config = MagicMock()
    config.malpedia.auth_key = None
    config.malpedia.default_marking = "TLP:WHITE"
    config.connector.duration_period.total_seconds.return_value = 300
    helper = MagicMock()
    helper.connect_name = "Malpedia"
    connector = MalpediaConnector(config=config, helper=helper)
    # Copy the bundle input so later list mutations cannot hide stale objects.
    helper.stix2_create_bundle.side_effect = lambda objects: list(objects)
    return connector


def test_repeated_runs_only_publish_current_cycle(connector):
    def process_family():
        connector.stix_objects.append({"family": cycle})
        connector.stix_relationships.append({"relationship": cycle})

    connector._process_families = process_family

    for cycle in range(10):
        connector._run_malpedia_process()

        bundle = connector.helper.send_stix2_bundle.call_args.args[0]
        assert len(bundle) == 3
        assert bundle[1:] == [{"family": cycle}, {"relationship": cycle}]

    assert connector.helper.send_stix2_bundle.call_count == 10


def test_retry_discards_objects_from_interrupted_cycle(connector):
    def interrupted_family():
        connector.stix_objects.append({"family": "interrupted"})
        connector.stix_relationships.append({"relationship": "interrupted"})
        raise RuntimeError("interrupted import")

    connector._process_families = interrupted_family
    with pytest.raises(RuntimeError, match="interrupted import"):
        connector._run_malpedia_process()

    connector.helper.send_stix2_bundle.assert_not_called()
    connector._process_families = lambda: None

    connector._run_malpedia_process()

    bundle = connector.helper.send_stix2_bundle.call_args.args[0]
    assert len(bundle) == 1
    assert bundle[0].type == "identity"
    assert connector.stix_relationships == []
