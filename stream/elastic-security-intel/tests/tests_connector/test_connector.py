from unittest.mock import MagicMock

import pytest
from elastic_security_intel_connector import ElasticSecurityIntelConnector


def _build_connector(batch_size: int) -> ElasticSecurityIntelConnector:
    """Build a connector without starting the helper or calling Elastic."""
    connector = ElasticSecurityIntelConnector.__new__(ElasticSecurityIntelConnector)
    connector.config = MagicMock()
    connector.config.elastic_security.batch_size = batch_size
    connector.helper = MagicMock()
    connector.api = MagicMock()
    connector.api.bulk_create_indicators.return_value = {"created": 0, "errors": []}
    return connector


def _observables(count: int) -> list[dict]:
    return [
        {"type": "ipv4-addr", "value": f"198.51.100.{index}"} for index in range(count)
    ]


def test_process_observable_batch_should_split_bulk_calls_by_batch_size():
    connector = _build_connector(batch_size=2)
    observables = _observables(4)

    connector._process_observable_batch(observables, "create")

    assert connector.api.bulk_create_indicators.call_count == 2
    sent_batches = [
        call.args[0] for call in connector.api.bulk_create_indicators.call_args_list
    ]
    assert sent_batches == [observables[:2], observables[2:]]
    connector.api.create_indicator.assert_not_called()


def test_process_observable_batch_should_send_one_bulk_call_when_batch_fits():
    connector = _build_connector(batch_size=100)
    observables = _observables(2)

    connector._process_observable_batch(observables, "create")

    connector.api.bulk_create_indicators.assert_called_once_with(observables)
    connector.api.create_indicator.assert_not_called()


def test_process_observable_batch_should_create_one_by_one_with_batch_size_one():
    connector = _build_connector(batch_size=1)
    observables = _observables(2)

    connector._process_observable_batch(observables, "create")

    connector.api.bulk_create_indicators.assert_not_called()
    assert connector.api.create_indicator.call_count == 2


@pytest.mark.parametrize(
    "operation, api_method",
    [("update", "update_indicator"), ("delete", "delete_indicator")],
)
def test_process_observable_batch_should_process_update_and_delete_individually(
    operation, api_method
):
    connector = _build_connector(batch_size=1)
    observables = _observables(2)

    connector._process_observable_batch(observables, operation)

    assert getattr(connector.api, api_method).call_count == 2
    connector.api.bulk_create_indicators.assert_not_called()
