"""Source failures must not be recorded as unattempted capacity deferrals."""

from copy import deepcopy
from unittest.mock import MagicMock

import pytest
from connector.api_client import RansomLookCycleBudgetExhausted

# pylint: disable=unused-import
from .test_overflow_progress import overflow_source  # noqa: F401

# pylint: enable=unused-import


@pytest.mark.parametrize("failed_method", ["_try_get_group_data", "_get_post_data"])
@pytest.mark.parametrize("failure_kind", ["http", "transport"])
def test_source_failure_budget_exception_preserves_state(
    overflow_source, failed_method, failure_kind  # noqa: F811
):
    connector, _, _, deliveries, state, _, _ = overflow_source
    original = {"claims": {"last_successful_run": "2026-11-19T00:00:00+00:00"}}
    state["value"] = deepcopy(original)
    failure = RansomLookCycleBudgetExhausted("source failure exhausted deadline")
    if failure_kind == "http":
        failure.source_failure = True
    else:
        failure.transport_reason = "timeout"
    failing_call = MagicMock(side_effect=failure)
    setattr(connector, failed_method, failing_call)

    with pytest.raises(RansomLookCycleBudgetExhausted) as raised:
        connector.process_message()

    assert raised.value is failure
    failing_call.assert_called_once()
    assert state["value"] == original
    assert deliveries == []
