"""Tests for the final flush of the orchestrators: its error is raised, so pycti reports it."""

from unittest.mock import MagicMock

import pytest
from connector.src.custom.orchestrators.campaign.orchestrator_campaign import (
    OrchestratorCampaign,
)
from connector.src.custom.orchestrators.malware.orchestrator_malware import (
    OrchestratorMalware,
)
from connector.src.custom.orchestrators.report.orchestrator_report import (
    OrchestratorReport,
)
from connector.src.custom.orchestrators.software_toolkit.orchestrator_software_toolkit import (
    OrchestratorSoftwareToolkit,
)
from connector.src.custom.orchestrators.threat_actor.orchestrator_threat_actor import (
    OrchestratorThreatActor,
)
from connector.src.custom.orchestrators.vulnerability.orchestrator_vulnerability import (
    OrchestratorVulnerability,
)

ORCHESTRATORS = [
    OrchestratorCampaign,
    OrchestratorMalware,
    OrchestratorReport,
    OrchestratorSoftwareToolkit,
    OrchestratorThreatActor,
    OrchestratorVulnerability,
]


def _orchestrator_with(
    orchestrator_class: type, batch_processor: MagicMock
) -> MagicMock:
    """An orchestrator reduced to what the flush uses: its logger and batch processor."""
    orchestrator = object.__new__(orchestrator_class)
    orchestrator.logger = MagicMock()
    orchestrator.batch_processor = batch_processor
    return orchestrator


@pytest.mark.parametrize("orchestrator_class", ORCHESTRATORS, ids=lambda c: c.__name__)
def test_given_a_failing_flush_when_flush_then_the_error_is_logged_and_raised(
    orchestrator_class: type,
) -> None:
    """The error is raised, and the final state is not updated."""
    batch_processor = MagicMock()
    batch_processor.flush.side_effect = RuntimeError("flush failed")
    orchestrator = _orchestrator_with(orchestrator_class, batch_processor)

    with pytest.raises(RuntimeError, match="flush failed"):
        orchestrator._flush_batch_processor()

    orchestrator.logger.error.assert_called_once()
    batch_processor.update_final_state.assert_not_called()


@pytest.mark.parametrize("orchestrator_class", ORCHESTRATORS, ids=lambda c: c.__name__)
def test_given_a_successful_flush_when_flush_then_the_final_state_is_updated(
    orchestrator_class: type,
) -> None:
    """Without error, the remaining items are flushed and the state is updated."""
    batch_processor = MagicMock()
    orchestrator = _orchestrator_with(orchestrator_class, batch_processor)

    orchestrator._flush_batch_processor()

    batch_processor.flush.assert_called_once()
    batch_processor.update_final_state.assert_called_once()
    orchestrator.logger.error.assert_not_called()
