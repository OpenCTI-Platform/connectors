"""Main object: native indicator -> its STIX indicator (builder.py:417)."""

import logging
from typing import ClassVar

from shared.stix_extensions import INDICATOR_DETECTION, IndicatorDetectionExtension
from shared.transformer import Criticality, StixObjectCreator
from stix2 import EqualityComparisonExpression, ObjectPath, ObservationExpression, StringConstant
from stix2.v21 import Indicator, KillChainPhase

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    indicator_labels,
    indicator_types,
    observable_kind,
    observable_path,
    record_dates,
)

LOGGER = logging.getLogger(__name__)


class IndicatorCreator(StixObjectCreator[CrowdStrikeIndicator, Indicator]):
    """The indicator, with a STIX pattern on its value. The connector logs and
    goes on when this fails (builder.py:460): nice to have."""

    criticality: ClassVar[Criticality] = Criticality.NICE_TO_HAVE

    KILL_CHAIN_NAME = "lockheed-martin-cyber-kill-chain"

    # CrowdStrike kill chain -> Lockheed Martin phase (utils/constants.py:17).
    KILL_CHAIN_PHASES = {
        "Reconnaissance": "reconnaissance",
        "Weaponization": "weaponization",
        "Delivery": "delivery",
        "Exploitation": "exploitation",
        "Installation": "installation",
        "C2": "command-and-control",
        "ActionOnObjectives": "action-on-objectives",
    }

    def transform(self, item: CrowdStrikeIndicator) -> list[Indicator]:
        # No publication date: the connector's indicator fails (builder.py:431)
        # and is skipped; the observable is kept.
        if observable_kind(item) is None or item.published_date is None:
            return []
        stix_type, path = observable_path(item)
        indicator = Indicator(
            name=item.indicator,
            pattern=self.pattern(stix_type, path, item.indicator),
            pattern_type="stix",
            valid_from=item.published_date,
            **record_dates(item),
            indicator_types=indicator_types(item) or None,
            kill_chain_phases=self.kill_chain_phases(item) or None,
            labels=indicator_labels(item) or None,
            extensions={
                INDICATOR_DETECTION.id: IndicatorDetectionExtension(main_observable_type=stix_type)
            },
        )
        return [indicator]

    def pattern(self, stix_type: str, path: list[str], value: str) -> str:
        """``[<type>:<path> = '<value>']`` (utils/indicators.py:53)."""
        comparison = EqualityComparisonExpression(ObjectPath(stix_type, path), StringConstant(value))
        return str(ObservationExpression(str(comparison)))

    def kill_chain_phases(self, item: CrowdStrikeIndicator) -> list[KillChainPhase]:
        """Lockheed Martin phases of ``kill_chains``; unknown ones are logged and
        skipped (builder.py:160)."""
        phases: list[KillChainPhase] = []
        for kill_chain in dict.fromkeys(item.kill_chains):
            phase = self.KILL_CHAIN_PHASES.get(kill_chain)
            if phase is None:
                LOGGER.warning("Unknown kill chain: %s", kill_chain)
                continue
            phases.append(KillChainPhase(kill_chain_name=self.KILL_CHAIN_NAME, phase_name=phase))
        return phases
