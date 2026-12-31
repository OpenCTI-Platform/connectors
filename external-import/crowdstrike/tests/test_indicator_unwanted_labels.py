"""Tests for CROWDSTRIKE_INDICATOR_UNWANTED_LABELS (#8878).

The importer normalises CrowdStrike labels (``MaliciousConfidence/Medium``
becomes ``Malicious Confidence/Medium``), so the unwanted-label check must
ignore spaces and case, as the score check does since #6883.
"""

from unittest.mock import MagicMock

import pytest
from crowdstrike_feeds_connector.indicator.builder import IndicatorBundleBuilder


def _make_builder(unwanted_labels, indicator_labels):
    builder = MagicMock()
    builder.create_observables = True
    builder.create_indicators = True
    builder.indicator_unwanted_labels = unwanted_labels
    builder._get_labels.return_value = indicator_labels
    return builder


@pytest.mark.parametrize(
    "unwanted_labels, indicator_labels",
    [
        # Setting in CrowdStrike's raw form, label normalised by the importer
        (["MaliciousConfidence/Medium"], ["Malicious Confidence/Medium"]),
        # Setting already spaced, as the label shows in OpenCTI
        (["Malicious Confidence/Medium"], ["Malicious Confidence/Medium"]),
        # Case is ignored
        (["maliciousconfidence/medium"], ["Malicious Confidence/Medium"]),
        # Raw label, spaced setting
        (["Malicious Confidence/Low"], ["MaliciousConfidence/Low"]),
    ],
)
def test_unwanted_label_skips_indicator(unwanted_labels, indicator_labels):
    # GIVEN an indicator carrying a label configured as unwanted
    builder = _make_builder(unwanted_labels, indicator_labels)

    # WHEN building its observation
    observation = IndicatorBundleBuilder._create_observation(builder, [])

    # THEN the indicator is skipped with a warning
    assert observation is None
    builder.helper.connector_logger.warning.assert_called_once()
    builder._determine_score_by_labels.assert_not_called()


def test_other_labels_are_kept():
    # GIVEN an indicator whose labels are not configured as unwanted
    builder = _make_builder(
        ["MaliciousConfidence/Low"], ["Malicious Confidence/High", "Kill Chain/C2"]
    )

    # WHEN building its observation
    observation = IndicatorBundleBuilder._create_observation(builder, [])

    # THEN the indicator is processed
    assert observation is not None
    builder._determine_score_by_labels.assert_called_once()
