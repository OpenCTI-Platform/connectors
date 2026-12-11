"""The indicators of the IOCs and YARA rules (converter.py:467-497, 703-721)."""

from stix2.v21 import Indicator

from shared.transformer import Criticality, StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import (
    indicator_description,
    indicator_detection,
    indicator_score,
    indicator_types,
    indicator_units,
    indicator_valid_from,
    ioc_tags,
    opencti_reference,
    record_dates,
)


class IndicatorCreator(StixObjectCreator[RostiReport, Indicator]):
    """One indicator per IOC, per combined group of IOCs (same ``entity_ref``)
    and per YARA rule, once per pattern.

    OpenCTI-only data is carried as external references: the score
    (``x_opencti_score``, from the false-positive risk) and the detection flag
    (``x_opencti_detection``). The IOCs the connector skips (invalid value,
    unsupported type) build nothing.
    """

    criticality = Criticality.NICE_TO_HAVE

    def transform(self, item: RostiReport) -> list[Indicator]:
        indicators = []
        for unit in indicator_units(item):
            tags = unit.yara_tags if unit.pattern_type == "yara" else ioc_tags(unit.iocs)
            references = []
            score = indicator_score(unit)
            if score is not None:
                references.append(opencti_reference("x_opencti_score", score))
            references.append(opencti_reference("x_opencti_detection", indicator_detection(unit)))
            indicators.append(
                Indicator(
                    name=unit.name,
                    description=indicator_description(unit),
                    pattern=unit.pattern,
                    pattern_type=unit.pattern_type,
                    valid_from=indicator_valid_from(unit, item),
                    indicator_types=["malicious-activity"]
                    if unit.pattern_type == "yara"
                    else indicator_types(tags),
                    labels=tags or None,
                    external_references=references,
                    **record_dates(item),
                )
            )
        return indicators
