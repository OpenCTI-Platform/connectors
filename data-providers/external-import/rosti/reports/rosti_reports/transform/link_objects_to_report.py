"""Report ``object_refs`` (reports_processor.py:372)."""

from stix2 import Bundle
from stix2.v21 import Report

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import objects_of_type, with_object_refs


def link_objects_to_report(data: RostiReport, bundle: Bundle) -> list[Report]:
    """The report of the bundle with ``object_refs`` listing every other object
    of the bundle (the contained objects and their relationships). Not a
    relationship object: the provider replaces the report by this one."""
    return [with_object_refs(bundle, report) for report in objects_of_type(bundle, "report")]
