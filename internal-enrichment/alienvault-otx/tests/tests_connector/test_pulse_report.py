from datetime import datetime, timedelta, timezone

from connector.pulse_report import PulseReport
from connectors_sdk.models import Report
from pycti import Report as PyctiReport

NAME = "Example Scanner Campaign"
CREATED = datetime(2018, 2, 10, 0, 36, 0, 396000, tzinfo=timezone.utc)


def test_pulse_report_should_have_the_id_of_the_alienvault_external_import():
    # Given a report published at the (UTC) creation date of a pulse
    report = PulseReport(name=NAME, publication_date=CREATED)

    # When making the STIX report
    stix_report = report.to_stix2_object()

    # Then its id is the one built from the naive date, as the external import does
    assert stix_report.id == PyctiReport.generate_id(
        NAME, datetime(2018, 2, 10, 0, 36, 0, 396000)
    )
    assert stix_report.id != Report(name=NAME, publication_date=CREATED).id


def test_pulse_report_should_give_the_same_id_for_the_same_instant_in_any_timezone():
    # Given the same instant, in UTC and in another timezone
    paris = timezone(timedelta(hours=2))
    utc_report = PulseReport(name=NAME, publication_date=CREATED)
    paris_report = PulseReport(name=NAME, publication_date=CREATED.astimezone(paris))

    # When making the STIX reports
    # Then the ids are the same
    assert paris_report.to_stix2_object().id == utc_report.to_stix2_object().id


def test_pulse_report_should_only_differ_from_a_plain_report_by_its_id():
    # Given a report and its plain SDK equivalent
    arguments = {
        "name": NAME,
        "publication_date": CREATED,
        "description": "Invented pulse.",
        "report_types": ["threat-report"],
    }
    pulse_stix = dict(PulseReport(**arguments).to_stix2_object())
    plain_stix = dict(Report(**arguments).to_stix2_object())

    # When comparing their properties
    # Then only the id differs and the publication date is unchanged
    assert pulse_stix.pop("id") != plain_stix.pop("id")
    # The creation and modification times are the time of the call
    for stix in (pulse_stix, plain_stix):
        stix.pop("created")
        stix.pop("modified")
    assert pulse_stix == plain_stix
    assert pulse_stix["published"] == CREATED


def test_pulse_report_model_id_should_be_the_id_of_its_stix_report():
    # Given a report of a pulse
    report = PulseReport(name=NAME, publication_date=CREATED)

    # When reading its id, as a relationship or a note built on it would
    # Then it is the id of the STIX report sent, not the one of a plain `Report`
    assert report.id == report.to_stix2_object().id
    assert report.id != Report(name=NAME, publication_date=CREATED).id
