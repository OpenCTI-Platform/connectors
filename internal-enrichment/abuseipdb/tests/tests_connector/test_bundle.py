from datetime import datetime, timezone

from src.connector.bundle import EnrichmentBundle, aggregate_reports


def test_add_if_absent_skips_ids_already_incoming():
    incoming = [{"id": "identity--1", "type": "identity"}, {"type": "no-id"}]
    bundle = EnrichmentBundle(incoming)

    bundle.add_if_absent({"id": "identity--1", "type": "identity"})
    bundle.add_if_absent({"id": "identity--2", "type": "identity"})
    bundle.add_if_absent({"id": "identity--2", "type": "identity"})

    # Mutated in place, as the connector sends the incoming list
    assert bundle.stix_objects is incoming
    assert [obj.get("id") for obj in incoming] == [
        "identity--1",
        None,
        "identity--2",
    ]


def test_country_is_added_once():
    incoming = []
    bundle = EnrichmentBundle(incoming)

    first = bundle.add_country("DE")
    second = bundle.add_country("DE")

    assert first.id == second.id
    assert first.country == "DE"
    assert len(incoming) == 1


def test_country_already_incoming_is_not_duplicated():
    incoming = []
    EnrichmentBundle(incoming).add_country("DE")
    bundle = EnrichmentBundle(incoming)

    bundle.add_country("DE")

    assert len(incoming) == 1


def _report(reported_at, categories, country="DE"):
    report = {"reportedAt": reported_at, "categories": categories}
    if country:
        report["reporterCountryCode"] = country
    return report


def test_aggregate_reports_is_order_independent():
    reports = [
        _report("2025-03-01T10:00:00+00:00", [18]),
        _report("2025-01-01T10:00:00+00:00", [14, 18]),
        _report("2025-02-01T10:00:00+00:00", [22]),
    ]

    categories, countries = aggregate_reports(reports)
    categories_rev, countries_rev = aggregate_reports(list(reversed(reports)))

    assert categories == [18, 14, 22]
    assert categories_rev == [22, 14, 18]
    assert countries == countries_rev
    assert countries["DE"].count == 3
    assert countries["DE"].first_seen == datetime(2025, 1, 1, 10, tzinfo=timezone.utc)
    assert countries["DE"].last_seen == datetime(2025, 3, 1, 10, tzinfo=timezone.utc)


def test_aggregate_reports_skips_report_without_country():
    categories, countries = aggregate_reports(
        [_report("2025-01-01T10:00:00+00:00", [7], country=None)]
    )

    assert categories == [7]
    assert countries == {}


def test_aggregate_reports_normalises_to_utc():
    _, countries = aggregate_reports(
        [
            _report("2025-01-01T10:00:00", [7], country="FR"),
            _report("2025-01-01T12:00:00+02:00", [7], country="US"),
        ]
    )

    expected = datetime(2025, 1, 1, 10, tzinfo=timezone.utc)
    assert countries["FR"].first_seen == expected
    assert countries["US"].first_seen == expected
    assert countries["US"].first_seen.tzinfo == timezone.utc
