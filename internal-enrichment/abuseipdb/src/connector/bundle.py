from dataclasses import dataclass
from datetime import datetime, timezone

import stix2
from dateutil.parser import parse
from pycti import Location


class EnrichmentBundle:
    """The STIX objects sent back for a message, without duplicated ids.

    The incoming list can already hold objects (for example from an earlier
    playbook step): an object is appended only when its id is not already in
    the list. The given list is mutated in place.
    """

    def __init__(self, stix_objects: list) -> None:
        self.stix_objects = stix_objects
        self._seen_ids = {obj["id"] for obj in stix_objects if "id" in obj}

    def add_if_absent(self, obj) -> None:
        if obj["id"] not in self._seen_ids:
            self._seen_ids.add(obj["id"])
            self.stix_objects.append(obj)

    def add_country(self, code: str) -> stix2.Location:
        """Add the Country Location for a code once, and return it."""
        location = stix2.Location(
            id=Location.generate_id(code, "Country"),
            name=code,
            country=code,
            custom_properties={
                "x_opencti_location_type": "Country",
                "x_opencti_aliases": [code],
            },
        )
        self.add_if_absent(location)
        return location


@dataclass
class CountryReports:
    count: int
    first_seen: datetime
    last_seen: datetime


def aggregate_reports(reports: list) -> tuple[list, dict[str, CountryReports]]:
    """Summarise AbuseIPDB reports, whatever their order.

    Returns the categories in first-seen order and, per reporter country code,
    the number of reports with their first and last report dates (UTC). Reports
    without a country code are left out of the countries.
    """
    categories: list = []
    countries: dict[str, CountryReports] = {}
    for report in reports:
        for category in report["categories"]:
            if category not in categories:
                categories.append(category)

        country_code = report.get("reporterCountryCode")
        if not country_code:
            continue
        reported_at = parse(report["reportedAt"])
        if reported_at.tzinfo is None:
            reported_at = reported_at.replace(tzinfo=timezone.utc)
        reported_at = reported_at.astimezone(timezone.utc)
        current = countries.get(country_code)
        if current is None:
            countries[country_code] = CountryReports(1, reported_at, reported_at)
        else:
            current.count += 1
            current.first_seen = min(current.first_seen, reported_at)
            current.last_seen = max(current.last_seen, reported_at)
    return categories, countries
