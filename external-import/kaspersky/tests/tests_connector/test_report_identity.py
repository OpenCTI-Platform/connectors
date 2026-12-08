"""Tests for the Master IoC and Master YARA report identity (issue #8004)."""

from datetime import datetime, timedelta, timezone
from typing import List, Optional
from unittest.mock import MagicMock

import pytest
from kaspersky.models import Publication
from kaspersky.report_identity import (
    _PUBLICATION_LIST_LIMIT,
    ReportIdentityResolver,
    report_name_key,
)
from kaspersky.utils import datetime_to_timestamp
from pycti import Report

_NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def make_publication(
    name: str,
    published: datetime,
    updated: Optional[datetime] = None,
    publication_id: str = "pub-1",
) -> Publication:
    """Build a publication as returned by the publication list endpoint."""
    return Publication.parse_obj(
        {
            "id": publication_id,
            "updated": updated or published,
            "published": published,
            "name": name,
            "desc": "",
            "report_group": "apt",
            "tags": [],
            "tags_industry": [],
            "tags_geo": [],
            "tags_actors": [],
        }
    )


def make_resolver(
    publications: List[Publication], pinned_dates: Optional[dict] = None
) -> ReportIdentityResolver:
    """Build a resolver whose client lists the given publications."""
    client = MagicMock()
    client.get_publications.return_value = publications
    return ReportIdentityResolver(MagicMock(), client, pinned_dates, now=lambda: _NOW)


@pytest.mark.parametrize(
    "master_name",
    [
        "Monthly APT activity report – June 2026",
        "Monthly APT activity report -- June 2026",
        "Monthly APT activity report — June 2026",
        "monthly apt activity report  -  june 2026 ",
    ],
)
def test_report_name_key_matches_dash_case_and_space_variants(master_name):
    """Kaspersky spells the same dash in several ways across its files."""
    assert report_name_key(master_name) == report_name_key(
        "Monthly APT activity report  – June 2026"
    )


def test_report_name_key_matches_quote_variants():
    """A typographic apostrophe matches a plain one."""
    assert report_name_key("Armored Likho’s campaign") == report_name_key(
        "Armored Likho's campaign"
    )


def test_report_name_key_keeps_different_names_apart():
    """Normalization does not merge different publications."""
    assert report_name_key("Monthly APT activity report – June 2026") != (
        report_name_key("Monthly APT activity report – May 2026")
    )


def test_resolve_uses_the_matching_publication_identity():
    """A matching publication gives its exact name and `published` date."""
    published = datetime(2026, 7, 2, 14, 57, 12, tzinfo=timezone.utc)
    publication = make_publication("Monthly APT activity report – June 2026", published)
    resolver = make_resolver([publication])

    identity = resolver.resolve(
        "Monthly APT activity report -- June 2026", datetime(2026, 7, 10)
    )

    assert identity.name == publication.name
    assert identity.published == published
    # Same ID as the Report built by the `publication` scope.
    assert Report.generate_id(*identity) == Report.generate_id(
        publication.name, publication.published
    )
    assert resolver.pinned_dates == {}


def test_resolve_drops_a_pinned_date_once_the_publication_matches():
    """A date pinned for a name that now matches a publication is removed."""
    published = datetime(2026, 7, 2, tzinfo=timezone.utc)
    resolver = make_resolver(
        [make_publication("Report A", published)],
        {"Report A": "2026-07-10T00:00:00", "Report B": "2026-07-11T00:00:00"},
    )

    assert resolver.resolve("Report A", None).published == published
    assert resolver.pinned_dates == {"Report B": "2026-07-11T00:00:00"}


def test_resolve_keeps_the_oldest_publication_of_a_shared_name():
    """Two publications with the same name: the oldest one is used."""
    oldest = make_publication(
        "Shared name", datetime(2019, 1, 1, tzinfo=timezone.utc), publication_id="a"
    )
    newest = make_publication(
        "Shared name", datetime(2021, 1, 1, tzinfo=timezone.utc), publication_id="b"
    )

    resolver = make_resolver([newest, oldest])

    assert resolver.resolve("Shared name", None).published == oldest.published


def test_resolve_pins_the_first_date_of_an_unmatched_name():
    """#8004: an unmatched name keeps its first date when the file date moves."""
    first_resolver = make_resolver([])
    first = first_resolver.resolve("Unlisted report", datetime(2026, 11, 1))

    # Next run: the earliest row of the report left the file.
    second_resolver = make_resolver([], first_resolver.pinned_dates)
    second = second_resolver.resolve("Unlisted report", datetime(2026, 11, 15))

    assert first == second
    assert second.published == datetime(2026, 11, 1)
    assert Report.generate_id(*first) == Report.generate_id(*second)


def test_resolve_reuses_the_pin_of_another_spelling():
    """An unmatched name spelled differently keeps the first name and date."""
    first_resolver = make_resolver([])
    first = first_resolver.resolve("Campaign -- June", datetime(2026, 6, 1))

    # Master YARA, or a later run, spells the dash differently.
    second_resolver = make_resolver([], first_resolver.pinned_dates)
    second = second_resolver.resolve("Campaign – June", datetime(2026, 6, 20))

    assert second == first
    assert Report.generate_id(*second) == Report.generate_id(*first)
    assert second_resolver.pinned_dates == {"Campaign -- June": "2026-06-01T00:00:00"}


def test_resolve_drops_the_pins_of_every_spelling_once_the_publication_matches():
    """Every spelling pinned for a name is removed once its publication is listed."""
    published = datetime(2026, 7, 2, tzinfo=timezone.utc)
    resolver = make_resolver(
        [make_publication("Report A – June", published)],
        {
            "Report A -- June": "2026-07-10T00:00:00",
            "Report A — June": "2026-07-11T00:00:00",
            "Report B": "2026-07-12T00:00:00",
        },
    )

    assert resolver.resolve("Report A - June", None).published == published
    assert resolver.pinned_dates == {"Report B": "2026-07-12T00:00:00"}


@pytest.mark.parametrize(
    "first_published",
    [datetime(2026, 11, 1), datetime(2026, 11, 1, 8, 30, tzinfo=timezone.utc)],
    ids=["naive", "aware"],
)
def test_pinned_date_round_trip_keeps_the_report_id(first_published):
    """The ID depends on the date being naive or aware: the state keeps it."""
    first_resolver = make_resolver([])
    first = first_resolver.resolve("Unlisted report", first_published)

    second = make_resolver([], first_resolver.pinned_dates).resolve(
        "Unlisted report", None
    )

    assert second.published.tzinfo == first_published.tzinfo
    assert Report.generate_id(*second) == Report.generate_id(*first)


def test_resolve_pins_the_current_date_when_there_is_no_date():
    """A report without any date in the file is pinned on its first run."""
    resolver = make_resolver([])

    identity = resolver.resolve("Undated report", None)

    assert identity.published == _NOW
    assert resolver.pinned_dates == {"Undated report": _NOW.isoformat()}


def test_resolve_replaces_an_invalid_pinned_date():
    """A corrupted state value is logged and replaced, not raised."""
    resolver = make_resolver([], {"Unlisted report": "not a date"})

    identity = resolver.resolve("Unlisted report", datetime(2026, 11, 1))

    assert identity.published == datetime(2026, 11, 1)
    resolver.helper.connector_logger.warning.assert_called_once()


def test_publications_are_listed_once_and_only_when_needed():
    """The publication list is fetched lazily, once per resolver."""
    resolver = make_resolver([])
    resolver.client.get_publications.assert_not_called()

    resolver.resolve("Report A", datetime(2026, 1, 1))
    resolver.resolve("Report B", datetime(2026, 1, 2))

    resolver.client.get_publications.assert_called_once()


class _CappedPublicationList:
    """Fake publication list endpoint: filters on `updated`, capped at 1000."""

    def __init__(self, publications: List[Publication]) -> None:
        self.publications = publications
        self.call_count = 0

    def __call__(self, date_start: datetime, date_end: datetime) -> List[Publication]:
        self.call_count += 1
        start = datetime_to_timestamp(date_start)
        end = datetime_to_timestamp(date_end)
        selected = [
            p
            for p in self.publications
            if start <= datetime_to_timestamp(p.updated) <= end
        ]
        return selected[:_PUBLICATION_LIST_LIMIT]


def test_publication_list_is_split_until_no_window_is_capped():
    """1835 publications over 11 years: every one is listed despite the cap."""
    first_day = datetime(2015, 5, 7, tzinfo=timezone.utc)
    publications = [
        make_publication(
            f"Publication {index}",
            first_day + timedelta(days=2 * index),
            publication_id=str(index),
        )
        for index in range(1835)
    ]
    publication_list = _CappedPublicationList(publications)
    resolver = make_resolver([])
    resolver.client.get_publications.side_effect = publication_list

    # The oldest publication is beyond the first 1000 results.
    identity = resolver.resolve("Publication 0", None)

    assert identity.published == first_day
    assert len(resolver._publications) == 1835
    assert publication_list.call_count > 1


def test_publication_list_capped_within_one_day_is_logged():
    """More than 1000 publications updated the same day cannot be split."""
    same_day = datetime(2026, 1, 1, tzinfo=timezone.utc)
    publications = [
        make_publication(f"Publication {index}", same_day, publication_id=str(index))
        for index in range(_PUBLICATION_LIST_LIMIT + 5)
    ]
    resolver = make_resolver([])
    resolver.client.get_publications.side_effect = _CappedPublicationList(publications)

    resolver.resolve("Unlisted report", None)

    resolver.helper.connector_logger.warning.assert_called()
    assert len(resolver._publications) == _PUBLICATION_LIST_LIMIT
