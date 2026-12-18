"""Kaspersky Master IoC and Master YARA report identity module.

OpenCTI identifies a Report by its name and its ``published`` date
(``Report.generate_id(name, published)``). A Master IoC or Master YARA Report
therefore reuses the name and the ``published`` date of the Kaspersky
publication it belongs to, so OpenCTI merges it with the Report of the
``publication`` scope.

A Report whose name matches no publication keeps the date it was first created
with. That date is stored in the connector state, so the Report keeps the same
ID when the dates in the Master files change.
"""

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional

from kaspersky.client import KasperskyClient
from kaspersky.models import Publication
from kaspersky.utils import datetime_utc_now
from pycti import OpenCTIConnectorHelper

# The publication list endpoint returns at most 1000 publications per call and
# has no pagination: a window that reaches this size is split in two.
_PUBLICATION_LIST_LIMIT = 1000
_PUBLICATION_LIST_START = datetime(2010, 1, 1, tzinfo=timezone.utc)
_PUBLICATION_LIST_MIN_WINDOW = timedelta(days=1)

_DASHES = re.compile(r"[‐-―−-]+")
_QUOTES = re.compile(r"[‘’‛′]")


class ReportIdentity(NamedTuple):
    """Name and ``published`` date that make the ID of a Report."""

    name: str
    published: datetime


def report_name_key(name: str) -> str:
    """Return the key used to match a Master report name with a publication.

    Kaspersky writes the same dash or quote in several ways ("-", "--", "–",
    "—", "'", "’") and sometimes doubles spaces, so they are normalized.
    """
    key = unicodedata.normalize("NFKC", name).casefold()
    key = _DASHES.sub("-", key)
    key = _QUOTES.sub("'", key)
    return " ".join(key.split())


class ReportIdentityResolver:
    """Resolve the identity of Master IoC and Master YARA Reports."""

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        client: KasperskyClient,
        pinned_dates: Optional[Mapping[str, str]],
        now: Optional[Callable[[], datetime]] = None,
    ) -> None:
        """Initialize the resolver with the dates pinned in the connector state."""
        self.helper = helper
        self.client = client
        self._now = now
        self._pinned_dates: Dict[str, str] = dict(pinned_dates or {})
        self._publications: Optional[Dict[str, Publication]] = None

    def now(self) -> datetime:
        """Return the current date (the clock can be replaced in tests)."""
        if self._now is not None:
            return self._now()
        return datetime_utc_now()

    @property
    def pinned_dates(self) -> Dict[str, str]:
        """Return the dates to store in the connector state."""
        return dict(self._pinned_dates)

    def resolve(self, name: str, first_published: Optional[datetime]) -> ReportIdentity:
        """Return the identity of the Report named ``name``.

        :param name: Report name from the Master file.
        :param first_published: Date to pin when the name matches no
            publication and has no pinned date yet. The current date is used
            when it is ``None``.
        """
        key = report_name_key(name)
        publication = self._get_publications().get(key)
        if publication is not None:
            # A date pinned before the publication was listed is not needed.
            for pinned_name in self._get_pinned_names(key):
                del self._pinned_dates[pinned_name]
            return ReportIdentity(publication.name, publication.published)

        # The same report can be spelled differently in the Master IoC and the
        # Master YARA files, or from one run to the next: reuse the name and the
        # date pinned for any spelling of it.
        for pinned_name in self._get_pinned_names(key):
            pinned = self._get_pinned_date(pinned_name)
            if pinned is not None:
                return ReportIdentity(pinned_name, pinned)

        published = first_published if first_published is not None else self.now()
        self._pinned_dates[name] = published.isoformat()
        return ReportIdentity(name, published)

    def _get_pinned_names(self, key: str) -> List[str]:
        return [
            pinned_name
            for pinned_name in self._pinned_dates
            if report_name_key(pinned_name) == key
        ]

    def _get_pinned_date(self, name: str) -> Optional[datetime]:
        pinned = self._pinned_dates[name]
        try:
            # `isoformat` keeps a naive date naive and an aware date aware: the
            # Report ID depends on it.
            return datetime.fromisoformat(pinned)
        except (TypeError, ValueError):
            self.helper.connector_logger.warning(
                "Ignoring an invalid pinned report date in the state",
                meta={"report": name, "value": pinned},
            )
            del self._pinned_dates[name]
            return None

    def _get_publications(self) -> Dict[str, Publication]:
        if self._publications is None:
            self._publications = self._load_publications()
        return self._publications

    def _load_publications(self) -> Dict[str, Publication]:
        publications_by_key: Dict[str, Publication] = {}
        for publication in self._list_publications(_PUBLICATION_LIST_START, self.now()):
            key = report_name_key(publication.name)
            current = publications_by_key.get(key)
            # Several publications can share a name: keep the oldest one, which
            # does not change when a newer one is published.
            if current is None or publication.published < current.published:
                publications_by_key[key] = publication

        self.helper.connector_logger.info(
            "Loaded Kaspersky publications to identify Master reports",
            meta={"publication_count": len(publications_by_key)},
        )
        return publications_by_key

    def _list_publications(self, start: datetime, end: datetime) -> List[Publication]:
        publications = self.client.get_publications(date_start=start, date_end=end)
        if len(publications) < _PUBLICATION_LIST_LIMIT:
            return publications

        if end - start <= _PUBLICATION_LIST_MIN_WINDOW:
            self.helper.connector_logger.warning(
                "Kaspersky publication list truncated, some Master reports may not "
                "match their publication",
                meta={"start": start.isoformat(), "end": end.isoformat()},
            )
            return publications

        middle = start + (end - start) / 2
        return self._list_publications(start, middle) + self._list_publications(
            middle + timedelta(seconds=1), end
        )
