"""CVE records of the CVEProject/cvelistV5 git repository as a StixDataProvider.

Every change of a record is a commit of the repository. A poll fetches the
branch, finds the last commit dated before the cursor (the base) and lists the
record files that differ between the base and the fetched branch: the ids of
the records added or updated after the cursor.

Polling rules (shared by every provider):

- a poll is all or nothing: it fetches and lists the whole difference, or
  raises; the caller then keeps its cursor and runs the whole poll again;
- the next cursor is the time the poll started minus POLL_OVERLAP, which
  absorbs clock drift and commits dated a little before they are pushed; ids
  seen again are harmless;
- there is no paging: the difference between two commits is computed at once
  on the local clone, sorted on the file path, that is on the CVE id;
- ids are returned once per poll;
- when the local history holds no commit before the cursor, every record of
  the branch is returned (a superset, never a gap).
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Self

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator
from stix2 import Bundle
from stix2.v21.base import _STIXBase21

from cvelistv5_cve.client import Cvelistv5CveClient, parse_record_path
from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.settings import Cvelistv5CveSettings
from cvelistv5_cve.transform import (
    IdentitiesCreator,
    NotesCreator,
    SoftwareCreator,
    VulnerabilityCreator,
    link_notes_to_vulnerability,
    link_software_to_identity,
    link_software_to_vulnerability,
)

POLL_OVERLAP = timedelta(minutes=5)
DEFAULT_LOOKBACK = timedelta(days=30)
# The shallow history goes back this far before the cursor, so that it holds
# the last commit dated before the cursor (the repository commits every few
# minutes).
HISTORY_MARGIN = timedelta(days=1)
DEFAULT_START_YEAR = 2024


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(moment: datetime) -> datetime:
    """A date without time zone is taken as UTC."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


class Cvelistv5CveDataProvider(StixDataProvider[CveRecord, Cvelistv5CveSettings]):
    def __init__(
        self,
        client: Cvelistv5CveClient,
        start_date: datetime | None = None,
        start_year: int = DEFAULT_START_YEAR,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.client = client
        self.start_date = start_date
        self.start_year = start_year
        self.now = now

    @classmethod
    def get_settings_type(cls) -> type[Cvelistv5CveSettings]:
        return Cvelistv5CveSettings

    @classmethod
    def from_settings(cls, config: Cvelistv5CveSettings) -> Self:
        client = Cvelistv5CveClient.connect(
            repo_url=config.repo_url,
            local_path=config.local_path,
            branch=config.repo_branch,
        )
        return cls(
            client=client,
            start_date=config.cve_start_date,
            start_year=config.history_start_year,
        )

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        """Ids of the CVE records added or updated after ``cursor``; raise on any error."""
        poll_start = self.now()
        since = _as_utc(cursor or self.start_date or poll_start - DEFAULT_LOOKBACK)

        self.client.fetch(shallow_since=since - HISTORY_MARGIN)
        base = self.client.last_commit_before(since)
        ids: dict[str, None] = {}  # ordered set
        for path in self.client.changed_paths(base):
            parsed = parse_record_path(path)
            if parsed is None:
                continue  # delta.json, deltaLog.json, other aggregates
            year, cve_id = parsed
            if year >= self.start_year:
                ids[cve_id] = None

        return PollResult(ids=list(ids), next_cursor=poll_start - POLL_OVERLAP)

    def extract(self, id: str) -> CveRecord:
        """Full record of one CVE at the fetched branch; raise on any error."""
        return CveRecord.model_validate(self.client.read_record(id))

    @property
    def name(self) -> str:
        return "cvelistV5 CVE records"

    def get_object_creators(self) -> list[StixObjectCreator[CveRecord, _STIXBase21]]:
        return [VulnerabilityCreator(), IdentitiesCreator(), SoftwareCreator(), NotesCreator()]

    def add_relationships(self, data: CveRecord, bundle: Bundle) -> Bundle:
        relationships = [
            *link_software_to_vulnerability(data, bundle),
            *link_software_to_identity(data, bundle),
        ]
        notes = link_notes_to_vulnerability(data, bundle)  # replace the creator's notes
        replaced = {note["id"] for note in notes}
        objects = [obj for obj in bundle.get("objects", []) if obj["id"] not in replaced]
        return Bundle(objects=[*objects, *notes, *relationships])
