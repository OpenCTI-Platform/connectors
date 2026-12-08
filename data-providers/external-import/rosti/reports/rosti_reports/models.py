"""Native data model: a Rösti report as the API v2 returns it, with its IOCs and YARA rules."""

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class _Record(BaseModel):
    """Only the fields the provider relies on are typed; every other field of
    the record is kept as received (``extra="allow"``)."""

    model_config = ConfigDict(extra="allow")


class RostiCount(_Record):
    iocs: int = 0
    yara_rules: int = 0
    mitre_ids: int = 0


class RostiNote(_Record):
    action: str | None = None
    comment: str | None = None


class RostiIOC(_Record):
    id: str
    type: str
    value: str
    entity_ref: str | None = None  # IOCs sharing it describe the same thing


class RostiYaraRule(_Record):
    id: str
    name: str
    rule: str


class RostiReport(_Record):
    """Report details (``GET /reports/{id}?mitre_ids=true&cve=true&notes=true``),
    with all its IOCs (``GET /reports/{id}/iocs``) and YARA rules
    (``GET /reports/{id}/yara-rules``). MITRE ids, CVEs and the source are
    kept as received."""

    id: str
    title: str
    last_updated: dt.datetime
    date: dt.date | None = None
    url: str | None = None
    count: RostiCount = Field(default_factory=RostiCount)
    notes: list[RostiNote] | None = None
    iocs: list[RostiIOC] = Field(default_factory=list)
    yara_rules: list[RostiYaraRule] = Field(default_factory=list)

    @property
    def hide_yara(self) -> bool:
        """True when a note asks to hide the YARA rules of the report."""
        return any(note.action == "hide_yara" for note in self.notes or [])
