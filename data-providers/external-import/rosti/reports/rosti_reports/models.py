"""Native data model: a Rösti report as the API v2 returns it, with its IOCs and YARA rules.

Field sources:

- connector: the fields the connector reads, from its models
  (``external-import/rosti/src/rosti_client/models.py``) and their use in
  ``connector/converter.py``, ``connector/data_processors/reports_processor.py``
  and ``connector/yara_rules.py``;
- doc: the response schemas of ``GET /reports/{id}``, ``GET /reports/{id}/iocs``
  and ``GET /reports/{id}/yara-rules`` in the OpenAPI spec
  (https://registry.scalar.com/@bin/apis/rosti-api@latest, also served at
  https://api.rosti.dev/v2/openapi.json).

Only the ids, the names / titles / values and the report's ``last_updated`` are
required; every other field is optional, since the connector tolerates its
absence and docs.rosti.dev warns the spec was edited by hand. Fields neither
source mentions are kept as received (``extra="allow"``).
"""

import datetime as dt
from pydantic import BaseModel, ConfigDict, Field

class _Record(BaseModel):
    model_config = ConfigDict(extra="allow")


class RostiCount(_Record):
    """``count`` of a report (doc: Count)."""

    iocs: int = 0  # connector: reports_processor.py:198, skips the IOC call at 0
    yara_rules: int = 0  # connector: reports_processor.py:192, skips the YARA call at 0
    mitre_ids: int = 0  # connector: rosti_client/models.py:110


class RostiNote(_Record):
    """One of the report's ``notes`` (``notes=true``; doc: ReportNote)."""

    action: str | None = None  # "hide_yara"; connector: rosti_client/models.py:130
    comment: str | None = None  # connector: rosti_client/models.py:98


class RostiMitre(_Record):
    """One of the report's ``mitre_ids`` (``mitre_ids=true``; doc: Mitre)."""

    id: str | None = None  # connector: converter.py:741, reports_processor.py:136
    description: str | None = None  # the object's name; connector: converter.py:741-747
    # techniques, tactics, datasources, groups, software, campaigns, mitigations
    object_type: str | None = None  # connector: converter.py:733-749


class RostiCVE(_Record):
    """One of the report's ``cve`` entries (``cve=true``; doc: CVE)."""

    id: str | None = None  # connector: converter.py:754-762
    description: str | None = None  # connector: converter.py:755
    timestamp: dt.datetime | None = None  # connector: rosti_client/models.py:92


class RostiSourceArtwork(_Record):
    """``artwork`` of a source or a report (doc: SourceArtwork)."""

    favicon: str | None = None
    logo: str | None = None


class RostiSourceStatus(_Record):
    """``status`` of a source (doc: SourceStatus)."""

    active: bool | None = None
    deactivated_at: dt.datetime | None = None
    reason: str | None = None


class RostiSourceStats(_Record):
    """``stats`` of a source (doc: SourceStats)."""

    count: int | None = None
    most_recent_date: dt.date | None = None


class RostiSource(_Record):
    """``source`` of a report (doc: Source)."""

    id: str | None = None  # connector: rosti_client/models.py:102
    name: str | None = None  # connector: converter.py:789, 796
    url: str | None = None  # connector: rosti_client/models.py:104
    artwork: RostiSourceArtwork | None = None  # doc
    status: RostiSourceStatus | None = None  # doc
    stats: RostiSourceStats | None = None  # doc


class RostiFileType(_Record):
    """``type`` of an export file (doc: FileType)."""

    id: str | None = None
    name: str | None = None
    description: str | None = None
    mime_type: str | None = None
    extension: str | None = None


class RostiFile(_Record):
    """One of the report's ``exports`` (``exports=true``, not requested by the
    provider; doc: File)."""

    id: str | None = None
    filename: str | None = None
    path: str | None = None
    bucket: str | None = None
    size: int | None = None
    timestamp: dt.datetime | None = None
    type: RostiFileType | None = None
    category: str | None = None  # feed, report-export, bulk-export
    tags: list[str] | None = None


class RostiRisk(_Record):
    """False-positive ``risk`` of an IOC: -1 informational, 0 nothing found ...
    5 very high (doc: Risk)."""

    level: int | None = None  # connector: reports_processor.py:248, converter.py:274
    meaning: str | None = None  # connector: converter.py:460
    msg: str | None = None  # connector: converter.py:461-462
    disclaimer: str | None = None  # doc


class RostiIOC(_Record):
    """One IOC of ``GET /reports/{id}/iocs`` (doc: IOC)."""

    id: str  # connector: reports_processor.py:286
    type: str  # ip, domain, md5...; connector: converter.py:427
    value: str  # connector: converter.py:430
    category: str | None = None  # e.g. network_activity; connector: rosti_client/models.py:62
    date: dt.date | None = None  # connector: converter.py:488 (valid_from)
    ids: bool | None = None  # suitable for IDS; connector: converter.py:495, reports_processor.py:246
    report: str | None = None  # id of the report; connector: rosti_client/models.py:65
    comment: str | None = None  # connector: converter.py:451
    tags: list[str] | None = None  # connector: converter.py:445
    risk: RostiRisk | None = None  # connector: converter.py:272-274, 455-462
    timestamp: dt.datetime | None = None  # created or last updated; connector: rosti_client/models.py:69
    # IOCs sharing it describe the same thing (the hashes of one file, a domain
    # and its IP); connector: rosti_client/models.py:163-181
    entity_ref: str | None = None


class RostiYaraRule(_Record):
    """One YARA rule of ``GET /reports/{id}/yara-rules`` (doc: Yara)."""

    id: str  # connector: rosti_client/models.py:84
    name: str  # connector: converter.py:710, yara_rules.py:111-126
    rule: str  # connector: converter.py:707, yara_rules.py:99
    filename: str | None = None  # connector: rosti_client/models.py:86
    tags: list[str] | None = None  # connector: converter.py:715
    hash: str | None = None  # connector: rosti_client/models.py:89
    keyword: str | None = None  # global or private; doc
    report: str | None = None  # id of the report; doc


class RostiReport(_Record):
    """Report details (``GET /reports/{id}?mitre_ids=true&cve=true&notes=true``;
    doc: Report), with all its IOCs (``GET /reports/{id}/iocs``) and YARA rules
    (``GET /reports/{id}/yara-rules``)."""

    id: str  # connector: converter.py:801-827
    title: str  # connector: converter.py:806
    last_updated: dt.datetime  # connector: reports_processor.py:203 (checkpoint)
    date: dt.date | None = None  # publication date; connector: converter.py:807
    url: str | None = None  # original report; connector: converter.py:792-797
    authors: list[str] | None = None  # connector: converter.py:790-791
    tags: list[str] | None = None  # connector: converter.py:811
    checksum: str | None = None  # doc
    count: RostiCount = Field(default_factory=RostiCount)  # connector: reports_processor.py:192-198
    source: RostiSource | None = None  # connector: converter.py:788-796
    artwork: RostiSourceArtwork | None = None  # doc (source_artwork=true)
    mitre_ids: list[RostiMitre] | None = None  # connector: reports_processor.py:336
    cve: list[RostiCVE] | None = None  # connector: reports_processor.py:345
    notes: list[RostiNote] | None = None  # connector: reports_processor.py:193 (hide_yara)
    exports: list[RostiFile] | None = None  # doc (exports=true)
    # Filled by the provider from the two enrichment endpoints.
    iocs: list[RostiIOC] = Field(default_factory=list)  # connector: reports_processor.py:197
    yara_rules: list[RostiYaraRule] = Field(default_factory=list)  # connector: reports_processor.py:190

    @property
    def hide_yara(self) -> bool:
        """True when a note asks to hide the YARA rules of the report."""
        return any(note.action == "hide_yara" for note in self.notes or [])


__all__ = [
    "RostiCVE",
    "RostiCount",
    "RostiFile",
    "RostiFileType",
    "RostiIOC",
    "RostiMitre",
    "RostiNote",
    "RostiReport",
    "RostiRisk",
    "RostiSource",
    "RostiSourceArtwork",
    "RostiSourceStats",
    "RostiSourceStatus",
    "RostiYaraRule",
]
