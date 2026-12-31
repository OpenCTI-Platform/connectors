"""Models of the NVD API 2.0 responses. Only the fields we use are declared."""

from collections.abc import Iterable
from datetime import date, datetime, timezone
from functools import cached_property
from typing import Annotated, Any

from nvd_client.cpe import ANY, NOT_APPLICABLE, Cpe, unescape, version_key
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


def _to_utc(value: datetime) -> datetime:
    """NVD dates have no time zone: they are in UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_to_utc)]


class NvdModel(BaseModel):
    """Base model: the NVD fields are in camel case."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class LangString(NvdModel):
    """A text in a language."""

    lang: str
    value: str


class CveReference(NvdModel):
    """A reference of a CVE."""

    url: str
    source: str | None = None
    tags: list[str] = []


class CveTag(NvdModel):
    """Tags of a CVE, e.g. `disputed`."""

    tags: list[str] = []


class Weakness(NvdModel):
    """A weakness (CWE) of a CVE."""

    description: list[LangString] = []


class CvssMetric(NvdModel):
    """A CVSS score, from NVD (usually `Primary`) or another source."""

    type: str | None = None
    cvss_data: dict[str, Any]


class SsvcData(NvdModel):
    """SSVC decision points, as a list of single-key objects."""

    options: list[dict[str, str]] = []


class SsvcMetric(NvdModel):
    """An SSVC assessment."""

    ssvc_data: SsvcData = SsvcData()


class Metrics(NvdModel):
    """The scores of a CVE."""

    cvss_v40: list[CvssMetric] = Field(default=[], alias="cvssMetricV40")
    cvss_v31: list[CvssMetric] = Field(default=[], alias="cvssMetricV31")
    cvss_v30: list[CvssMetric] = Field(default=[], alias="cvssMetricV30")
    cvss_v2: list[CvssMetric] = Field(default=[], alias="cvssMetricV2")
    ssvc: list[SsvcMetric] = Field(default=[], alias="ssvcV203")


class CpeMatch(NvdModel):
    """A CPE criteria: a product, and its affected versions."""

    vulnerable: bool
    criteria: str
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None

    @cached_property
    def cpe(self) -> Cpe:
        """The parsed criteria."""
        return Cpe.parse(self.criteria)

    @property
    def key(self) -> tuple[str | bool | None, ...]:
        """What makes this criteria unique: the same CPE can have several ranges."""
        return (
            self.criteria,
            self.vulnerable,
            self.version_start_including,
            self.version_start_excluding,
            self.version_end_including,
            self.version_end_excluding,
        )

    @property
    def is_unbounded(self) -> bool:
        """Whether NVD gives no limit to the affected versions."""
        return self.cpe.attributes[3] in {ANY, NOT_APPLICABLE} and not any(
            (
                self.version_start_including,
                self.version_start_excluding,
                self.version_end_including,
                self.version_end_excluding,
            )
        )

    def concerns(self, cpe: Cpe) -> bool:
        """Whether the criteria is about the software of the CPE, whatever its version.

        The product, the update, the edition and the platform must be compatible:
        `2013:sp1` does not concern `2013:sp2`, but `2013` (any update) does.
        """
        pairs = list(zip(self.cpe.attributes, cpe.attributes))
        return self.cpe.product == cpe.product and all(
            ANY in pair or pair[0] == pair[1] for pair in pairs[4:]
        )

    def covers(self, version: str) -> bool:
        """Whether the criteria covers the version (approximate, see `version_key`)."""
        if self.cpe.attributes[3] == NOT_APPLICABLE:
            return False  # version not specified: NVD does not match it either
        key = version_key(version)
        if self.cpe.version is not None:
            return version_key(self.cpe.version) == key
        start_in, start_ex = self.version_start_including, self.version_start_excluding
        end_in, end_ex = self.version_end_including, self.version_end_excluding
        return not (
            (start_in and key < version_key(start_in))
            or (start_ex and key <= version_key(start_ex))
            or (end_in and key > version_key(end_in))
            or (end_ex and key >= version_key(end_ex))
        )

    def covers_any(self, versions: Iterable[str]) -> bool:
        """Whether the criteria covers at least one of the versions."""
        return any(self.covers(version) for version in versions)

    @property
    def edition(self) -> str | None:
        """The edition of the software, e.g. `subscription` for SharePoint Server."""
        edition = self.cpe.attributes[7]
        return None if edition in {ANY, NOT_APPLICABLE} else unescape(edition)

    @property
    def affected_versions(self) -> str:
        """Readable affected versions, e.g. `>= 2.4.0, < 2.4.51`."""
        edition = f" (edition: {self.edition})" if self.edition else ""
        return self._versions_without_edition + edition

    @property
    def _versions_without_edition(self) -> str:
        if self.is_unbounded and self.cpe.attributes[3] == NOT_APPLICABLE:
            return "unspecified version"
        if self.is_unbounded:
            return "all versions (no version given by NVD)"
        version, update = self.cpe.attributes[3:5]
        if version not in {ANY, NOT_APPLICABLE}:
            has_update = update not in {ANY, NOT_APPLICABLE}
            return unescape(f"{version} {update}" if has_update else version)
        bounds = (
            (">=", self.version_start_including),
            (">", self.version_start_excluding),
            ("<=", self.version_end_including),
            ("<", self.version_end_excluding),
        )
        return ", ".join(f"{sign} {bound}" for sign, bound in bounds if bound)


class Node(NvdModel):
    """A group of CPE criteria: only one of them is required."""

    cpe_match: list[CpeMatch] = []


class Configuration(NvdModel):
    """A vulnerable configuration. With `AND`, all its nodes are required."""

    operator: str | None = None
    nodes: list[Node] = []


class Cve(NvdModel):
    """A CVE record."""

    id: str
    published: UtcDatetime
    vuln_status: str | None = None
    descriptions: list[LangString] = []
    cve_tags: list[CveTag] = []
    metrics: Metrics = Metrics()
    weaknesses: list[Weakness] = []
    configurations: list[Configuration] = []
    references: list[CveReference] = []
    cisa_exploit_add: date | None = None
    cisa_action_due: date | None = None
    cisa_required_action: str | None = None
    cisa_vulnerability_name: str | None = None

    @staticmethod
    def _best(metrics: list[CvssMetric]) -> dict[str, Any]:
        """The CVSS data of the primary source, or of the first one."""
        primary = [metric for metric in metrics if metric.type == "Primary"]
        selected = (primary or metrics)[:1]
        return selected[0].cvss_data if selected else {}

    @property
    def cvss_v4(self) -> dict[str, Any]:
        """The CVSS v4 data, empty if there is none."""
        return self._best(self.metrics.cvss_v40)

    @property
    def cvss_v3(self) -> dict[str, Any]:
        """The CVSS v3.1 data, or v3.0 without v3.1 (as the NVD CVE connector)."""
        return self._best(self.metrics.cvss_v31 or self.metrics.cvss_v30)

    @property
    def cvss_v2(self) -> dict[str, Any]:
        """The CVSS v2 data, empty if there is none."""
        return self._best(self.metrics.cvss_v2)

    @property
    def base_score(self) -> float:
        """The base score of the main CVSS version available, 0 if there is none."""
        data = self.cvss_v3 or self.cvss_v4 or self.cvss_v2
        return float(data.get("baseScore", 0))


class CpeTitle(NvdModel):
    """The title of a CPE."""

    title: str
    lang: str


class CpeReference(NvdModel):
    """A reference of a CPE, e.g. the page of the product."""

    ref: str
    type: str | None = None


class CpeRecord(NvdModel):
    """An entry of the CPE dictionary."""

    cpe_name: str
    cpe_name_id: str
    deprecated: bool = False
    titles: list[CpeTitle] = []
    refs: list[CpeReference] = []

    @property
    def cpe(self) -> Cpe:
        """The parsed CPE name."""
        return Cpe.parse(self.cpe_name)

    @property
    def title(self) -> str:
        """The English title, or the CPE name."""
        titles = [title.title for title in self.titles if title.lang == "en"]
        return titles[0] if titles else self.cpe_name
