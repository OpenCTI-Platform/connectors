"""Typed models of the BreachSpider device check response.

They describe the raw data of `POST /api/v1/assets/correlate-cves`, as the API sends it
(https://breachspider.com/docs/api/correlate/). Only the fields the connector reads are declared;
Pydantic ignores the other ones.
"""

from pydantic import BaseModel, Field


class AffectedRange(BaseModel):
    """The version range of the CVE record that matched the device version."""

    version_start: str | None = None
    version_start_inclusive: bool | None = None
    version_end: str | None = None
    version_end_inclusive: bool | None = None


class Fix(BaseModel):
    """The fix for the device: vendor-stated, derived from the range end, or none."""

    available: bool | None = None
    action: str | None = None
    source: str | None = None
    document: str | None = None


class Cvss(BaseModel):
    score: float | None = None
    vector: str | None = None
    severity: str | None = None


class Epss(BaseModel):
    score: float | None = None
    percentile: float | None = None


class Scoring(BaseModel):
    cvss: Cvss | None = None
    epss: Epss | None = None


class Exploitation(BaseModel):
    kev_flagged: bool | None = None


class Cwe(BaseModel):
    id: int


class Classification(BaseModel):
    cwes: list[Cwe] = Field(default_factory=list)


class VendorAdvisory(BaseModel):
    url: str
    title: str | None = None


class References(BaseModel):
    nvd_url: str | None = None
    breachspider_url: str | None = None
    vendor_advisories: list[VendorAdvisory] = Field(default_factory=list)


class Finding(BaseModel):
    """One CVE in the device result."""

    cve_id: str
    description: str | None = None
    applicability: str | None = Field(
        default=None,
        description="CONFIRMED_AFFECTED, POSSIBLY_AFFECTED, NEEDS_REVIEW, PRODUCT_WIDE or LIKELY_NOT_AFFECTED.",
    )
    applicability_reason: str | None = None
    match_tier: str | None = None
    affected_range: AffectedRange | None = None
    fix: Fix | None = None
    scoring: Scoring | None = None
    exploitation: Exploitation | None = None
    classification: Classification | None = None
    references: References | None = None


class NamedRef(BaseModel):
    name: str | None = None


class Resolution(BaseModel):
    """How the vendor, product and version sent were matched to the catalog."""

    status: str = Field(description="resolved, ambiguous or unresolved.")
    confidence_band: str | None = None
    vendor: NamedRef | None = None
    product: NamedRef | None = None


class CvesPage(BaseModel):
    page: int = 1
    total: int = 0
    has_more: bool = False


class Warning(BaseModel):
    code: str
    message: str | None = None


class DeviceResult(BaseModel):
    """The result for one device."""

    asset_id: str
    resolution: Resolution
    needs_review: bool | None = None
    cves: list[Finding] = Field(default_factory=list)
    cves_page: CvesPage | None = None
    warnings: list[Warning] = Field(default_factory=list)
