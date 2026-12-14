"""Models of the RST Threat Library API responses.

The field names are the ones of the RST Cloud API (``GET /threat-objects/{type}``).
This is its own format. It is not STIX and not the OpenCTI format.
Every response is validated here, at the network boundary.
Only the fields used by the connector are declared. Other fields are ignored.
"""

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class RstModel(BaseModel):
    """Base model: unknown RST fields are ignored, known ones are validated."""

    model_config = ConfigDict(extra="ignore")


class RstExternalReference(RstModel):
    """External reference of a threat object."""

    source_name: str | None = None
    url: str | None = None
    external_id: str | None = None
    description: str | None = None


class RstThreatObject(RstModel):
    """Fields shared by the four threat object types."""

    name: str = Field(min_length=1)
    description: str | None = None
    aliases: list[str] | None = None
    created: AwareDatetime | None = None
    # Required: the connector checkpoint is built on it.
    modified: AwareDatetime
    objectLabel: list[str] = Field(default_factory=list)
    externalReferences: list[RstExternalReference] = Field(default_factory=list)
    # RST sends 1970-01-01 and 5138-11-16 when a date is not set.
    first_seen: AwareDatetime | None = None
    last_seen: AwareDatetime | None = None


class RstIntrusionSet(RstThreatObject):
    """Intrusion set."""

    goals: list[str] | None = None
    primary_motivation: str | None = None
    secondary_motivations: list[str] | None = None
    resource_level: str | None = None


class RstMalware(RstThreatObject):
    """Malware."""

    is_family: bool = True
    malware_types: list[str] | None = None
    capabilities: list[str] | None = None
    architecture_execution_envs: list[str] | None = None
    implementation_languages: list[str] | None = None


class RstTool(RstThreatObject):
    """Tool."""

    tool_types: list[str] | None = None
    tool_version: str | None = None


class RstCampaign(RstThreatObject):
    """Campaign."""

    objective: str | None = None


class RstThreatObjectsResponse(RstModel):
    """Envelope of a page. Items are validated one by one by the client."""

    data: list[dict]
    count: int | None = None
