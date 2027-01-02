"""Convert RST Threat Library objects into connectors-sdk models.

The STIX ids come from the SDK models (deterministic, built from the name).
The RST ids are never used.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from connectors_sdk.models import (
    Campaign,
    ExternalReference,
    IntrusionSet,
    Malware,
    OrganizationAuthor,
    TLPMarking,
    Tool,
)
from connectors_sdk.models.base_identified_entity import BaseIdentifiedEntity
from pydantic import ValidationError
from rst_threat_library_client.models import (
    RstCampaign,
    RstExternalReference,
    RstIntrusionSet,
    RstMalware,
    RstThreatObject,
    RstTool,
)

# RST sends these dates when first_seen or last_seen is not set.
_UNSET_YEARS = (1970, 5138)


class ConversionError(Exception):
    """An RST object could not be converted into an SDK model."""


def present_date(value: datetime | None) -> datetime | None:
    """Return the date, or None when RST left it unset."""
    if value is None or value.year in _UNSET_YEARS:
        return None
    return value


class ConverterToStix:
    """Build SDK models from validated RST objects."""

    def __init__(
        self,
        author: OrganizationAuthor,
        marking: TLPMarking,
        labels: Sequence[str] = (),
    ) -> None:
        """Initialize the converter.

        Args:
            author: Author set on every object.
            marking: TLP marking set on every object.
            labels: Labels added to the ones sent by RST.
        """
        self.author = author
        self.marking = marking
        self.labels = labels

    def to_sdk_model(self, item: RstThreatObject) -> BaseIdentifiedEntity:
        """Convert one RST object.

        Args:
            item: Validated object returned by the RST API.

        Returns:
            The SDK model of the object.

        Raises:
            ConversionError: If the object cannot be converted.
        """
        try:
            if isinstance(item, RstIntrusionSet):
                return self._intrusion_set(item)
            if isinstance(item, RstMalware):
                return self._malware(item)
            if isinstance(item, RstTool):
                return self._tool(item)
            if isinstance(item, RstCampaign):
                return self._campaign(item)
        except (ValidationError, ValueError) as err:
            raise ConversionError(f"Cannot convert '{item.name}'") from err
        raise ConversionError(f"Unsupported object type {type(item).__name__}")

    def _common(self, item: RstThreatObject) -> dict[str, Any]:
        """Return the fields shared by all types."""
        return {
            "name": item.name,
            "description": item.description,
            "aliases": item.aliases or None,
            "created": item.created,
            "labels": list(dict.fromkeys([*item.objectLabel, *self.labels])) or None,
            "external_references": self._external_references(item.externalReferences),
            "author": self.author,
            "markings": [self.marking],
        }

    @staticmethod
    def _external_references(
        references: list[RstExternalReference],
    ) -> list[ExternalReference] | None:
        """Convert the references. A reference without a source name is skipped."""
        converted = [
            ExternalReference(
                source_name=ref.source_name,
                url=ref.url,
                external_id=ref.external_id,
                description=ref.description,
            )
            for ref in references
            if ref.source_name
        ]
        return converted or None

    def _intrusion_set(self, item: RstIntrusionSet) -> IntrusionSet:
        return IntrusionSet(
            **self._common(item),
            first_seen=present_date(item.first_seen),
            last_seen=present_date(item.last_seen),
            goals=item.goals or None,
            primary_motivation=item.primary_motivation or None,
            secondary_motivations=item.secondary_motivations or None,
            resource_level=item.resource_level or None,
        )

    def _malware(self, item: RstMalware) -> Malware:
        return Malware(
            **self._common(item),
            is_family=item.is_family,
            first_seen=present_date(item.first_seen),
            last_seen=present_date(item.last_seen),
            types=item.malware_types or None,
            capabilities=item.capabilities or None,
            architecture_execution_envs=item.architecture_execution_envs or None,
            implementation_languages=item.implementation_languages or None,
        )

    def _tool(self, item: RstTool) -> Tool:
        return Tool(
            **self._common(item),
            tool_types=item.tool_types or None,
            tool_version=item.tool_version or None,
        )

    def _campaign(self, item: RstCampaign) -> Campaign:
        return Campaign(
            **self._common(item),
            first_seen=present_date(item.first_seen),
            last_seen=present_date(item.last_seen),
            objective=item.objective or None,
        )
