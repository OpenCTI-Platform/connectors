"""Small conversions shared by the IOC and profile mappers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html import unescape
from html.parser import HTMLParser
from typing import Any

from connector.filter_values import COUNTRY_NAMES
from connectors_sdk.models import (
    BaseIdentifiedEntity,
    Country,
    OrganizationAuthor,
    Region,
    Relationship,
    Sector,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType

_CODE_BY_COUNTRY_NAME = {name.lower(): code for code, name in COUNTRY_NAMES.items()}


@dataclass(frozen=True)
class MappingContext:
    """Settings shared by every IOC of a run."""

    author: OrganizationAuthor
    marking: TLPMarking
    create_observables: bool
    indicator_validity: timedelta | None

    @property
    def common(self) -> dict[str, Any]:
        """Author and marking for every object."""
        return {"author": self.author, "markings": [self.marking]}


def from_epoch(value: Any) -> datetime | None:
    """Convert Cyble epoch seconds to an aware datetime (0 means unknown)."""
    if value in (None, "", 0):
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def texts(values: Any) -> list[str]:
    """Non-empty, de-duplicated strings from a list (order kept)."""
    if not isinstance(values, list):
        return []
    out: list[str] = []
    for value in values:
        text = str(value).strip() if value is not None else ""
        if text and text not in out:
            out.append(text)
    return out


def names(values: Any) -> list[str]:
    """Names from a list of strings or of objects with a ``name`` (or ``key``)."""
    if not isinstance(values, list):
        return []
    out = []
    for value in values:
        if isinstance(value, dict):
            value = value.get("name") or value.get("key")
        out.append(value)
    return texts(out)


def country(value: str, ctx: MappingContext) -> Country | None:
    """Country from a two-letter code or an English name; None if unknown."""
    text = value.strip()
    code = text.upper() if text.upper() in COUNTRY_NAMES else None
    code = code or _CODE_BY_COUNTRY_NAME.get(text.lower())
    if code is None:
        return None
    return Country(name=COUNTRY_NAMES[code], aliases=[code], **ctx.common)


def locations_and_sectors(
    countries: Any, regions: Any, industries: Any, ctx: MappingContext
) -> list[BaseIdentifiedEntity]:
    """Countries, regions and sectors named in a Cyble record."""
    out: list[BaseIdentifiedEntity] = []
    for value in texts(countries):
        found = country(value, ctx)
        if found is not None:
            out.append(found)
    out += [Region(name=name, **ctx.common) for name in texts(regions)]
    out += [Sector(name=name, **ctx.common) for name in texts(industries)]
    return out


def relationship(
    relationship_type: RelationshipType,
    source: BaseIdentifiedEntity,
    target: BaseIdentifiedEntity,
    ctx: MappingContext,
) -> Relationship:
    """Relationship with the connector's author and marking."""
    return Relationship(
        type=relationship_type, source=source, target=target, **ctx.common
    )


class _TextExtractor(HTMLParser):
    _BLOCKS = {"p", "div", "br", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in self._BLOCKS:
            self.parts.append("\n\n")
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag in ("strong", "b"):
            self.parts.append("**")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._BLOCKS:
            self.parts.append("\n\n")
        elif tag in ("strong", "b"):
            self.parts.append("**")

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def html_to_text(value: Any) -> str | None:
    """Readable Markdown-ish text from Cyble's HTML summaries."""
    if not isinstance(value, str) or not value.strip():
        return None
    parser = _TextExtractor()
    parser.feed(value)
    parser.close()
    text = unescape("".join(parser.parts))
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip() or None
