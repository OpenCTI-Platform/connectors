"""Enrich a URL, a domain name or a hostname with the web page behind it.

Automatio opens the page, so neither OpenCTI nor the analyst contacts the
address. The connector adds a note with the title and the text of the page, and
attaches a screenshot to the observable. It gives no verdict: no score, no label.

Automatio keeps a screenshot for 30 days at a public address, so an observable
above TLP:CLEAR gets the note only.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

from automatio_client import AutomatioClient, AutomatioUnreadablePageError, PageText
from connector.markings import (
    TLP_RANK,
    SourceMarkings,
    UnknownMarkingError,
    source_markings,
    strictest_tlp,
)
from connector.settings import ConnectorSettings
from connectors_sdk import (
    ApiClientError,
    BaseEnrichmentProcessor,
    EnrichmentMessage,
    InternalEnrichmentConnector,
)
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AssociatedFile,
    Note,
    OrganizationAuthor,
    Reference,
    TLPMarking,
)

HOST_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")
# Names that exist only inside a network or a machine, or never (RFC 2606, 6761,
# 6762, 8375, 9476), and names a public web server cannot have.
PRIVATE_SUFFIXES = frozenset(
    "alt arpa corp example home internal intranet invalid lan local localdomain "
    "localhost onion private test".split()
)
# Control characters and the marks that change the direction of the text.
INVISIBLE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
MAX_TITLE_LENGTH = 255


@dataclass(frozen=True)
class CollectedPage:
    """What Automatio returned for one page. One of the two parts can be missing."""

    address: str
    text: PageText | None
    screenshot: bytes | None
    collected_at: datetime
    markings: SourceMarkings


def is_public_host(host: str) -> bool:
    """Whether a host can be a public web site, judged by its name only."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if isinstance(address, ipaddress.IPv6Address):
            address = address.ipv4_mapped or address
        return address.is_global and not address.is_multicast
    try:
        name = host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        return False
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or labels[-1] in PRIVATE_SUFFIXES:
        return False
    # `127.1` or `0x7f.0.0.1`: other ways to write an IPv4 address.
    if re.fullmatch(r"\d+|0x[0-9a-f]*", labels[-1]):
        return False
    return all(HOST_LABEL.fullmatch(label) for label in labels)


def page_address(entity_type: str, value: str) -> str | None:
    """The address of the page to open, `None` when the value must not be sent.

    A domain name or a hostname is opened as `https://<name>/`. Only `http` and
    `https` addresses of public hosts are sent. An address that holds a user name
    or a password is refused, so that no credentials leave OpenCTI this way.
    """
    if entity_type.lower() != "url":
        return (
            f"https://{value}/" if ":" not in value and is_public_host(value) else None
        )
    if any(character.isspace() or not character.isprintable() for character in value):
        return None
    try:
        parts = urlsplit(value)
        parts.port  # raises ValueError when the port is not a valid number
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if "@" in parts.netloc or "\\" in value or not is_public_host(parts.hostname):
        return None
    return value


def defanged(address: str) -> str:
    """The address in a form no viewer turns into a link (`hxxps://example[.]com`).

    The interface makes a link of every address in the abstract of a note.
    """
    for character in "[]<>`":
        address = address.replace(character, quote(character))
    return re.sub("http", "hxxp", address, flags=re.IGNORECASE).replace(".", "[.]")


def code_block(text: str) -> str:
    """The text as a Markdown code block, so nothing in it is interpreted.

    The links and the pictures of the page stay plain text: opening the note does
    not contact any of them. The fence is longer than any run of backticks in the text.
    """
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


class PageProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an observable with the text and a screenshot of its web page."""

    handled_entity_types = frozenset({"Url", "Domain-Name", "Hostname"})

    def post_init(self) -> None:
        """Build the API client and the author once."""
        config = self.settings.automatio
        self.client = AutomatioClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value(),
            screenshot_hosts=config.screenshot_hosts,
        )
        self.author = OrganizationAuthor(
            name="Automatio",
            description=(
                "Automatio is a web automation platform. Its API reads web pages "
                "and takes pictures of them."
            ),
        )

    def _allowed_markings(self, message: EnrichmentMessage) -> SourceMarkings:
        """The markings of the observable, when they let it be sent to Automatio.

        The SDK has compared the stored TLP with `max_tlp`. In a playbook the
        received bundle can hold a stricter one, so both are compared here.

        Raises:
            UnsupportedEntityError: If a TLP is above `max_tlp`, or if a marking is
                defined neither in OpenCTI nor in the bundle. The entity is skipped.
        """
        max_tlp = self.settings.connector.max_tlp
        try:
            markings = source_markings(message)
        except UnknownMarkingError:
            reason = "A marking of the entity is not defined in the bundle"
        else:
            if InternalEnrichmentConnector.is_entity_tlp_allowed(
                markings.tlp_levels, max_tlp
            ):
                return markings
            reason = f"Entity TLP is not allowed (max TLP: {max_tlp.value})"
        self.logger.warning(f"{reason}, skipping", meta=message.to_log_metadata())
        raise UnsupportedEntityError(reason)

    def _output_tlp(self, markings: SourceMarkings) -> str:
        """The TLP of what the connector adds: never below the one of the observable."""
        return strictest_tlp(self.settings.automatio.tlp_level, markings.tlp_levels)

    def collect(self, message: EnrichmentMessage) -> CollectedPage | None:
        """Read the page and take its screenshot.

        Returns:
            What Automatio returned, or `None` when the address is not sent or
            when Automatio cannot open it (there is no such site, for example).

        Raises:
            UnsupportedEntityError: If the markings do not let the address be sent.
            DataRetrievalError: If neither the text nor the screenshot could be
                fetched because of a failure. The message holds the HTTP status
                or the type of the failure at most.
        """
        address = page_address(
            message.enrichment_entity.entity_type, message.stix_entity.value
        )
        if address is None:
            self.logger.info(
                "Skipping a value that is not the address of a public web page, "
                "the API is not called",
                meta=message.to_log_metadata(),
            )
            return None

        markings = self._allowed_markings(message)
        take_screenshot = self.settings.automatio.take_screenshot
        if take_screenshot and TLP_RANK[self._output_tlp(markings)] > 0:
            take_screenshot = False
            self.logger.info(
                "No screenshot above TLP:CLEAR, it would be kept at a public address",
                meta=message.to_log_metadata(),
            )

        text: PageText | None = None
        screenshot: bytes | None = None
        failures: list[ApiClientError] = []
        try:
            text = self.client.read_page(address)
        except ApiClientError as err:
            failures.append(err)
            if err.status_code in (401, 402, 403, 429):
                # The key or the account is refused: the second call would be too.
                raise DataRetrievalError(f"Automatio: {err}") from err
        if take_screenshot:
            try:
                screenshot = self.client.take_screenshot(address)
            except ApiClientError as err:
                failures.append(err)

        if text is not None or screenshot is not None:
            for failure in failures:
                self.logger.warning(
                    "A part of the page is missing",
                    meta={**message.to_log_metadata(), "reason": str(failure)},
                )
            return CollectedPage(
                address=address,
                text=text,
                screenshot=screenshot,
                collected_at=datetime.now(timezone.utc),
                markings=markings,
            )
        for failure in failures:
            if not isinstance(failure, AutomatioUnreadablePageError):
                raise DataRetrievalError(f"Automatio: {failure}") from failure
        self.logger.info(
            "Automatio cannot open this address, nothing is added",
            meta=message.to_log_metadata(),
        )
        return None

    def transform(
        self, data: CollectedPage | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the page to STIX objects.

        Returns:
            The author, the markings, the note and the observable with its
            screenshot, or `[]` when there is nothing to add.
        """
        if data is None:
            return []
        tlp = TLPMarking(level=self._output_tlp(data.markings))
        # What restricts the observable, such as a distribution statement, also
        # restricts what is added: both show its address.
        markings = [tlp, *(Reference(id=other) for other in data.markings.other_ids)]
        objects: list[Any] = [self.author, tlp, *data.markings.definitions]
        if data.text is not None:
            objects.append(self._build_note(data.address, data.text, message, markings))
        if data.screenshot is not None:
            objects.append(
                self._attach_screenshot(
                    data.screenshot, data.collected_at, message, markings
                )
            )
        return objects

    def _build_note(
        self,
        address: str,
        page: PageText,
        message: EnrichmentMessage,
        markings: list[TLPMarking | Reference],
    ) -> Note:
        """Build the note with the title and the text of the page.

        The id of a note comes from its abstract and its content. There is no date in
        them, so the same page gives the same note. The type is in them, because a
        domain name and a hostname can have the same value.
        """
        limit = self.settings.automatio.max_text_length
        title = " ".join(INVISIBLE.sub("", page.title or "").split())
        text = INVISIBLE.sub("", page.content).strip()
        lines = [
            f"**Type:** {message.stix_entity.type}",
            "",
            "**Title:**",
            "",
            code_block(title[:MAX_TITLE_LENGTH]) if title else "(none)",
            "",
            "**Address:**",
            "",
            code_block(address),
            "",
            "**Text of the page:**",
            "",
            code_block(text[:limit].rstrip()) if text else "(none)",
        ]
        if len(text) > limit:
            lines += ["", f"The first {limit} of {len(text)} characters are shown."]
        # The abstract is read as Markdown: the address is cut first, then put in a
        # code span that is always closed. `defanged()` leaves no backtick in it.
        start = "Automatio: web page of "
        value = defanged(message.stix_entity.value)[: MAX_TITLE_LENGTH - len(start) - 2]
        return Note(
            abstract=f"{start}`{value}`",
            content="\n".join(lines),
            objects=[Reference(id=message.stix_entity.id)],
            author=self.author,
            markings=markings,
        )

    @staticmethod
    def _attach_screenshot(
        screenshot: bytes,
        collected_at: datetime,
        message: EnrichmentMessage,
        markings: list[TLPMarking | Reference],
    ) -> dict[str, Any]:
        """Return the observable as it was received, with the screenshot as a file.

        It is a copy of the received object and not a new SDK model, because it
        replaces the observable in the bundle: its labels, score, markings and
        author must still be there for the next step of a playbook.
        """
        picture = AssociatedFile(
            name=f"automatio-screenshot-{collected_at:%Y%m%dT%H%M%SZ}.png",
            description="Screenshot of the web page, taken by Automatio.",
            content=screenshot,
            mime_type="image/png",
            markings=markings,
        )
        observable = message.stix_entity.model_dump()
        observable["x_opencti_files"] = [
            *(observable.get("x_opencti_files") or []),
            # The picture shows an untrusted page: OpenCTI must not give it to the
            # import connectors by itself. The SDK model has no field for this.
            {**picture.to_stix2_object(), "no_trigger_import": True},
        ]
        return observable
