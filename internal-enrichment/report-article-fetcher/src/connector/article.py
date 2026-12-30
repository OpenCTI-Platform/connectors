"""Find, fetch, extract and check the article behind an RSS report.

Every function here is free of OpenCTI calls, so it can be tested and
evaluated on real feeds without a platform.
"""

import copy
import ipaddress
import logging
import re
import socket
from dataclasses import dataclass
from difflib import SequenceMatcher
from html import escape, unescape
from io import BytesIO
from statistics import median
from urllib.parse import parse_qs, unquote, urldefrag, urljoin, urlparse

import lxml.etree
import lxml.html
import pypdf
import requests
import trafilatura
from requests.adapters import HTTPAdapter
from tld import get_fld
from trafilatura.htmlprocessing import convert_to_html
from trafilatura.utils import normalize_unicode
from trafilatura.xml import xmltotxt
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

LOGGER = logging.getLogger(__name__)

# The OpenCTI RSS ingestion writes the article link as the report's external
# reference: source_name is the item title (the report name) and description
# is "<feed name> <item title>. Retrieved <ISO date>."
_RSS_REFERENCE_DESCRIPTION = re.compile(r"\. Retrieved \d{4}-\d{2}-\d{2}T[\d:.]+Z\.$")

# Pages served instead of the article: anti-bot challenges, consent walls.
_BLOCKED_MARKERS = (
    "just a moment",
    "attention required",
    "verify you are human",
    "are you a robot",
    "enable javascript and cookies",
    "please enable javascript",
    "access denied",
    "request blocked",
    "captcha",
    "checking your browser",
    "ddos protection by",
    "cloudflare ray id",
)

_HTML_TYPES = ("text/html", "application/xhtml+xml")
_PDF_TYPES = ("application/pdf",)
# Words that say a link is the report itself: "Download the report",
# "Télécharger le rapport", "Full report (PDF)". Each is matched at the start
# of a word; "full" alone is not one ("the full list of products").
_REPORT_WORDS = (
    "download",
    "report",
    "rapport",
    "télécharger",
    "telecharger",
    "whitepaper",
    "white paper",
    "full version",
    "full text",
)
_REPORT_WORD = re.compile(
    r"\b(?:" + "|".join(re.escape(word) for word in _REPORT_WORDS) + ")"
)
# Headings of the generic reading a page repeats on every article (CISA ICS
# advisories: "Recommended Practices"): a PDF linked under one is never the
# page's own report.
_BOILERPLATE_HEADING = re.compile(
    r"^(?:recommended practices?|related\b|resources\b|further reading"
    r"|additional resources|see also)"
)
_HEADING_TAGS = {f"h{level}": level for level in range(1, 7)}
# A stub page that only redirects: <meta http-equiv="refresh" content="0;URL='...'">
_META_REFRESH = re.compile(
    r"<meta[^>]+http-equiv=[\"']?refresh[^>]+url=['\"]?([^'\">\s]+)", re.IGNORECASE
)
_MAX_REDIRECTS = 5
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class FetchError(Exception):
    """The page could not be fetched, or fetching it is not allowed."""


@dataclass
class Article:
    """The body of an article page."""

    url: str
    title: str | None
    html: str
    text: str
    # Characters of text in the page's article body when _prepare found it
    # (a run of sibling content blocks), 0 when unknown: judge refuses an
    # extraction that kept too little of it.
    body_length: int = 0


@dataclass
class Verdict:
    """Whether an extracted article may replace the report's text."""

    accepted: bool
    reason: str


def html_to_text(html: str | None) -> str:
    """Strip tags and collapse whitespace, to compare text lengths."""
    if not html:
        return ""
    text = re.sub(r"<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", unescape(text)).strip()


def find_article_reference(report: dict, match_single_reference: bool) -> dict:
    """Return the external reference that holds the report's article link.

    The reference written by the RSS ingestion is recognised by its
    signature. When ``match_single_reference`` is set, a report with exactly
    one external reference is accepted too, whatever created it.
    Raises ValueError when there is no candidate or more than one.
    """
    references = [
        reference
        for reference in report.get("external_references", [])
        if str(reference.get("url", "")).lower().startswith(("http://", "https://"))
    ]
    candidates = [
        reference
        for reference in references
        if reference.get("source_name") == report.get("name")
        and _RSS_REFERENCE_DESCRIPTION.search(reference.get("description") or "")
    ]
    if not candidates and match_single_reference and len(references) == 1:
        candidates = references
    if len(candidates) != 1:
        raise ValueError(
            f"{len(candidates)} article reference(s) found, exactly one expected"
        )
    return candidates[0]


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def check_public_url(url: str) -> None:
    """Refuse URLs that would make the connector reach an internal address.

    The links come from third-party feeds: without this check, a feed could
    point the connector at the platform, its database or a cloud metadata
    endpoint. Every address the host resolves to must be public.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise FetchError(f"Unsupported URL: {url}")
    try:
        port = parsed.port
    except ValueError as err:
        raise FetchError(f"Invalid port in URL: {url}") from err
    try:
        infos = socket.getaddrinfo(parsed.hostname, port or None)
    except socket.gaierror as err:
        raise FetchError(f"Cannot resolve {parsed.hostname}") from err
    for info in infos:
        if not _is_public(info[4][0]):
            raise FetchError(f"{parsed.hostname} resolves to a non-public address")


class _PublicPeer:
    """Check the address the socket actually connected to.

    check_public_url resolves the host before the request, and the request
    resolves it again: a DNS server that answers a public address first and
    an internal one next (DNS rebinding) would pass the check. Checking the
    connected socket closes that gap.
    """

    def _new_conn(self):
        sock = super()._new_conn()
        if not _is_public(sock.getpeername()[0]):
            sock.close()
            raise FetchError(f"{self.host} connected to a non-public address")
        return sock


class _PublicHTTPConnection(_PublicPeer, HTTPConnection):
    pass


class _PublicHTTPSConnection(_PublicPeer, HTTPSConnection):
    pass


class _PublicHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PublicHTTPConnection


class _PublicHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PublicHTTPSConnection


class _PublicAdapter(HTTPAdapter):
    """Connect directly to public addresses only.

    Through a proxy, the socket's peer is the proxy, which may well be
    internal: the proxy resolves the host, so only check_public_url applies.
    """

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": _PublicHTTPConnectionPool,
            "https": _PublicHTTPSConnectionPool,
        }


def new_session(user_agent: str) -> requests.Session:
    """An HTTP session that only connects to public addresses.

    A worker keeps one session for all its reports, so the connections to a
    site stay open between articles (no new TCP and TLS handshake for each
    article of the same feed). A session is never shared between workers.
    """
    session = requests.Session()
    session.mount("http://", _PublicAdapter())
    session.mount("https://", _PublicAdapter())
    session.headers.update(
        {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
    )
    return session


def fetch_html(
    url: str,
    user_agent: str,
    timeout: int,
    max_size: int,
    session: requests.Session | None = None,
) -> tuple[str, str]:
    """Download an HTML page over plain HTTP. Returns (final URL, HTML).

    Redirects are followed by hand so that every hop is checked. With a
    session, its open connections are reused; its cookies are cleared first,
    so that one site's cookies never reach the next article.
    """
    if session is None:
        session = new_session(user_agent)
    session.cookies.clear()
    url, content_type, body = _download(
        url, session, timeout, max_size, _HTML_TYPES, "an HTML page", "Page"
    )
    return url, _decode(body, content_type)


def fetch_pdf(
    url: str,
    user_agent: str,
    timeout: int,
    max_size: int,
    session: requests.Session | None = None,
) -> tuple[str, bytes]:
    """Download a PDF document over plain HTTP. Returns (final URL, bytes).

    The same checks as for a page: public addresses only at every hop, the
    size capped before and while reading. Only application/pdf is accepted,
    and the body must start as a PDF does. The session keeps the cookies of
    the page that linked the document (same site).
    """
    if session is None:
        session = new_session(user_agent)
    url, _, body = _download(
        url, session, timeout, max_size, _PDF_TYPES, "a PDF", "PDF", refresh=False
    )
    if not body.lstrip()[:5].startswith(b"%PDF"):
        raise FetchError("Not a PDF: the content does not start with %PDF")
    return url, body


def _download(
    url: str,
    session: requests.Session,
    timeout: int,
    max_size: int,
    accepted: tuple[str, ...],
    expected: str,
    what: str,
    refresh: bool = True,
) -> tuple[str, str, bytes]:
    """GET a URL, every redirect checked. Returns (final URL, type, body)."""
    for _ in range(_MAX_REDIRECTS + 1):
        check_public_url(url)
        try:
            response = session.get(
                url, timeout=timeout, stream=True, allow_redirects=False
            )
        except requests.RequestException as err:
            raise FetchError(f"Request failed: {err}") from err
        with response:
            # requests' is_redirect is false on a 3xx without Location: test
            # the status, so that such a reply is refused for what it is.
            if response.status_code in _REDIRECT_STATUSES:
                location = (response.headers.get("Location") or "").strip()
                if not location:
                    raise FetchError("Redirect without Location")
                url = urljoin(url, location)
                continue
            if response.status_code != 200:
                raise FetchError(f"HTTP {response.status_code}")
            content_type = response.headers.get("Content-Type", "").lower()
            if not content_type.startswith(accepted):
                raise FetchError(f"Not {expected}: {content_type or 'unknown'}")
            declared_size = response.headers.get("Content-Length", "")
            if declared_size.isdigit() and int(declared_size) > max_size:
                raise FetchError(f"{what} larger than {max_size} bytes")
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) > max_size:
                    raise FetchError(f"{what} larger than {max_size} bytes")
            if refresh and len(body) < 4096:
                stub = _META_REFRESH.search(_decode(bytes(body), content_type))
                if stub:
                    url = urljoin(url, stub.group(1))
                    continue
            return url, content_type, bytes(body)
    raise FetchError("Too many redirects")


def _decode(body: bytes, content_type: str) -> str:
    """Decode with the declared charset: header, then <meta>, else UTF-8.

    requests falls back to ISO-8859-1 for any text/html without a charset in
    the header, which garbles accented text served as UTF-8.
    """
    declared = re.search(r"charset=([\w-]+)", content_type) or re.search(
        rb"<meta[^>]+charset=[\"']?([\w-]+)", body[:4096], re.IGNORECASE
    )
    encoding = "utf-8"
    if declared:
        value = declared.group(1)
        encoding = value.decode("ascii") if isinstance(value, bytes) else value
    try:
        return body.decode(encoding, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def extract_article(url: str, html: str) -> Article | None:
    """Keep the article body: no menus, footers, cookie banners or comments.

    Tables, lists, code blocks and links are kept: indicators often sit
    there.

    The page is parsed and extracted once: the HTML body, the text and the
    title all come from the same extraction (trafilatura.extract would run
    the whole extraction again for each output format).
    """
    html = _prepare(html, url)
    link_lists = _link_lists(html, url)
    document = _extract(html, url)
    if document is None or document.body is None:
        return None
    body_length = 0
    container = _article_body(html)
    if container is not None:
        # The body is known: an extraction that kept only a part of it is
        # retried on the body alone, and judge refuses it if still partial.
        body_length = _length(container.text_content())
        if _length(xmltotxt(document.body, False)) < _BODY_SHARE * body_length:
            retry = _extract(
                "<html><body>"
                + lxml.html.tostring(container, encoding="unicode")
                + "</body></html>",
                url,
            )
            if retry is not None and retry.body is not None:
                if _length(xmltotxt(retry.body, False)) > _length(
                    xmltotxt(document.body, False)
                ):
                    retry.title = document.title
                    document = retry
    _drop_leading_date(document.body)
    # The text first: building the HTML output converts the body in place.
    text = normalize_unicode(xmltotxt(document.body, True))
    tree = convert_to_html(document.body)
    restored = _restore_link_lists(tree, link_lists)
    if restored:
        LOGGER.debug("Restored %d link list(s) of the article body", restored)
    _drop_page_anchors(tree, url)
    _restore_code_elements(tree)
    _drop_empty_headings(tree)
    emptied = _drop_empty_list_items(tree)
    if emptied:
        LOGGER.debug("Dropped %d empty list item(s)", emptied)
    _drop_layout_attributes(tree)
    _shield_code_elements(tree)
    # HTML serialisation, not XML: an empty element is written <a ...></a>,
    # never <a .../>, which an HTML parser reads as an unclosed tag.
    body = normalize_unicode(
        lxml.html.tostring(
            tree, method="html", pretty_print=True, encoding="unicode"
        ).strip()
    )
    if not body:
        return None
    return Article(
        url=url,
        title=document.title,
        html=_strip_document(body),
        text=text,
        body_length=body_length,
    )


@dataclass
class PdfReport:
    """The text of a PDF report, and the file itself to attach."""

    url: str
    name: str
    html: str
    text: str
    data: bytes


def _same_site(url: str, page_url: str) -> bool:
    """Both URLs are on the same registrable domain (www.x.fr and x.fr)."""
    first = get_fld(url, fail_silently=True)
    return first is not None and first == get_fld(page_url, fail_silently=True)


def _document_id(page_url: str) -> str | None:
    """The id of the document a page shows: its last path segment, when it
    holds a digit (CERTFR-2026-CTI-010 in /cti/CERTFR-2026-CTI-010/), so a
    generic slug (/news/, /advisories/) is never one."""
    segment = unquote(urlparse(page_url).path.rstrip("/").rsplit("/", 1)[-1])
    segment = segment.rsplit(".", 1)[0].strip().lower()
    if len(segment) < 4 or not any(char.isdigit() for char in segment):
        return None
    return segment


def _report_links(tree) -> list:
    """The links of the article in page order, those under a boilerplate
    heading ("Recommended Practices", "Related", "Resources") left out up to
    the next heading of the same or a higher level."""
    links = []
    skipped_level = None
    for element in tree.iter():
        if not isinstance(element.tag, str):
            continue
        level = _HEADING_TAGS.get(element.tag)
        if level is not None:
            if skipped_level is not None and level <= skipped_level:
                skipped_level = None
            if skipped_level is None and _BOILERPLATE_HEADING.match(
                " ".join(element.text_content().split()).lower()
            ):
                skipped_level = level
            continue
        if element.tag == "a" and skipped_level is None:
            links.append(element)
    return links


def find_report_pdf(article: Article, page_url: str) -> str | None:
    """The PDF report a landing page links, or None.

    Only the links of the extracted article are read: the extraction has
    already dropped the page's header, navigation and footer, where sites
    link their own PDFs (a security policy, terms of use). The PDF must be
    on the page's registrable domain and presented as the page's own
    report: its link text says so (download, report, rapport, télécharger),
    or its file name holds the page's document id. A link under a
    boilerplate heading ("Recommended Practices", "Related") is never one,
    and a page whose PDFs are none of these follows no PDF.
    """
    try:
        tree = lxml.html.fragment_fromstring(article.html, create_parent="div")
    except (lxml.etree.ParserError, ValueError):
        return None
    document_id = _document_id(page_url)
    by_name = None
    for link in _report_links(tree):
        href = urljoin(page_url, (link.get("href") or "").strip())
        parsed = urlparse(href)
        if parsed.scheme not in ("http", "https"):
            continue
        if not parsed.path.lower().endswith(".pdf"):
            continue
        if not _same_site(href, page_url):
            continue
        href = urldefrag(href)[0]
        if _REPORT_WORD.search(link.text_content().lower()):
            return href
        if by_name is None and document_id and document_id in pdf_name(href).lower():
            by_name = href
    return by_name


def pdf_name(url: str) -> str:
    """The file name of a PDF URL, as it is attached to the report."""
    name = unquote(urlparse(url).path.rstrip("/").rsplit("/", 1)[-1]).strip()
    return name or "report.pdf"


# A line that is only a page number: "3", "3 / 12", "Page 3", "- 3 -".
_PAGE_NUMBER = re.compile(r"^(page\s*)?[-–—\s]*\d+(\s*(/|sur|of)\s*\d+)?[-–—\s]*$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SENTENCE_END = (".", "!", "?", ":", "»", '"', ";")


def _page_lines(text: str) -> list[str]:
    return [line.strip() for line in _CONTROL.sub("", text).splitlines()]


def _repeated_lines(pages: list[list[str]]) -> set[str]:
    """Lines at the top or bottom of most pages: running headers, footers."""
    if len(pages) < 3:
        return set()
    counts: dict[str, int] = {}
    for lines in pages:
        filled = [line for line in lines if line]
        for line in set(filled[:3] + filled[-3:]):
            counts[line] = counts.get(line, 0) + 1
    return {line for line, count in counts.items() if count >= 0.6 * len(pages)}


def _paragraphs(lines: list[str]) -> list[str]:
    """Join the lines of a page into paragraphs.

    A blank line ends a paragraph, and so does a short line that ends a
    sentence (shorter than most lines of the page: the last line of a
    paragraph) or a line of half the usual width at most (a heading). A
    word cut by a hyphen at the end of a line is joined.
    """
    filled = [len(line) for line in lines if line]
    if not filled:
        return []
    width = median(filled)
    paragraphs: list[str] = []
    current = ""
    for line in lines:
        if not line:
            if current:
                paragraphs.append(current)
            current = ""
            continue
        if not current:
            current = line
        elif re.search(r"[^\W\d_]-$", current) and line[:1].islower():
            current = current[:-1] + line
        else:
            current += " " + line
        ends_sentence = line.endswith(_SENTENCE_END) and len(line) < 0.85 * width
        if ends_sentence or (len(line) <= 0.5 * width and not line.endswith(",")):
            paragraphs.append(current)
            current = ""
    if current:
        paragraphs.append(current)
    return paragraphs


def pdf_to_html(data: bytes) -> tuple[str, str]:
    """The text of a PDF as HTML paragraphs, and as plain text.

    Lines repeated at the top or bottom of most pages (running headers and
    footers) and lines that are only a page number are dropped. Raises
    ValueError when the document cannot be read or holds no text.
    """
    try:
        reader = pypdf.PdfReader(BytesIO(data))
        pages = [_page_lines(page.extract_text() or "") for page in reader.pages]
    except Exception as err:  # pypdf raises many types on a broken file
        raise ValueError(f"cannot read the PDF ({err})") from err
    repeated = _repeated_lines(pages)
    paragraphs = []
    for lines in pages:
        kept = [
            "" if line in repeated or _PAGE_NUMBER.match(line.lower()) else line
            for line in lines
        ]
        paragraphs += _paragraphs(kept)
    paragraphs = [normalize_unicode(re.sub(r"\s+", " ", p)).strip() for p in paragraphs]
    paragraphs = [p for p in paragraphs if p]
    if not paragraphs:
        raise ValueError("no text in the PDF")
    html = "\n".join(f"<p>{escape(p, quote=False)}</p>" for p in paragraphs)
    return html, "\n".join(paragraphs)


def with_pdf(article: Article, pdf: PdfReport) -> Article:
    """The landing page followed by the text of the report it links."""
    return Article(
        url=article.url,
        title=article.title,
        html=f"{article.html}\n{pdf.html}",
        text=f"{article.text}\n{pdf.text}",
        body_length=article.body_length,
    )


def _extract(html: str, url: str):
    """One trafilatura extraction of the page, as a document."""
    return trafilatura.bare_extraction(
        html,
        url=url,
        output_format="html",
        with_metadata=True,
        include_tables=True,
        include_formatting=True,
        include_links=True,
        # No images: their URLs would be fetched by whatever renders the
        # content later (the PDF export), outside the public-address checks.
        include_images=False,
        include_comments=False,
        favor_recall=True,
    )


def _length(text: str) -> int:
    """Characters of text, whitespace runs counted as one."""
    return len(re.sub(r"\s+", " ", text).strip())


def _article_body(html: str) -> lxml.etree._Element | None:
    """The element _prepare marked as the article body, if any."""
    if _BODY_MARK not in html:
        return None
    try:
        document = lxml.html.fromstring(html)
    except (lxml.etree.ParserError, ValueError):
        return None
    bodies = document.xpath(f"//*[@{_BODY_MARK}]")
    if not bodies:
        return None
    # The largest one: a page holds one article.
    return max(bodies, key=lambda element: _length(element.text_content()))


def _drop_layout_attributes(tree: lxml.etree._Element) -> None:
    """Drop the page's layout attributes: class, id, style and data-*.

    They mean nothing in the report's content and only carry the page's
    component names (<div class="cmp-text" id="text-4b5f">).
    """
    for element in tree.iter():
        if not isinstance(element.tag, str):
            continue
        for name in list(element.attrib):
            if name in ("class", "id", "style") or name.startswith("data-"):
                del element.attrib[name]


def _same_page(href: str, url: str) -> bool:
    """The link points at the page itself: empty, or a fragment of the page.

    A bare in-page link "#part" never reaches this point with its href:
    _prepare drops it, since trafilatura would rewrite it against the site
    root ("https://site#part"), where it could not be told apart from an
    explicit link to the root page, which is kept.
    """
    href = href.strip()
    if not href:
        return True
    target, fragment = urldefrag(href)
    if not fragment and not href.endswith("#"):
        return False
    if not target:
        return True
    page = urldefrag(url)[0]
    return target.rstrip("/") == page.rstrip("/")


# Parents in which a code element is a piece of a line of text, never a
# block of its own: paragraphs, list items, table cells, headings and the
# inline formatting elements.
_INLINE_PARENTS = frozenset(
    {"p", "li", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "a", "span"}
    | {"b", "strong", "i", "em", "u", "del", "sub", "sup", "small", "mark"}
)
# A backtick fence opening a code text: ``` with an optional language word
# and its line break, or one or two backticks.
_FENCE_OPEN = re.compile(r"\s*(?:(`{3,})[\w+#.-]*[ \t]*\n|(`{1,2})(?!`))")


def _restore_code_elements(tree: lxml.etree._Element) -> None:
    """Write code back as the page had it: inline <code> or <pre><code>.

    trafilatura reads every code element, inline or block, as one internal
    code element and writes each one back as a <pre>:
    - A <pre> that was inline code (in a paragraph, a list item, a table
      cell, a heading, or with text beside it) becomes a <code> again, so
      the paragraph or the table is not broken into blocks.
    - Any other <pre> is a code block, written <pre><code>: trafilatura
      writes <pre><code> back as a <pre> inside a <pre>, whose inner one
      becomes the <code> again, and a bare <pre> gets a <code> inside.
    A backtick fence wrapping the whole code text (```yara ... ```, `...`)
    is markdown, not code: it is dropped. A backtick inside the code stays.
    """
    for block in list(tree.iter("pre")):
        if block.getparent() is None or block.xpath("ancestor::pre"):
            continue
        inner = block[0] if len(block) == 1 else None
        if (
            inner is not None
            and inner.tag in ("pre", "code")
            and not (block.text or "").strip()
            and not (inner.tail or "").strip()
        ):
            inner.tag = "code"
            inner.tail = None
            block.text = None
        else:
            inner = None
        if _inline_code(block, inner):
            if inner is not None:
                _unwrap(inner)
            block.tag = "code"
            _strip_fence(block)
            continue
        if inner is None:
            inner = lxml.etree.Element("code")
            inner.text, block.text = block.text, None
            inner.extend(list(block))
            block.append(inner)
        _strip_fence(inner)


def _shield_code_elements(tree: lxml.etree._Element) -> None:
    """Write every code element <code translate="no">, never a bare <code>.

    The report goes to the platform through pycti, whose import of a report
    rewrites each bare <code>...</code> of its content as markdown backticks
    (OpenCTIStix2.convert_markdown): inline code would reach the report as
    `www-data` text and a code block as <pre>`...`</pre>. That rewrite only
    matches the bare tag, so an attribute keeps the element as it is; and
    translate="no" is what code means anyway: never translate it.
    """
    for code in tree.iter("code"):
        code.set("translate", "no")


def _inline_code(block: lxml.etree._Element, inner) -> bool:
    """Whether a <pre> written by trafilatura was inline code on the page:
    one line of text, in an inline parent or with text beside it."""
    code = inner if inner is not None else block
    if len(code) or "\n" in (code.text or "").strip():
        return False
    parent = block.getparent()
    if parent.tag in _INLINE_PARENTS:
        return True
    previous = block.getprevious()
    before = previous.tail if previous is not None else parent.text
    return bool((before or "").strip() or (block.tail or "").strip())


def _strip_fence(code: lxml.etree._Element) -> None:
    """Drop a backtick fence wrapping the whole text of a code element.

    The fence must open the code's first text and close its last text with
    the same backticks, and the code between them must hold no run of
    backticks as long as the fence, so a backtick of the code itself (a
    shell command substitution, a closing ` of the code) is never taken.
    """
    first = code.text or ""
    opening = _FENCE_OPEN.match(first)
    if opening is None:
        return
    fence = opening.group(1) or opening.group(2)
    last_holder = code[-1] if len(code) else None
    last = (last_holder.tail if last_holder is not None else first) or ""
    closing = re.search(r"(?<!`)" + fence + r"\s*$", last)
    if closing is None:
        return
    if last_holder is None and closing.start() < opening.end():
        return
    whole = "".join(code.itertext())
    after_fence = len(whole) - (len(last) - closing.start())
    middle = whole[opening.end() : after_fence]
    if not middle.strip() or fence in middle:
        return
    if last_holder is None:
        code.text = _trim_fence_line(first[opening.end() : closing.start()])
        return
    code.text = first[opening.end() :].lstrip("\n")
    last_holder.tail = last[: closing.start()].rstrip(" \t").removesuffix("\n")


def _trim_fence_line(text: str) -> str:
    """The code between two fences, without the line breaks next to them."""
    return text.removeprefix("\n").rstrip(" \t").removesuffix("\n")


# Elements a pipe-table paragraph may hold inside its cells: links and
# inline formatting. Any other child means the block is not a text table.
_CELL_CHILDREN = frozenset(
    {"a", "code", "span", "br"}
    | {"b", "strong", "i", "em", "u", "del", "sub", "sup", "small", "mark"}
)
# The separator row of a markdown table: |---|:---:|---|.
_SEPARATOR_ROW = re.compile(r"^\|(?:\s*:?-+:?\s*\|)+$")
_PIPE = object()
_HEADINGS = {f"h{level}": level for level in range(1, 7)}


def _pipe_tables(tree: lxml.etree._Element) -> bool:
    """Write a markdown pipe table shipped as text in a block as a <table>.

    Some pages publish a table as markdown text in one paragraph, one row
    per line ("| <a>CVE-...</a> | Title | 9.0 |"): the extraction keeps it
    as a paragraph of raw pipes. Such a block becomes a <table> with a <tr>
    per line; a separator line (|---|---|) after the first line makes that
    line a header row of <th>. Links and inline formatting stay in their
    cell, and a pipe inside one of them (inline code) or an escaped pipe
    (\\|) in the text is not a separator but a literal pipe of the cell.
    Only a block made of such lines alone is changed: every line starts and
    ends with a pipe, has at least two cells and as many as the others.
    Lines are separated by line breaks or <br>. Returns whether a block
    was changed.
    """
    changed = False
    for block in list(tree.iter("p", "div")):
        if block.getparent() is None or block.xpath("ancestor::pre|ancestor::code"):
            continue
        rows = _pipe_rows(block)
        if rows is None:
            continue
        table = lxml.etree.Element("table")
        header, rows = rows
        for index, cells in enumerate(rows):
            row = lxml.etree.SubElement(table, "tr")
            for pieces in cells:
                cell = lxml.etree.SubElement(
                    row, "th" if header and index == 0 else "td"
                )
                _fill_cell(cell, pieces)
        table.tail = block.tail
        block.getparent().replace(block, table)
        changed = True
    return changed


def _pipe_rows(block: lxml.etree._Element):
    """The rows of a block that holds only a pipe table, else None.

    Returns (header, rows): rows is a list of rows, each a list of cells,
    each cell a list of pieces (text or element); header says whether the
    first row is a header row.
    """
    if not (block.text or "").lstrip().startswith("|"):
        return None
    if any(
        not isinstance(child.tag, str) or child.tag not in _CELL_CHILDREN
        for child in block
    ):
        return None
    lines: list[list] = [[]]
    for piece in _pieces(block):
        if not isinstance(piece, str):
            lines[-1].append(piece)
            continue
        # An escaped backslash (\\) is read first, so the pipe after an even
        # run of backslashes stays a cell separator.
        for token in re.split(r"(\\\\|\\\||\n|\|)", piece):
            if token == "\\\\":
                lines[-1].append("\\")
            elif token == "\\|":
                # An escaped pipe (\|) is a literal pipe in the cell text.
                lines[-1].append("|")
            elif token == "\n":
                lines.append([])
            elif token == "|":
                lines[-1].append(_PIPE)
            elif token:
                lines[-1].append(token)
    rows = []
    header = False
    for line in lines:
        line = _trim_blank(line)
        if not line:
            continue
        if line[0] is not _PIPE or line[-1] is not _PIPE:
            return None
        text = _line_text(line)
        if text is not None and _SEPARATOR_ROW.match(text):
            if len(rows) != 1 or header:
                return None
            header = True
            separator_cells = text.count("|") - 1
            if separator_cells != len(rows[0]):
                return None
            continue
        cells = _cells(line)
        if len(cells) < 2:
            return None
        rows.append(cells)
    if not rows or len({len(cells) for cells in rows}) != 1:
        return None
    return header, rows


def _pieces(block: lxml.etree._Element):
    """The block's content in order: its texts and its children (as copies
    without their tail, which comes as the next text). The block itself is
    left as it is, so a block that is not a table stays untouched."""
    yield block.text or ""
    for child in block:
        if child.tag == "br":
            yield "\n" + (child.tail or "")
            continue
        element = copy.deepcopy(child)
        element.tail = None
        yield element
        yield child.tail or ""


def _trim_blank(line: list) -> list:
    """The line without the blank text at its ends."""
    start, end = 0, len(line)
    while start < end and isinstance(line[start], str) and not line[start].strip():
        start += 1
    while end > start and isinstance(line[end - 1], str) and not line[end - 1].strip():
        end -= 1
    return line[start:end]


def _line_text(line: list) -> str | None:
    """The text of a line made of text and pipes only, else None."""
    parts = []
    for piece in line:
        if piece is _PIPE:
            parts.append("|")
        elif isinstance(piece, str):
            parts.append(piece)
        else:
            return None
    return "".join(parts).strip()


def _cells(line: list) -> list[list]:
    """The cells between the pipes of a line that opens and closes with one."""
    cells: list[list] = []
    for piece in line[:-1]:
        if piece is _PIPE:
            cells.append([])
        else:
            cells[-1].append(piece)
    return cells


def _fill_cell(cell: lxml.etree._Element, pieces: list) -> None:
    """Put a cell's pieces in the cell, the blank at its ends dropped."""
    pieces = _trim_blank(pieces)
    if pieces and isinstance(pieces[0], str):
        pieces[0] = pieces[0].lstrip()
    if pieces and isinstance(pieces[-1], str):
        pieces[-1] = pieces[-1].rstrip()
    for piece in pieces:
        if isinstance(piece, str):
            if len(cell):
                cell[-1].tail = (cell[-1].tail or "") + piece
            else:
                cell.text = (cell.text or "") + piece
        else:
            cell.append(piece)


# A link list: every item holds a link and the links make at least this
# share of its text (reference lists, ATT&CK tactic or technique lists).
_LINK_LIST_SHARE = 0.5
# What a restored list keeps of the page's markup: the list, its links and
# the inline formatting; any other element is unwrapped, its text kept.
_LINK_LIST_TAGS = frozenset(
    {"ul", "ol", "li", "a", "code", "br", "sub", "sup"}
    | {"b", "strong", "i", "em", "u", "del", "small", "mark"}
)


def _squash(element: lxml.etree._Element) -> str:
    """The element's text without any whitespace, to find the same block
    after the extraction whatever spacing trafilatura gave it."""
    return re.sub(r"\s+", "", "".join(element.itertext()))


def _is_link_list(element: lxml.etree._Element, url: str) -> bool:
    """A list of links of the article: each item holds a link to another
    page, the links make most of its text, and most of them lead off the
    page's own site (a list of the publisher's own pages is navigation, a
    tag cloud or a list of its products)."""
    children = [child for child in element if isinstance(child.tag, str)]
    if len(children) < 2 or any(child.tag != "li" for child in children):
        return False
    links = [link for link in element.iter("a") if (link.get("href") or "").strip()]
    if not links or any(
        not any((link.get("href") or "").strip() for link in item.iter("a"))
        for item in children
    ):
        return False
    text = _length(element.text_content())
    link_text = sum(_length(link.text_content()) for link in links)
    if not text or link_text < _LINK_LIST_SHARE * text:
        return False
    outside = sum(
        not _same_site(urljoin(url, link.get("href").strip()), url) for link in links
    )
    return 2 * outside > len(links)


def _clean_link_list(element: lxml.etree._Element, url: str) -> lxml.etree._Element:
    """A copy of the list as the report keeps it: lists, items, links
    (absolute) and inline formatting, no layout attribute."""
    clean = copy.deepcopy(element)
    clean.tail = None
    lxml.etree.strip_elements(
        clean, lxml.etree.Comment, "script", "style", "img", with_tail=False
    )
    other = {
        node.tag
        for node in clean.iter()
        if isinstance(node.tag, str) and node.tag not in _LINK_LIST_TAGS
    }
    if other:
        lxml.etree.strip_tags(clean, *other)
    for node in clean.iter():
        href = (node.get("href") or "").strip() if node.tag == "a" else ""
        node.attrib.clear()
        if href:
            node.set("href", urljoin(url, href))
    return lxml.etree.fromstring(lxml.etree.tostring(clean, encoding="unicode"))


# The blocks of an article's text: a sibling of the main article made only
# of these is more of the article, never page chrome.
_ARTICLE_BLOCKS = frozenset(
    {"p", "ul", "ol", "dl", "pre", "table", "blockquote", "figure", "hr"}
    | set(_HEADINGS)
)


def _link_list_scope(document: lxml.etree._Element) -> lxml.etree._Element | None:
    """The main article with the article blocks around it.

    _main_article stops at the deepest element holding most of the
    paragraph text; a page may keep the end of the article (its last
    sections, the references) as plain blocks beside that element. The
    scope climbs to the parent while every sibling is such a block, and
    stops at the first parent that also holds anything else (a sidebar, a
    footer, a related-posts section).
    """
    node = _main_article(document)
    if node is None:
        return None
    while True:
        parent = node.getparent()
        if parent is None or parent is document:
            return node
        if any(
            isinstance(sibling.tag, str) and sibling.tag not in _ARTICLE_BLOCKS
            for sibling in parent
            if sibling is not node
        ):
            return node
        node = parent


# A link list introduced by a heading: the text of the block before that
# heading, and a copy of the heading, to put both back when the extraction
# dropped the heading too.
_HeadingFallback = tuple[str, lxml.etree._Element] | None


def _previous_block(element: lxml.etree._Element) -> lxml.etree._Element | None:
    """The closest sibling before the element that holds some text."""
    previous = element.getprevious()
    while previous is not None and (
        not isinstance(previous.tag, str) or not _length(previous.text_content())
    ):
        previous = previous.getprevious()
    return previous


def _heading_fallback(heading: lxml.etree._Element) -> _HeadingFallback:
    """The block before a heading that introduces a link list, and a clean
    copy of the heading (an h1 inside the article is a section heading: it
    is written h2, the article title being the report's name)."""
    if heading.tag not in _HEADINGS:
        return None
    before = _previous_block(heading)
    if before is None or not _squash(before):
        return None
    clean = lxml.etree.Element("h2" if heading.tag == "h1" else heading.tag)
    clean.text = " ".join(heading.text_content().split())
    if not clean.text:
        return None
    return _squash(before), clean


def _link_lists(
    html: str, url: str
) -> list[tuple[str | None, int | None, lxml.etree._Element, _HeadingFallback]]:
    """The link lists of the main article, in page order, each with what
    comes before it: the text of the block before it, or the index of the
    link list right before it; and, when that block is a heading, the
    heading itself with the text of the block before it.

    trafilatura prunes a list whose text is mostly links whatever the focus
    (its link-density test: a short list of links, or a "link farm"), so the
    reference lists and the ATT&CK tactic and technique lists of an article
    were lost, with the headings that only introduced them. Only the lists
    inside the main article (_link_list_scope) are taken: a sidebar, a
    footer or a related-posts list outside it stays pruned.
    """
    try:
        document = lxml.html.fromstring(html)
    except (lxml.etree.ParserError, ValueError):
        return []
    main = _link_list_scope(document)
    if main is None:
        return []
    found: list[
        tuple[str | None, int | None, lxml.etree._Element, _HeadingFallback]
    ] = []
    index_of: dict[lxml.etree._Element, int] = {}
    for element in main.iter("ul", "ol"):
        if any(ancestor.tag in ("ul", "ol") for ancestor in element.iterancestors()):
            continue  # a nested list goes with its parent
        if not _is_link_list(element, url):
            continue
        previous = _previous_block(element)
        if previous is None:
            continue
        index_of[element] = len(found)
        if previous in index_of:
            found.append(
                (None, index_of[previous], _clean_link_list(element, url), None)
            )
        else:
            anchor = _squash(previous)
            found.append(
                (
                    anchor,
                    None,
                    _clean_link_list(element, url),
                    _heading_fallback(previous),
                )
            )
    return found


# The blocks a restored heading may follow: the last block of the section
# before it (a paragraph, a list, a table, a code block, a quote).
_SECTION_ENDS = ("p", "ul", "ol", "table", "pre", "blockquote", *_HEADINGS)


def _restore_link_lists(
    tree: lxml.etree._Element,
    link_lists: list[
        tuple[str | None, int | None, lxml.etree._Element, _HeadingFallback]
    ],
) -> int:
    """Put back the article's link lists the extraction dropped.

    A list missing from the extraction goes right after the block that came
    before it on the page (a heading, its introduction), when that block was
    kept. When that block is a heading the extraction dropped too (a closing
    "References" h1 after a large table), the heading and its list go back
    together after the block that came before the heading, when that block
    was kept. A list whose blocks were dropped stays out. A list kept by the
    extraction, or a block already followed by a list, is left as it is.
    Returns the number of lists restored.
    """
    if not link_lists:
        return 0
    kept = {}
    for element in tree.iter("ul", "ol"):
        kept.setdefault(_squash(element), element)
    placed: dict[int, lxml.etree._Element] = {}
    restored = 0
    for index, (anchor, previous, element, fallback) in enumerate(link_lists):
        key = _squash(element)
        if key in kept:
            placed[index] = kept[key]
            continue
        if previous is not None:
            target = placed.get(previous)
        else:
            target = next(
                (
                    block
                    for block in tree.iter("p", *_HEADINGS)
                    if _squash(block) == anchor
                ),
                None,
            )
        if target is None and fallback is not None:
            target = _restore_heading(tree, *fallback)
        if target is None:
            continue
        following = target.getnext()
        if following is not None and following.tag in ("ul", "ol"):
            continue
        target.addnext(element)
        element.tail = None
        placed[index] = element
        kept[key] = element
        restored += 1
    return restored


def _restore_heading(
    tree: lxml.etree._Element, before: str, heading: lxml.etree._Element
) -> lxml.etree._Element | None:
    """Put a dropped heading back after the block that came before it on
    the page, when that block was kept and is the last of its section (no
    heading follows it already). Returns the heading put back, or None."""
    block = next(
        (
            block
            for block in tree.iter(*_SECTION_ENDS)
            if not any(
                ancestor.tag in _SECTION_ENDS for ancestor in block.iterancestors()
            )
            and _squash(block) == before
        ),
        None,
    )
    if block is None:
        return None
    following = block.getnext()
    if following is not None and following.tag in _HEADINGS:
        return None
    restored = copy.deepcopy(heading)
    restored.tail = block.tail
    block.tail = None
    block.addnext(restored)
    return restored


def _drop_empty_headings(tree: lxml.etree._Element) -> None:
    """Drop a heading with nothing under it.

    Images are not kept, so a section that held only images ("Summary
    charts") would leave its heading alone before the next one. A heading is
    dropped when no text comes after it before the next heading of the same
    or a higher level, or the end; the text under a lower-level heading
    counts as its own content, so a heading followed by sub-sections is kept.

    A heading inside a list item, a definition or a table cell is that
    item's text, not a section title: a card list (each <li> an icon and an
    <h3>, nothing under it) would otherwise lose every title and keep
    "<li> </li>". Such a heading is never dropped and counts as text for
    the headings around the list (_flow).
    """
    flow = list(_flow(tree))
    empty = []
    for index, (heading, _) in enumerate(flow):
        if heading is None:
            continue
        level = _HEADINGS[heading.tag]
        for following, text in flow[index + 1 :]:
            if following is None:
                if text.strip():
                    break
            elif _HEADINGS[following.tag] <= level:
                empty.append(heading)
                break
        else:
            empty.append(heading)
    for heading in empty:
        # Its text and children go, its tail (blank or not) stays in place.
        heading.text = None
        del heading[:]
        _unwrap(heading)


_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?"
    r"|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?"
)
# The whole text of a post date block: "November 3, 2026", "3 Nov 2026",
# "2026-11-03", "11/03/2026".
_DATE_LINE = re.compile(
    rf"^(?:{_MONTH}\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+\d{{4}}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH},?\s+\d{{4}}"
    r"|\d{4}-\d{2}-\d{2}|\d{1,2}[/.]\d{1,2}[/.]\d{4})$",
    re.IGNORECASE,
)


def _drop_leading_date(body: lxml.etree._Element) -> None:
    """Drop the report's first paragraph when it is only a date.

    The post date block next to the title (a <div class="date"> padded with
    tabs) became the first paragraph of the report: the date is the report's
    own publication date, not article text. Only the first block with text
    is a candidate, so a date line inside the article (a timeline) stays.
    """
    for element in body.iter():
        if element is body:
            if (body.text or "").strip():
                return
            continue
        text = re.sub(r"\s+", " ", "".join(element.itertext())).strip()
        if not text:
            continue
        if element.tag == "p" and _DATE_LINE.match(text):
            _remove_keeping_tail(element)
        return


# The elements whose content is one item's text: a heading inside one is
# not a section title (_drop_empty_headings).
_ITEM_CONTENT = frozenset({"li", "dt", "dd", "td", "th"})


def _flow(element: lxml.etree._Element, root: bool = True, in_item: bool = False):
    """The tree in reading order: (heading, None) for a heading (its own text
    left out), (None, text) for any other text. A heading inside list-item
    or table-cell content (_ITEM_CONTENT) is read as text."""
    tag = element.tag if isinstance(element.tag, str) else None
    if tag in _HEADINGS and not in_item:
        yield element, None
    else:
        yield None, element.text or ""
        inner = in_item or tag in _ITEM_CONTENT
        for child in element:
            yield from _flow(child, root=False, in_item=inner)
    if not root:
        yield None, element.tail or ""


def _drop_empty_list_items(tree: lxml.etree._Element) -> int:
    """Remove the list items left with no text and no child element, and a
    list left with no item, so the content never carries "<li> </li>".
    Returns the number of items removed."""
    removed = 0
    lists = []
    for item in list(tree.iter("li")):
        if len(item) or (item.text or "").strip():
            continue
        parent = item.getparent()
        if parent is None:
            continue
        _remove_keeping_tail(item)
        removed += 1
        if parent.tag in ("ul", "ol") and parent not in lists:
            lists.append(parent)
    for listing in lists:
        if listing is tree or listing.getparent() is None:
            continue
        if len(listing) or (listing.text or "").strip():
            continue
        _remove_keeping_tail(listing)
    return removed


def _drop_page_anchors(tree: lxml.etree._Element, url: str) -> None:
    """Unwrap the links that lead nowhere, keeping their text and children.

    Headings often carry an in-page anchor (<a id="part"></a>, <a name>):
    trafilatura keeps it as a link with an empty href, which the report's
    content would render as a link reloading the page. Links to another
    page are kept: indicators often sit in them.
    """
    for link in list(tree.iter("a")):
        if _same_page(link.get("href") or "", url):
            _unwrap(link)


# Formatting elements that only style the text of an inline code element.
_CODE_FORMATTING = frozenset(
    {"b", "strong", "i", "em", "u", "span", "mark", "small", "font"}
)


def _flatten_inline_code(document: lxml.etree._Element) -> int:
    """Drop the formatting inside each inline code element, keep its text.

    trafilatura keeps only the direct text of a code element: a nested
    <strong> is written after it, and the code left empty. An inline code
    is a <code> outside any <pre>, on one line, whose descendants are all
    formatting elements (_CODE_FORMATTING); a code block or a code holding
    a link or a line break is left as it is.
    """
    count = 0
    for code in list(document.iter("code")):
        if not len(code) or code.xpath("ancestor::pre"):
            continue
        if any(
            not isinstance(element.tag, str) or element.tag not in _CODE_FORMATTING
            for element in code.iterdescendants()
        ):
            continue
        text = code.text_content()
        if "\n" in text.strip():
            continue
        for child in list(code):
            code.remove(child)
        code.text = text
        count += 1
    return count


def _unwrap(element: lxml.etree._Element) -> None:
    """Replace the element with its content: text, children and tail."""
    parent = element.getparent()
    if parent is None:
        return
    children = list(element)
    leading = element.text or ""
    trailing = element.tail or ""
    if children:
        children[-1].tail = (children[-1].tail or "") + trailing
    else:
        leading += trailing
    previous = element.getprevious()
    if previous is not None:
        previous.tail = (previous.tail or "") + leading
    else:
        parent.text = (parent.text or "") + leading
    index = parent.index(element)
    parent[index : index + 1] = children


# One indicator alone in an element: a hash, an IPv4, a URL or a domain,
# defanged ("hxxp", "[.]", "[:]") or not.
_INDICATOR = re.compile(
    r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}"
    r"|(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}"
    r"|h(?:tt|xx)ps?(?::|\[:\])//\S+"
    r"|(?:[\w-]+(?:\.|\[\.\]))+[a-z]{2,})$",
    re.IGNORECASE,
)


# Elements that hold one line of code each in a highlighter's markup (a
# <div> per line, a <pre> holding the whole text).
_LINE_BLOCKS = frozenset({"div", "p", "li", "pre"})


# Class or id words of the markup syntax highlighters and code viewers write
# around a line-numbered table (Crayon, Pygments, SyntaxHighlighter, Rouge,
# highlight.js, Prism, EnlighterJS, GitHub blobs).
_HIGHLIGHTER = re.compile(
    r"crayon|highlight|syntax|lineno|line-?num|gutter|blob-(?:num|code)"
    r"|hljs|prism|enlighter|rouge|sourcecode|code",
    re.IGNORECASE,
)


def _text_lines(element: lxml.etree._Element) -> list[str]:
    """The lines of an element's text, <br> read as a line break.

    The walk is iterative, so a deeply nested page cannot exhaust the
    interpreter's recursion limit.
    """
    parts: list[str] = []
    for event, node in lxml.etree.iterwalk(element, events=("start", "end")):
        if event == "start":
            if node.tag == "br":
                parts.append("\n")
            elif isinstance(node.tag, str) and node.text:
                parts.append(node.text)
        elif node is not element and node.tail:
            parts.append(node.tail)
    return "".join(parts).replace("\xa0", " ").split("\n")


def _code_lines(cell: lxml.etree._Element) -> list[str]:
    """The lines of code a highlighter's cell holds, indentation kept.

    Each innermost line element (one without line elements inside: a
    <div class="crayon-line">, a <div class="line">, a <pre>) gives its
    lines; a cell without one gives its own text, split on <br> and
    newlines. Trailing spaces and the final empty line of a <pre> are
    dropped.
    """
    blocks = [
        element for element in cell.iterdescendants() if element.tag in _LINE_BLOCKS
    ]
    # The elements holding a line element, found in one pass up from each
    # line element, so the cost stays linear in the size of the cell.
    holders: set[lxml.etree._Element] = set()
    for block in blocks:
        parent = block.getparent()
        while parent is not None and parent is not cell and parent not in holders:
            holders.add(parent)
            parent = parent.getparent()
    leaves = [block for block in blocks if block not in holders]
    lines: list[str] = []
    for leaf in leaves or [cell]:
        text = _text_lines(leaf)
        if leaf.tag == "pre" and len(text) > 1 and not text[-1].strip():
            text = text[:-1]
        lines.extend(line.rstrip() for line in text)
    if not leaves:
        while lines and not lines[0]:
            lines.pop(0)
        while lines and not lines[-1]:
            lines.pop()
    return lines


def _consecutive(numbers: list[str]) -> bool:
    """Line numbers: at least two, all digits, each one more than the last."""
    if len(numbers) < 2 or not all(number.isdigit() for number in numbers):
        return False
    first = int(numbers[0])
    return all(int(number) == first + i for i, number in enumerate(numbers))


def _row_cells(row: lxml.etree._Element) -> list[lxml.etree._Element]:
    return [cell for cell in row if cell.tag in ("td", "th")]


def _highlighter_markup(table: lxml.etree._Element) -> bool:
    """Whether the table carries a code marker: a highlighter class or id on
    the table, one of its rows or cells or one of its three nearest
    ancestors (the highlighter's wrappers), or a <pre> or <code> element
    inside it."""
    if table.xpath(".//pre | .//code"):
        return True
    ancestors = list(table.iterancestors())[:3]
    candidates = [table, *ancestors, *table.iter("tr", "td", "th")]
    return any(
        _HIGHLIGHTER.search(" ".join((node.get("class") or "", node.get("id") or "")))
        for node in candidates
    )


def _gutter_code(table: lxml.etree._Element) -> list[str] | None:
    """The code of a highlighter table with a line-number gutter, or None.

    Two layouts are recognised:
    - One row of two cells (Crayon, SyntaxHighlighter, Pygments and Rouge
      line numbers): the first cell holds only the numbers N..N+k, one per
      element or line, and the second cell holds exactly as many lines.
    - One row per line (GitHub, highlight.js line numbers): the first cell
      of each row carries its number in a data-line-number attribute (on
      itself or inside it) and holds no other text.
    Either layout must also carry a code marker (_highlighter_markup). Any
    other table, a data table whose first column counts the rows or an
    unmarked two-column table included, is not code and gives None.
    """
    if not _highlighter_markup(table):
        return None
    rows = [
        row for row in table.iter("tr") if row.xpath("ancestor::table[1]")[0] is table
    ]
    if len(rows) == 1:
        cells = _row_cells(rows[0])
        if len(cells) != 2:
            return None
        numbers = " ".join(_code_lines(cells[0])).split()
        code = _code_lines(cells[1])
        if _consecutive(numbers) and len(code) == len(numbers):
            return code
        return None
    numbers, code = [], []
    for row in rows:
        cells = _row_cells(row)
        if len(cells) != 2 or cells[0].text_content().strip():
            return None
        marked = cells[0].xpath("descendant-or-self::*[@data-line-number]")
        if not marked:
            return None
        numbers.append(marked[0].get("data-line-number").strip())
        code.append("\n".join(_code_lines(cells[1])))
    return code if _consecutive(numbers) else None


def _code_block(lines: list[str], tail: str | None) -> lxml.etree._Element:
    block = lxml.html.Element("pre")
    code = lxml.etree.SubElement(block, "code")
    code.text = "\n".join(lines)
    block.tail = tail
    return block


# _prepare marks the article body it rebuilt from sibling blocks with this
# attribute, so extract_article can check how much of it was kept.
_BODY_MARK = "data-report-article-body"
# Share of the article body's text an extraction must keep: below it, the
# extraction is retried on the body alone, then refused by judge.
_BODY_SHARE = 0.6
# A content block: at least this many characters of paragraph text.
_BLOCK_TEXT = 200


def _paragraph_length(element: lxml.etree._Element) -> int:
    return sum(_length(p.text_content()) for p in element.iter("p"))


def _join_sibling_blocks(document: lxml.etree._Element) -> bool:
    """Gather an article split across sibling blocks into one element.

    Some sites lay an article out as a run of sibling blocks of the same
    kind, figures between them (Adobe AEM: several div.cmp-text). trafilatura
    keeps one candidate subtree, so all but one block were lost. The run
    holding the most paragraph text in the page (at least two blocks of
    _BLOCK_TEXT characters each, and most of the page's paragraph text) is
    moved, with whatever sits between its
    blocks, into one <div> marked _BODY_MARK, in place of the first block.
    """
    best = None
    for parent in document.iter():
        if not isinstance(parent.tag, str):
            continue
        groups: dict[tuple, list] = {}
        for child in parent:
            if not isinstance(child.tag, str) or not child.get("class"):
                continue
            if _paragraph_length(child) < _BLOCK_TEXT:
                continue
            key = (child.tag, " ".join(sorted(child.get("class").split())))
            groups.setdefault(key, []).append(child)
        for blocks in groups.values():
            if len(blocks) < 2:
                continue
            total = sum(_paragraph_length(block) for block in blocks)
            if best is None or total > best[0]:
                best = (total, parent, blocks)
    # The run must hold most of the page's paragraph text: a list of
    # comments or related posts under a one-block article is left alone.
    if best is None or best[0] < 0.5 * _paragraph_length(document):
        return False
    _, parent, blocks = best
    first, last = parent.index(blocks[0]), parent.index(blocks[-1])
    run = list(parent)[first : last + 1]
    body = lxml.etree.Element("div")
    # The first block's class keeps whatever made the extractor pick it.
    body.set("class", blocks[0].get("class"))
    body.set(_BODY_MARK, "")
    body.tail = run[-1].tail
    parent.insert(first, body)
    for element in run:
        element.tail = None
        if element in blocks:
            del element.attrib["class"]
        body.append(element)
    return True


# A paid ad unit holds at most this many characters of text: an element
# that holds more is article content, whatever its links say.
_AD_TEXT = 600


def _is_paid_link(href: str | None) -> bool:
    """The link carries paid-advertising tracking.

    utm_medium paid, paid_display, paid_social... or utm_source
    display_network. Any other medium (3rd-party, referral, display, email)
    is a link of the article: publishers use them for their own sponsored
    articles and partners, which are content.
    """
    if not href:
        return False
    try:
        query = parse_qs(urlparse(href.strip()).query)
    except ValueError:
        return False
    mediums = [value.strip().lower() for value in query.get("utm_medium", [])]
    sources = [value.strip().lower() for value in query.get("utm_source", [])]
    return any(medium.startswith("paid") for medium in mediums) or (
        "display_network" in sources
    )


def _only_paid_links(element: lxml.etree._Element) -> bool:
    """Every link of the element is a paid one (and it has at least one)."""
    hrefs = [link.get("href") for link in element.iter("a")]
    return bool(hrefs) and all(_is_paid_link(href) for href in hrefs)


def _has_link(element: lxml.etree._Element) -> bool:
    return any(True for _ in element.iter("a"))


def _ad_unit(link: lxml.etree._Element) -> list[lxml.etree._Element]:
    """The elements of the ad unit a paid link belongs to.

    The closest enclosing block that holds only the ad: the highest ancestor
    whose links are all paid and whose text stays short (_AD_TEXT); never
    the page, its body, an <article> or <main>, the article body or a block
    holding the title, so a short article is never taken for an ad. When
    that block is the link's own heading or paragraph (no dedicated
    container), it is an ad only when the paid links make most of its text
    (a sentence of the article that cites an ad is kept), and the promo
    siblings that follow it are added up to the last one carrying a paid
    link, when none of them links anywhere else.
    """
    unit = link
    parent = unit.getparent()
    while (
        parent is not None
        and parent.tag not in ("html", "body", "article", "main")
        and parent.get(_BODY_MARK) is None
        and parent.get("itemprop") != "articleBody"
        and not any(True for _ in parent.iter("h1"))
        and _only_paid_links(parent)
        and _length(parent.text_content()) <= _AD_TEXT
    ):
        unit = parent
        parent = unit.getparent()
    if parent is None:
        return []
    if unit is link and parent.tag in _INLINE_PARENTS:
        # A paid link in a sentence of the article: the article cites it.
        return []
    elements = [unit]
    if unit.tag not in _HEADINGS and unit.tag != "p":
        return elements
    text = _length(unit.text_content())
    linked = sum(_length(anchor.text_content()) for anchor in unit.iter("a"))
    if 2 * linked < text:
        return []
    run = []
    for sibling in unit.itersiblings():
        if not isinstance(sibling.tag, str):
            continue
        if _has_link(sibling) and not _only_paid_links(sibling):
            break
        text += _length(sibling.text_content())
        if text > _AD_TEXT:
            break
        run.append(sibling)
        if _has_link(sibling):
            elements.extend(run)
            run = []
    return elements


def _drop_paid_ads(document: lxml.etree._Element) -> int:
    """Remove the sponsored ad units publishers inject in the article.

    A paid display unit (BleepingComputer's div.article-callout: an image,
    a heading, promo paragraphs and a call to action) sits inside the
    article body, so trafilatura kept it as article text. It is told by the
    paid-advertising tracking of its links (_is_paid_link), not by a list of
    sites. Returns the number of units removed.
    """
    dropped = 0
    for link in list(document.iter("a")):
        if not _is_paid_link(link.get("href")):
            continue
        if link.getroottree().getroot() is not document:
            # Already removed with an earlier unit.
            continue
        elements = _ad_unit(link)
        if not elements:
            continue
        for element in elements:
            element.drop_tree()
        dropped += 1
    return dropped


# Paths of a publisher's own commercial pages (after an optional locale such
# as /en-us/): a link from the end of an article to one of them sells the
# publisher's products.
_COMMERCIAL_PATH = re.compile(
    r"^/(?:[a-z]{2}(?:[-_][a-z]{2})?/)?"
    r"(?:premium|pricing|prices?|buy|purchase|products?|trial|free-trial"
    r"|downloads?|store|shop|plans?|subscribe|subscriptions?|checkout)"
    r"(?:[/?#.]|$)",
    re.IGNORECASE,
)
# Elements a promotion block never holds: indicators and data sit there.
_DATA_TAGS = frozenset({"pre", "code", "table", "ul", "ol", "dl"})


def _is_commercial_link(href: str, url: str) -> bool:
    """The link points at a commercial page of the page's own site."""
    target = urljoin(url, href.strip())
    return _same_site(target, url) and bool(
        _COMMERCIAL_PATH.match(urlparse(target).path or "/")
    )


def _is_review_link(href: str, url: str) -> bool:
    """The link points at a third-party review of the page's publisher.

    Another site, and a path naming both a review and the publisher (the
    first label of the page's registrable domain: malwarebytes for
    www.malwarebytes.com).
    """
    target = urljoin(url, href.strip())
    site = get_fld(url, fail_silently=True)
    if site is None or _same_site(target, url):
        return False
    path = unquote(urlparse(target).path).lower()
    return "review" in path and site.split(".")[0].lower() in path


def _has_indicator(text: str) -> bool:
    return any(
        _INDICATOR.match(word.strip("()[]<>{},;:!?'\"\u201c\u201d\u2018\u2019"))
        for word in text.split()
    )


def _promotion_block(element: lxml.etree._Element, url: str) -> bool:
    """The element is the publisher promoting its own products.

    Short (_AD_TEXT), no h1, indicator, code, table or list inside, and
    every link goes either to a commercial page of the page's own site
    (_is_commercial_link) or to a third-party review of the publisher
    (_is_review_link), with at least one of the first kind. A lone
    paragraph or heading (no dedicated container) is promotion only when
    its links make most of its text: a sentence of the article that cites
    the publisher's product page is kept.
    """
    if element.tag == "h1" or any(True for _ in element.iter("h1")):
        return False
    if any(
        isinstance(child.tag, str) and child.tag in _DATA_TAGS
        for child in element.iter()
    ):
        return False
    text = element.text_content()
    if _length(text) > _AD_TEXT or _has_indicator(text):
        return False
    hrefs = [(link.get("href") or "").strip() for link in element.iter("a")]
    if not hrefs or not all(hrefs):
        return False
    commercial = [_is_commercial_link(href, url) for href in hrefs]
    if not any(commercial):
        return False
    if not all(
        own or _is_review_link(href, url) for href, own in zip(hrefs, commercial)
    ):
        return False
    core = element
    while (
        len(core) == 1
        and isinstance(core[0].tag, str)
        and not (core.text or "").strip()
        and not (core[0].tail or "").strip()
    ):
        core = core[0]
    if core.tag == "p" or core.tag in _HEADINGS:
        linked = sum(_length(anchor.text_content()) for anchor in core.iter("a"))
        return 2 * linked >= _length(core.text_content())
    return True


# Words a call-to-action anchor starts with ("Try it free", "Get started",
# "Join the Monthly Briefings", "Register now").
_CTA_VERBS = frozenset(
    {
        "try",
        "get",
        "install",
        "download",
        "start",
        "buy",
        "upgrade",
        "protect",
        "join",
        "register",
        "subscribe",
        "sign",
        "watch",
    }
)
# Class tokens a block names itself a call to action with (Adobe Edge
# Delivery Services' div.cta, a newsletter or webinar box): whole tokens of
# the class list, so "subscribe-form-wp" or "typography-cta" do not count.
_CTA_CLASSES = frozenset(
    {"cta", "call-to-action", "newsletter", "subscribe", "webinar"}
)
# A call-to-action anchor holds at most this many words.
_CTA_WORDS = 4
_CTA_ARROWS = ("\u2192", "\u203a", "\u00bb")
# A lead-in headline (a bold teaser before a call to action) is this short.
_LEAD_IN_TEXT = 120
# Classes of a button: Bootstrap-like btn*, WordPress wp-block-button*,
# and the mb-button block of Malwarebytes' theme.
_BUTTON_CLASS = re.compile(r"^(?:btn|wp-block-button|mb-button)", re.IGNORECASE)
# Blocks an in-body promotion unit is made of.
_UNIT_TAGS = frozenset({"div", "section", "aside"})


def _path_segments(url: str) -> list[str]:
    """The segments of the URL's path, an optional locale prefix removed."""
    segments = [part for part in (urlparse(url).path or "/").split("/") if part]
    if segments and re.fullmatch(r"[a-z]{2}(?:[-_][a-z]{2})?", segments[0], re.I):
        segments = segments[1:]
    return segments


def _is_product_link(href: str, url: str) -> bool:
    """The link points at a product or commercial page of the page's own site.

    A commercial path (_is_commercial_link), or a short path (one or two
    segments, /vpn, /browserguard) outside the article's own section (the
    first segment of the page's path, /blog): editorial pages are under the
    article's section or sit deeper (/cybersecurity/basics/ssn-on-dark-web).
    """
    href = href.strip()
    if not href or href.startswith("#"):
        return False
    if _is_commercial_link(href, url):
        return True
    target = urljoin(url, href)
    if not _same_site(target, url):
        return False
    segments = _path_segments(target)
    if not segments or len(segments) > 2 or "." in segments[-1]:
        # The site root, a deep content path or a file (a report's PDF).
        return False
    section = _path_segments(url)[:1]
    return segments[0].lower() not in (part.lower() for part in section)


def _is_cta_text(text: str) -> bool:
    """The anchor text is a short call to action.

    At most _CTA_WORDS words, and ending with an arrow ("Try it free →"),
    starting with a call-to-action verb, or set in upper case ("INSTALL
    BROWSER GUARD").
    """
    words = text.split()
    if not words or len(words) > _CTA_WORDS:
        return False
    joined = " ".join(words)
    if joined.endswith(_CTA_ARROWS):
        return True
    if words[0].lower().strip(".,:;!?") in _CTA_VERBS:
        return True
    return any(char.isalpha() for char in joined) and joined.upper() == joined


def _is_button_link(link: lxml.etree._Element, block: lxml.etree._Element) -> bool:
    """The link is a button: it or an ancestor up to block has a button class."""
    element = link
    while element is not None:
        if any(
            _BUTTON_CLASS.match(name) for name in (element.get("class") or "").split()
        ):
            return True
        if element is block:
            return False
        element = element.getparent()
    return False


def _cta_links(block: lxml.etree._Element, url: str) -> list | None:
    """The block's links when every one is a call to action, else None.

    A call to action is a link to a product page of the page's own site
    (_is_product_link) that is a button or has a short call-to-action text
    (_is_cta_text). None also when the block has no link.
    """
    links = list(block.iter("a"))
    if not links:
        return None
    for link in links:
        if not _is_product_link(link.get("href") or "", url):
            return None
        if not (_is_button_link(link, block) or _is_cta_text(link.text_content())):
            return None
    return links


def _plain_block(element: lxml.etree._Element) -> bool:
    """Short, no h1, indicator, code, table or list: a block that holds no data."""
    if element.tag == "h1" or any(True for _ in element.iter("h1")):
        return False
    if any(
        isinstance(child.tag, str) and child.tag in _DATA_TAGS
        for child in element.iter()
    ):
        return False
    # Texts of sibling blocks apart: "browsing.</h3><p>Install" is no domain.
    text = " ".join(element.itertext())
    return _length(text) <= _AD_TEXT and not _has_indicator(text)


def _cta_block(element: lxml.etree._Element, url: str, last: bool) -> bool:
    """The element is a call to action to the publisher's products.

    A plain block (_plain_block) whose links are all calls to action
    (_cta_links). A paragraph or heading with such a link inside a longer
    sentence ("... so the next story you read doesn't have to feel personal.
    Try it free →") counts only when it is the last content block of the
    article, or when the link is a button; otherwise the links must make
    most of its text, as for _promotion_block.
    """
    if not _plain_block(element):
        return False
    links = _cta_links(element, url)
    if links is None:
        return False
    if last or any(_is_button_link(link, element) for link in links):
        return True
    linked = sum(_length(link.text_content()) for link in links)
    return 2 * linked >= _length(element.text_content())


def _lead_in(element: lxml.etree._Element) -> bool:
    """A short bold teaser paragraph with no link ("Browse like no one's watching.")."""
    if element.tag != "p" or _has_link(element):
        return False
    text = _length(element.text_content())
    if not text or text > _LEAD_IN_TEXT:
        return False
    bold = " ".join(
        node.text_content()
        for node in element.iter("strong", "b")
        if not any(ancestor.tag in ("strong", "b") for ancestor in node.iterancestors())
    )
    return _length(bold) == text


def _promotion_unit(block: lxml.etree._Element, url: str) -> bool:
    """The block is an in-body promotion unit of the publisher.

    A div, section or aside, plain (_plain_block), holding at least one call
    to action to a product page of the page's own site (_cta_links), every
    link being one, and nothing else but at most one heading and media: an
    image column, a slogan heading and an "INSTALL BROWSER GUARD" button.
    Any other text (a paragraph of the article, a quote) keeps the block.
    """
    if block.tag not in _UNIT_TAGS or not _plain_block(block):
        return False
    links = _cta_links(block, url)
    if links is None:
        return False
    headings = [node for node in block.iter(*_HEADINGS)]
    if len(headings) > 1:
        return False
    rest = copy.deepcopy(block)
    for node in list(rest.iter("a", *_HEADINGS)):
        if node.getparent() is not None:
            node.drop_tree()
    return not _length(rest.text_content())


def _drop_promotion_units(document: lxml.etree._Element, url: str) -> int:
    """Remove the publisher's promotion units from the middle of the article.

    Malwarebytes puts, between two hr separators inside div.entry-content, a
    columns block with an image, a slogan heading and a button to one of its
    products: trafilatura kept the bare heading between two paragraphs, and
    a bare heading cannot be told from a section heading any more. So the
    unit is told here, while its button and container exist, by generic
    signals (_promotion_unit), not by a list of sites: only the direct
    children of the article container are candidates, and the hr separators
    next to a unit go with it. Returns the number of units removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    dropped = 0
    for container in _article_containers(document):
        if container.getroottree().getroot() is not document:
            continue
        for child in list(container):
            if not isinstance(child.tag, str) or not _promotion_unit(child, url):
                continue
            neighbours = [child.getprevious(), child.getnext()]
            for element in (child, *neighbours):
                if element is not None and (element is child or element.tag == "hr"):
                    element.drop_tree()
            dropped += 1
    return dropped


def _blank(element: lxml.etree._Element) -> bool:
    """No text, link or media: a spacer of the layout."""
    return not _length(element.text_content()) and not any(
        True for _ in element.iter("a", "img", "picture", "video", "iframe")
    )


def _article_containers(document: lxml.etree._Element) -> list:
    return document.xpath(
        f'//*[@itemprop="articleBody" or @{_BODY_MARK}'
        ' or contains(concat(" ", normalize-space(@class), " "), " entry-content ")]'
    )


def _trailing_containers(document: lxml.etree._Element) -> list:
    """The elements whose last children end the article.

    The article containers (_article_containers), or else the page's single
    <main>: Adobe Edge Delivery Services pages lay the article out as
    classless section <div>s right under <main>.
    """
    containers = _article_containers(document)
    if containers:
        return containers
    mains = document.xpath("//main")
    return mains if len(mains) == 1 else []


def _drop_trailing_promotion(document: lxml.etree._Element, url: str) -> int:
    """Remove the publisher's promotion blocks that end the article body.

    Malwarebytes closes every post, inside div.entry-content and between two
    hr separators, with a block quoting a review of its product and linking
    to its /premium page: trafilatura kept it as the article's last lines.
    Only the trailing blocks of the article container (itemprop=articleBody,
    the _BODY_MARK body or .entry-content) are candidates, never a block in
    the middle of the body or the container itself, and each is told by
    generic signals (_promotion_block), not by a list of sites. The hr
    separators left at the end are removed with them. Returns the number of
    blocks removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    dropped = 0
    for container in _trailing_containers(document):
        if container.getroottree().getroot() is not document:
            continue
        removed = False
        last = True
        # A lead-in headline goes only with the promotion block right after it.
        lead_in = False
        separators = []
        for child in reversed(list(container)):
            if not isinstance(child.tag, str):
                continue
            if child.tag == "hr" or _blank(child):
                separators.append(child)
                continue
            promotion = _promotion_block(child, url) or _cta_block(child, url, last)
            last = False
            if promotion:
                lead_in = True
            elif lead_in and not separators and _lead_in(child):
                lead_in = False
            else:
                break
            for element in (child, *separators):
                element.drop_tree()
            separators = []
            removed = True
            dropped += 1
        if removed:
            for separator in separators:
                separator.drop_tree()
    return dropped


# A lead-in that opens a promotion section is a slogan: a full sentence of at
# least this many words, where a section of the article opens with a label
# ("Indicators of compromise", "Update, 12 December:").
_SLOGAN_WORDS = 4
_SENTENCE_END = (".", "!", "?", "\u2026")
# A promotion section speaks to the reader.
_READER_WORDS = frozenset({"you", "your", "yours", "yourself"})
# Verbs of a call to action that offers a product, never a document ("Get the
# report", "Download the IOCs" are left out).
_TRIAL_VERBS = frozenset({"try", "buy", "install", "upgrade"})
# Words of a closing section that reports something or gives a contact, in its
# text or in the path of its links. They only ever keep a section.
_REPORTING_WORDS = frozenset(
    {
        "advisories",
        "advisory",
        "bulletin",
        "compromise",
        "contact",
        "cve",
        "disclosed",
        "disclosure",
        "hashes",
        "indicator",
        "indicators",
        "intel",
        "intelligence",
        "ioc",
        "iocs",
        "labs",
        "patch",
        "patches",
        "published",
        "report",
        "reported",
        "reports",
        "research",
        "researchers",
        "samples",
        "support",
        "update",
        "updated",
        "updates",
    }
)


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def _after_name(words: list[str], name: str) -> list[int]:
    """The positions right after each mention of name in words.

    A name of several words counts too: "Recorded Future" for the
    recordedfuture label of a domain.
    """
    return [
        end
        for start in range(len(words))
        for end in range(start + 1, min(start + 4, len(words)) + 1)
        if "".join(words[start:end]) == name
    ]


def _names_product(words: list[str], publisher: str, target: str) -> bool:
    """The words name, after the publisher, the product the link goes to.

    "Example Browser Guard" for /browserguard, "Example's free Digital
    Footprint scan" for /digital-footprint: the last segment of the path,
    written in at least two words, at most two words after the publisher's
    name. One word is not enough: "Example Research" names /research.
    """
    segments = _path_segments(target)
    slug = "".join(_words(segments[-1])) if segments else ""
    return bool(slug) and any(
        "".join(words[start:end]) == slug
        for position in _after_name(words, publisher)
        for start in range(position, position + 3)
        for end in range(start + 2, min(start + 6, len(words)) + 1)
    )


def _slogan(block: lxml.etree._Element) -> bool:
    """The block's first paragraph or heading opens with a bold slogan.

    Bold text with no link, a full sentence of at least _SLOGAN_WORDS words:
    "Stop threats before they can do any harm."
    """
    for element in block.iter("p", *_HEADINGS):
        if not _length(element.text_content()):
            continue
        first = next((child for child in element if isinstance(child.tag, str)), None)
        if (
            (element.text or "").strip()
            or first is None
            or first.tag not in ("strong", "b")
            or _has_link(first)
        ):
            return False
        text = first.text_content().strip()
        return len(text.split()) >= _SLOGAN_WORDS and text.endswith(_SENTENCE_END)
    return False


def _promotion_section(blocks: list[lxml.etree._Element], url: str) -> bool:
    """The blocks after the article's last separator sell the publisher's product.

    _is_product_link is wide (any short path of the site: an advisory, a
    research page), so links alone do not tell an advert from a last section
    of the article. All of these must hold, and the section stays when any is
    missing:
    - plain blocks (_plain_block), at most _AD_TEXT characters in all;
    - it opens with a bold slogan (_slogan), not with a label;
    - it speaks to the reader (_READER_WORDS) and reports nothing
      (_REPORTING_WORDS);
    - every link goes to a product page of the site and sells: a button, a
      call to action, a commercial page, or a product the section or the
      link's text names after the publisher;
    - the section names, after the publisher, the product of one of its links
      (_names_product), or names the publisher and offers a trial ("Try it
      now", _TRIAL_VERBS).
    """
    if not blocks or not _slogan(blocks[0]):
        return False
    if not all(_plain_block(block) for block in blocks):
        return False
    text = " ".join(part for block in blocks for part in block.itertext())
    if _length(text) > _AD_TEXT:
        return False
    words = _words(text)
    if _READER_WORDS.isdisjoint(words) or not _REPORTING_WORDS.isdisjoint(words):
        return False
    publisher = "".join(_words(get_fld(url).split(".")[0]))
    named = bool(_after_name(words, publisher))
    evidence = False
    for block in blocks:
        # An <a> with no href is an anchor, not a link.
        for link in block.xpath("descendant-or-self::a[@href]"):
            href = link.get("href")
            target = urljoin(url, href.strip())
            if not _is_product_link(href, url) or not _REPORTING_WORDS.isdisjoint(
                _words(urlparse(target).path)
            ):
                return False
            label = _words(link.text_content())
            product = _names_product(words, publisher, target)
            call = _is_cta_text(link.text_content())
            if not (
                product
                or call
                or _is_button_link(link, block)
                or _is_commercial_link(href, url)
                or _after_name(label[:3], publisher)
            ):
                return False
            trial = call and bool(label) and label[0] in _TRIAL_VERBS
            evidence = evidence or product or (named and trial)
    return evidence


def _drop_promotion_section(document: lxml.etree._Element, url: str) -> int:
    """Remove the publisher's promotion section that closes the article body.

    Malwarebytes ends its posts, after the last hr of div.entry-content, with
    a slogan, a sentence naming one of its products and sometimes a button.
    _drop_trailing_promotion judges each block alone, so the slogan and the
    sentence stayed. Here the direct children of the article container after
    its last separator (the ones that end it aside) are judged together, by
    generic signals (_promotion_section), not by a list of sites, and before
    _drop_promotion_units removes the button. The section goes with its
    separators. It stays when loose text sits in it, or when the text before
    it is short (_BLOCK_TEXT) or shorter than the section: the report is
    never left empty. Returns the number of sections removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    dropped = 0
    for container in _trailing_containers(document):
        if container.getroottree().getroot() is not document:
            continue
        blocks: list[lxml.etree._Element] = []
        section: list[lxml.etree._Element] = []
        separator = None
        for child in reversed(list(container)):
            if (child.tail or "").strip():
                break
            if not isinstance(child.tag, str):
                continue
            section.append(child)
            if child.tag == "hr" and blocks:
                separator = child
                break
            if child.tag != "hr" and not _blank(child):
                blocks.insert(0, child)
        if separator is None or not _promotion_section(blocks, url):
            continue
        before = _length(container.text or "") + sum(
            _length(child.text_content())
            for child in separator.itersiblings(preceding=True)
            if isinstance(child.tag, str)
        )
        if before < max(
            _BLOCK_TEXT, sum(_length(block.text_content()) for block in blocks)
        ):
            continue
        for element in section:
            element.drop_tree()
        dropped += 1
    return dropped


# The Webflow inline-code highlight idiom: the server HTML writes a term as
# "##term##" and an inline script of the page turns every such marker of the
# rich text elements into a styled span once the page is loaded.
_HIGHLIGHT_SCRIPT = re.compile(r"/##\(\.\*\?\)##/g")
_HIGHLIGHT_MARKER = re.compile(r"##(.*?)##", re.DOTALL)
_RICH_TEXT = "[contains(concat(' ', normalize-space(@class), ' '), ' w-richtext ')]"


def _apply_highlight_markers(document: lxml.etree._Element) -> int:
    """Do what the page's highlight script does in the browser.

    Some Webflow blogs (CloudSEK) write inline code as "##crypto-js##" in
    the server HTML, and a script replaces /##(.*?)##/g in the inner HTML of
    each .w-richtext element with a highlight span. Without the script the
    report kept the raw markers. When the page carries that script, the
    same replacement is applied here on the inner HTML of each rich text
    element, as inline <code>, and the result parsed back (a marker that
    crosses a tag is repaired by the parser, its text kept whole); the
    script is removed so its own regex is never taken for a marker. A page
    without the script is left as it is: a "##" there is content.
    """
    scripts = [
        script
        for script in document.iter("script")
        if _HIGHLIGHT_SCRIPT.search(script.text or "")
        and "w-richtext" in (script.text or "")
    ]
    if not scripts:
        return 0
    for script in scripts:
        _remove_keeping_tail(script)
    replaced = 0
    for element in document.xpath("//*" + _RICH_TEXT):
        if element.xpath("ancestor::*" + _RICH_TEXT):
            continue
        inner = escape(element.text or "", quote=False) + "".join(
            lxml.html.tostring(child, encoding="unicode") for child in element
        )
        rewritten, count = _HIGHLIGHT_MARKER.subn(r"<code>\1</code>", inner)
        if not count:
            continue
        try:
            fragment = lxml.html.fragment_fromstring(rewritten, create_parent="div")
        except (lxml.etree.ParserError, ValueError):
            continue
        for child in list(element):
            element.remove(child)
        element.text = fragment.text
        element.extend(list(fragment))
        replaced += count
    return replaced


def _drop_cta_blocks(document: lxml.etree._Element) -> int:
    """Remove the blocks that name themselves a call to action.

    Adobe Edge Delivery Services pages (Recorded Future) close the article
    with a div.cta: a webinar teaser and a "Join the Monthly Briefings" link
    to a third-party registration host. The link-based passes (_cta_links)
    accept only links to a product page of the page's own site, so the box
    was kept as the article's last lines. Here the class is the signal: a
    div, section or aside whose class list holds a call-to-action token
    (_CTA_CLASSES), plain (_plain_block: short, no data tag, no indicator)
    and holding at least one link, is removed wherever it sits, whatever
    host its links point to. Returns the number of blocks removed.
    """
    dropped = 0
    for element in list(document.iter(*_UNIT_TAGS)):
        if element.getroottree().getroot() is not document or element is document:
            continue
        tokens = {name.lower() for name in (element.get("class") or "").split()}
        if not tokens & _CTA_CLASSES:
            continue
        if not _has_link(element) or not _plain_block(element):
            continue
        element.drop_tree()
        dropped += 1
    return dropped


# Words after "About" that make a heading part of the article ("About the
# vulnerability"), not a closing presentation of the publisher.
_ABOUT_DETERMINERS = frozenset(
    {"the", "this", "these", "that", "those", "a", "an", "its", "their"}
)


def _about_heading(element: lxml.etree._Element) -> bool:
    """A heading presenting a team or company: "About Insikt Group".

    "About" followed by a capitalised name, not by a determiner ("About the
    vulnerability", "About This Campaign" are sections of the article).
    """
    if element.tag not in _HEADINGS or element.tag == "h1":
        return False
    words = element.text_content().split()
    if len(words) < 2 or words[0].lower() != "about":
        return False
    subject = words[1].strip("\"'\u201c\u2018")
    return subject[:1].isupper() and subject.lower() not in _ABOUT_DETERMINERS


def _boilerplate_paragraph(element: lxml.etree._Element) -> bool:
    """A paragraph with no link, data tag or indicator."""
    if element.tag != "p" or _has_link(element):
        return False
    if any(
        isinstance(child.tag, str) and child.tag in _DATA_TAGS
        for child in element.iter()
    ):
        return False
    return not _has_indicator(element.text_content())


def _emphasised_line(element: lxml.etree._Element) -> bool:
    """A short paragraph set wholly in italics, with no link (a disclaimer)."""
    if not _boilerplate_paragraph(element):
        return False
    text = _length(element.text_content())
    if not text or text > _LEAD_IN_TEXT:
        return False
    italic = " ".join(
        node.text_content()
        for node in element.iter("em", "i")
        if not any(ancestor.tag in ("em", "i") for ancestor in node.iterancestors())
    )
    return _length(italic) == text


def _following(
    element: lxml.etree._Element, container: lxml.etree._Element
) -> list | None:
    """Everything after element up to the end of container, in page order.

    The following siblings of element and of each of its ancestors below
    container. None when loose text sits between them.
    """
    nodes = []
    node = element
    while node is not container:
        if (node.tail or "").strip():
            return None
        for sibling in node.itersiblings():
            if isinstance(sibling.tag, str):
                nodes.append(sibling)
            if (sibling.tail or "").strip():
                return None
        node = node.getparent()
        if node is None:
            return None
    return nodes


def _drop_trailing_about(document: lxml.etree._Element) -> int:
    """Remove the closing "About <team or company>" boilerplate.

    Research blogs end each post with a presentation of the team that wrote
    it ("About Insikt Group", a short italic paragraph), sometimes after a
    one-line disclaimer ("... adheres to responsible disclosure
    procedures"): trafilatura kept it as the article's last section. The
    last heading of the article container (_trailing_containers) goes, with
    the paragraphs after it, when it presents a team or company
    (_about_heading) and nothing but paragraphs with no link, data tag or
    indicator follows it, at most _AD_TEXT characters in all; a short
    italic line right before it goes with it. A section of the article
    titled "About ..." with a link, a table, a list or an indicator stays.
    Returns the number of sections removed.
    """
    dropped = 0
    for container in _trailing_containers(document):
        if container.getroottree().getroot() is not document:
            continue
        headings = list(container.iter(*_HEADINGS))
        if not headings or not _about_heading(headings[-1]):
            continue
        heading = headings[-1]
        following = _following(heading, container)
        if following is None:
            continue
        paragraphs = []
        for node in following:
            if node.tag == "hr" or _blank(node):
                continue
            if not _boilerplate_paragraph(node):
                break
            paragraphs.append(node)
        else:
            text = sum(_length(node.text_content()) for node in paragraphs)
            if not paragraphs or text > _AD_TEXT:
                continue
            previous = heading.getprevious()
            if previous is not None and _emphasised_line(previous):
                paragraphs.append(previous)
            for node in (heading, *paragraphs):
                node.drop_tree()
            dropped += 1
    return dropped


# A post card holds at most this many characters of paragraph text (an
# excerpt) and of text in all (title, author, date and excerpt).
_CARD_EXCERPT = 300
_CARD_TEXT = 600
_CARD_TAGS = frozenset({"article", "li"})
# What may be left of a card list's container once its cards are gone (its
# "Continue reading" heading, a "View all" link): removed with them.
_CARD_LEFTOVER = 80


def _main_article(document: lxml.etree._Element) -> lxml.etree._Element | None:
    """The deepest element holding most of the page's paragraph text."""
    total = _paragraph_length(document)
    if total < _BLOCK_TEXT:
        return None
    node = document
    while True:
        children = [child for child in node if isinstance(child.tag, str)]
        best = max(children, key=_paragraph_length, default=None)
        # A paragraph is never the article: its container is.
        if best is None or best.tag == "p" or _paragraph_length(best) < 0.5 * total:
            return node
        node = best


def _post_card(element: lxml.etree._Element, url: str) -> bool:
    """A card of a post list: a short teaser of another page of the site.

    Every link goes to another page of the same site (the post, its author),
    one at least; a title (a heading or the link text) with a heading, an
    excerpt or a date beside it, so a bare menu item is not a card; at most
    a short excerpt; no table, code or form.
    """
    if not isinstance(element.tag, str) or element.tag not in _CARD_TAGS:
        return False
    if _length(element.text_content()) > _CARD_TEXT:
        return False
    if _paragraph_length(element) > _CARD_EXCERPT:
        return False
    if any(True for _ in element.iter("table", "pre", "code", "form")):
        return False
    links = [link for link in element.iter("a") if (link.get("href") or "").strip()]
    if not links:
        return False
    page = urldefrag(url)[0].rstrip("/")
    for link in links:
        target = urldefrag(urljoin(url, link.get("href").strip()))[0]
        if not _same_site(target, url) or target.rstrip("/") == page:
            return False
    # More than a bare link (a menu item): a title heading, an excerpt or a
    # date, and a title.
    teaser = any(True for _ in element.iter("h2", "h3", "h4", "h5", "h6"))
    if not teaser and not any(True for _ in element.iter("p", "time")):
        return False
    return teaser or any(_length(link.text_content()) for link in links)


def _drop_post_cards(document: lxml.etree._Element, url: str) -> int:
    """Remove the lists of post cards that sit outside the main article.

    Blogs close a post with a "Continue reading" or "Related posts" section:
    one card per other post, its title, author, date and a one-line excerpt.
    trafilatura (favor_recall) kept each excerpt as a last paragraph of the
    article. A run of two or more sibling cards (_post_card), none of them
    inside the main article (_main_article), is removed, with what is left
    of its container (the section heading). Told by generic signals, never
    by a list of sites; nothing inside the main article is a candidate, so a
    "read also" link in the body stays. Returns the number of cards removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    main = _main_article(document)
    if main is None:
        return 0
    protected = {main, *main.iterancestors()}
    dropped = 0
    inside = set(main.iter())
    for parent in list(document.iter()):
        if not isinstance(parent.tag, str) or parent in inside:
            continue
        if parent.getroottree().getroot() is not document:
            continue  # dropped with an earlier list
        run = [
            child
            for child in parent
            if child not in protected and _post_card(child, url)
        ]
        if len(run) < 2:
            continue
        for card in run:
            card.drop_tree()
        dropped += len(run)
        container = parent
        while (
            container is not None
            and container not in protected
            and container.getparent() is not None
            and _length(container.text_content()) <= _CARD_LEFTOVER
            and not any(True for _ in container.iter("img", "picture", "table", "pre"))
        ):
            above = container.getparent()
            container.drop_tree()
            container = above
    return dropped


# React streaming server rendering (Next.js app router): the content comes
# as hidden <div id="S:x"> segments after the layout, in arrival order, and
# inline scripts put each one in place: $RS("S:x", "P:x") replaces the
# placeholder <template id="P:x">, $RC("B:x", "S:x") the fallback of the
# Suspense boundary that starts at <template id="B:x">.
_STREAMED_CALL = re.compile(
    r"\$R([SC])\(\s*[\"']([^\"']+)[\"']\s*,\s*[\"']([^\"']+)[\"']\s*\)"
)
_STREAMED_ID = re.compile(r"^[SPB]:[0-9a-z]+$")
# In table context React streams a segment as the row group or row itself,
# wrapped in a hidden table: <table hidden><tbody id="S:x">, <tr id="S:x">.
_STREAMED_SEGMENTS = (
    "//div[@hidden][starts-with(@id, 'S:')]"
    " | //table[@hidden]/*[self::tbody or self::tr or self::thead or self::tfoot"
    " or self::colgroup or self::caption][starts-with(@id, 'S:')]"
)


def _streamed_pairs(
    document: lxml.etree._Element,
) -> list[tuple[str, str]]:
    """The (segment id, placeholder id) pairs of a streamed page, in the
    order the browser applies them: the $RS / $RC calls of its inline
    scripts first, then, for a placeholder no call names (scripts removed),
    the segment with the same suffix."""
    pairs: list[tuple[str, str]] = []
    for script in document.iter("script"):
        for kind, first, second in _STREAMED_CALL.findall(script.text or ""):
            pair = (first, second) if kind == "S" else (second, first)
            if pair not in pairs:
                pairs.append(pair)
    named = {placeholder for _, placeholder in pairs}
    for template in document.iter("template"):
        placeholder = template.get("id") or ""
        if placeholder[:2] in ("P:", "B:") and placeholder not in named:
            pairs.append(("S:" + placeholder[2:], placeholder))
    return pairs


def _boundary_fallback(template: lxml.etree._Element) -> list:
    """The fallback content after a Suspense boundary's <template id="B:x">,
    up to the comment that closes the boundary (<!--/$-->)."""
    fallback = []
    depth = 0
    sibling = template.getnext()
    while sibling is not None:
        if sibling.tag is lxml.etree.Comment:
            data = (sibling.text or "").strip()
            if data == "/$":
                if depth == 0:
                    fallback.append(sibling)
                    return fallback
                depth -= 1
            elif data.startswith("$"):
                depth += 1
        fallback.append(sibling)
        sibling = sibling.getnext()
    # No closing comment: the fallback is not delimited, keep it.
    return []


def _remove_keeping_tail(element: lxml.etree._Element) -> None:
    """Remove an element, its tail text kept in place."""
    parent = element.getparent()
    tail = element.tail or ""
    previous = element.getprevious()
    if tail:
        if previous is not None:
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail
    parent.remove(element)


def _put_segment(
    placeholder: lxml.etree._Element, segment: lxml.etree._Element
) -> None:
    """Replace the placeholder with the segment's content, as $RS does."""
    parent = placeholder.getparent()
    position = parent.index(placeholder)
    previous = placeholder.getprevious()
    if segment.text:
        if previous is not None:
            previous.tail = (previous.tail or "") + segment.text
        else:
            parent.text = (parent.text or "") + segment.text
    children = list(segment)
    tail = placeholder.tail
    parent.remove(placeholder)
    for offset, child in enumerate(children):
        parent.insert(position + offset, child)
    if tail:
        if children:
            children[-1].tail = (children[-1].tail or "") + tail
        elif previous is not None:
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail
    _remove_segment(segment)


def _remove_segment(segment: lxml.etree._Element) -> None:
    """Remove a segment, and the hidden table that wrapped a table segment
    once nothing is left in it."""
    wrapper = segment.getparent()
    _remove_keeping_tail(segment)
    if (
        wrapper.tag == "table"
        and wrapper.get("hidden") is not None
        and len(wrapper) == 0
        and not (wrapper.text or "").strip()
        and wrapper.getparent() is not None
    ):
        _remove_keeping_tail(wrapper)


def _reassemble_streamed_segments(document: lxml.etree._Element) -> int:
    """Put the hidden segments of a React-streamed page in place.

    Parsed without its scripts, such a page is the layout with empty
    placeholders, then every piece of content (the article, the footer
    promotion, each icon's label, the related-post cards) as a flat hidden
    <div id="S:x">, in arrival order: nothing tells the article from the
    chrome. Each segment replaces its placeholder (<template id="P:x">) or
    the fallback of its boundary (<template id="B:x"> up to <!--/$-->), as
    the browser's $RS / $RC calls do; in table context the segment is the
    row group or row in a hidden table (<table hidden><tbody id="S:x">), its
    rows or cells go in place and the emptied table goes. A segment no
    placeholder takes is not rendered and is dropped. A page with segments
    but no placeholder (the server resolved them) is left as it is. Returns
    the number of segments put in place or dropped.
    """
    segments = {
        element.get("id"): element
        for element in document.xpath(_STREAMED_SEGMENTS)
        if _STREAMED_ID.match(element.get("id") or "")
    }
    templates = {
        element.get("id"): element
        for element in document.iter("template")
        if _STREAMED_ID.match(element.get("id") or "")
    }
    if not segments or not templates:
        return 0
    moved = 0
    pending = _streamed_pairs(document)
    progress = True
    while pending and progress:
        progress = False
        for pair in list(pending):
            segment_id, placeholder_id = pair
            segment = segments.get(segment_id)
            placeholder = templates.get(placeholder_id)
            if segment is None or placeholder is None:
                pending.remove(pair)
                continue
            if segment.getparent() is None or placeholder.getparent() is None:
                pending.remove(pair)
                continue
            # A placeholder still inside a segment that is not in place yet
            # waits for it, as in the browser.
            if any(
                segments.get(ancestor.get("id")) is ancestor
                for ancestor in placeholder.iterancestors()
            ):
                continue
            if placeholder_id.startswith("B:"):
                fallback = _boundary_fallback(placeholder)
                if fallback:
                    # The fallback (a spinner, a skeleton) goes, its text
                    # included; what follows the boundary stays.
                    placeholder.tail = None
                    for node in fallback[:-1]:
                        node.tail = None
                        node.getparent().remove(node)
                    _remove_keeping_tail(fallback[-1])
            _put_segment(placeholder, segment)
            del segments[segment_id]
            pending.remove(pair)
            moved += 1
            progress = True
    for segment in segments.values():
        if segment.getparent() is not None:
            _remove_segment(segment)
            moved += 1
    return moved


# Classes a page hides a block with until a script or a breakpoint shows it
# (Webflow's hide combo class and its conditional visibility, Bootstrap,
# Tailwind).
_HIDDEN_CLASSES = frozenset({"hide", "hidden", "w-condition-invisible"})
# A responsive display class shows a block the base class hides
# (Tailwind's "hidden md:block").
_SHOWN_AT_BREAKPOINT = re.compile(
    r"^[a-z0-9-]+:(?:block|flex|grid|inline|inline-block|inline-flex|table|contents)$"
)
_HIDDEN_STYLE = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)\s*(?:!important\s*)?(?:;|$)",
    re.IGNORECASE,
)


def _is_hidden(element: lxml.etree._Element) -> bool:
    """The page hides the element: a hidden attribute, aria-hidden="true",
    an inline display:none or visibility:hidden, or a hide class."""
    if element.get("hidden") is not None:
        return True
    if (element.get("aria-hidden") or "").strip().lower() == "true":
        return True
    if _HIDDEN_STYLE.search(element.get("style") or ""):
        return True
    classes = (element.get("class") or "").split()
    return any(name.lower() in _HIDDEN_CLASSES for name in classes) and not any(
        _SHOWN_AT_BREAKPOINT.match(name.lower()) for name in classes
    )


def _streamed(element: lxml.etree._Element) -> bool:
    """A segment of a React-streamed page, or the hidden table holding one:
    _reassemble_streamed_segments owns them."""
    if _STREAMED_ID.match(element.get("id") or ""):
        return True
    return element.tag == "table" and any(
        _STREAMED_ID.match(child.get("id") or "")
        for child in element
        if isinstance(child.tag, str)
    )


def _drop_hidden_blocks(document: lxml.etree._Element) -> int:
    """Remove the blocks the page does not show.

    Every Darktrace blog page carries the full text of the newest post in a
    "Continue reading" block the page hides (div.contiuned-blog-post-wrap
    .hide): it held more paragraph text than the article, so _main_article
    took it for the article and the report got another post's body. A block
    with a hidden attribute, aria-hidden="true", an inline display:none or
    visibility:hidden, or a hide class (hide, hidden, w-condition-invisible;
    not when a responsive class shows it, "hidden md:block") is removed
    before the main content is chosen. The streamed segments of a React page
    (_streamed) are left to _reassemble_streamed_segments, and a block
    holding the page's <h1> is kept: a page hidden until a script reveals it
    is still the article. Returns the number of blocks removed.
    """
    dropped = 0
    for element in list(document.iter()):
        if not isinstance(element.tag, str) or element.tag in ("html", "body"):
            continue
        if element.getparent() is None or not _attached(element, document):
            continue
        if not _is_hidden(element) or _streamed(element):
            continue
        if any(True for _ in element.iter("h1")):
            continue
        _remove_keeping_tail(element)
        dropped += 1
    return dropped


def _attached(element: lxml.etree._Element, document: lxml.etree._Element) -> bool:
    """The element is still in the document: lxml keeps a removed element on
    its document, so getroottree() does not tell."""
    if element is document:
        return True
    root = element
    for root in element.iterancestors():
        pass
    return root is document


# Classes of text only screen readers get (Bootstrap, WordPress, Tailwind).
_SCREEN_READER_CLASSES = frozenset(
    {"visually-hidden", "sr-only", "screen-reader-text", "screen-reader-only"}
)


def _drop_screen_reader_text(document: lxml.etree._Element) -> int:
    """Remove the text a page shows to screen readers only.

    An icon link's label ("LinkedIn", "ReversingLabs: Home", "Menu") sits
    in a span the page hides with a visually-hidden or sr-only class:
    trafilatura kept each as a bare paragraph of the article. A link left
    with no text and no media once its label is gone goes with it. Returns
    the number of elements removed.
    """
    dropped = 0
    for element in list(document.iter()):
        if not isinstance(element.tag, str) or element.getparent() is None:
            continue
        if element.getroottree().getroot() is not document:
            continue
        classes = {name.lower() for name in (element.get("class") or "").split()}
        if not classes & _SCREEN_READER_CLASSES:
            continue
        parent = element.getparent()
        element.drop_tree()
        dropped += 1
        if (
            parent.tag == "a"
            and parent.getparent() is not None
            and not _length(parent.text_content())
            and not any(True for _ in parent.iter("img", "picture", "svg", "video"))
        ):
            parent.drop_tree()
    return dropped


# trafilatura discards any div, section, p, span or list whose id holds one
# of these tokens anywhere (OVERALL_DISCARD_XPATH, COMMENTS_XPATH): a
# section anchor built from its heading ("case-4--fake-us-social-security-
# portal") was lost with the whole section.
_DISCARD_ID = re.compile(
    r"^shar|social|viral|newsletter|syndication|tags|sidebar|banner"
    r"|bread-?crumb|button|author|^(?:jp-|dpsp-content)|bmdh|footer|Footer"
    r"|share|Share|nav|Nav|menu|related|message-container|premium|^ad-"
    r"|cookie|hidden|reader-comments|akismet|^comment[s-]"
)
_DISCARDED_BY_ID = ("div", "section", "p", "span", "ul", "ol", "dl")
# A heading-derived anchor id and its heading agree on this many characters
# at least ("intro" against "introduction" is not enough).
_ANCHOR_SLUG = 8


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _heading_anchor(element: lxml.etree._Element) -> bool:
    """The element's id is the slug of the first heading it holds."""
    anchor = _slug(element.get("id") or "")
    if len(anchor) < _ANCHOR_SLUG:
        return False
    for heading in element.iter(*_HEADINGS):
        title = _slug(heading.text_content())
        if len(title) < _ANCHOR_SLUG:
            return False
        return anchor == title or anchor.startswith(title) or title.startswith(anchor)
    return False


def _neutralise_anchor_ids(document: lxml.etree._Element) -> int:
    """Drop a section's heading-derived id that trafilatura takes for chrome.

    trafilatura discards a block whose id holds a token such as "social",
    "author", "banner", "footer" or "tags" anywhere, so a section anchored
    by its heading (<div id="case-4--fake-us-social-security-portal"> over
    "<h2>Case 4: Fake US Social Security portal</h2>") was dropped whole,
    indicators included. The id is removed only when it is the slug of the
    first heading the block holds: a real share bar, sidebar or author box
    (id="social-share", "author-box") keeps its id and is still discarded.
    The ids are dropped after the extraction anyway
    (_drop_layout_attributes). Returns the number of ids removed.
    """
    removed = 0
    for element in document.iter(*_DISCARDED_BY_ID):
        anchor = element.get("id")
        if anchor and _DISCARD_ID.search(anchor) and _heading_anchor(element):
            del element.attrib["id"]
            removed += 1
    return removed


# A utility-CSS variant class (Tailwind "prose-figcaption:text-gray-dark",
# "md:prose-lg"): a state or media prefix, a colon, a style. It never names
# what the element is, but its words are matched by trafilatura's discard
# rules like any class ("caption", "footer", "share" anywhere in @class).
_VARIANT_CLASS = re.compile(r"^[^:\s]+:\S+$")
# The empty layout elements a heading may hold before its text; the
# in-page anchor <a id> beside them goes with them.
_HEADING_FILLERS = ("div", "span")


def _drop_variant_classes(document: lxml.etree._Element) -> int:
    """Drop the utility-CSS variant classes of every element.

    A Tailwind "prose" article body styles its captions, code and quotes
    from the container (class="prose prose-figcaption:text-gray-dark ..."):
    trafilatura reads "caption" in the class and discards the whole body as
    a caption, so its main extractor kept only the post's subtitle and the
    readability fallback took over (Wiz blog). A variant class is a style,
    never a name, so dropping it changes nothing for a page that has none.
    The classes are dropped after the extraction anyway
    (_drop_layout_attributes). Returns the number of elements changed.
    """
    changed = 0
    for element in document.iter():
        if not isinstance(element.tag, str) or ":" not in (element.get("class") or ""):
            continue
        classes = element.get("class").split()
        kept = [name for name in classes if not _VARIANT_CLASS.match(name)]
        if len(kept) != len(classes):
            element.set("class", " ".join(kept))
            changed += 1
    return changed


def _clean_heading_fillers(document: lxml.etree._Element) -> int:
    """Remove the empty elements a heading holds before or around its text.

    <h1><div class=""></div><a id="summary-44"></a>Summary</h1>: the
    readability fallback rewrites the empty <div> as a block <p> inside the
    heading, and the heading was then flattened to bare text between
    paragraphs. An empty <div> or <span> (no text, no child) inside a
    heading carries nothing: it is removed, its tail kept, with the empty
    in-page anchors (<a> without text, child or href) of the same heading,
    so the heading holds only its inline text. A heading with an anchor
    alone is left as it is: both extractors keep it, and _drop_page_anchors
    unwraps the anchor after the extraction. Returns the number removed.
    """

    def empty(element: lxml.etree._Element) -> bool:
        return len(element) == 0 and not (element.text or "").strip()

    removed = 0
    for heading in document.iter(*_HEADINGS):
        children = list(heading)
        if not any(c.tag in _HEADING_FILLERS and empty(c) for c in children):
            continue
        for element in children:
            if not empty(element):
                continue
            if element.tag in _HEADING_FILLERS or (
                element.tag == "a" and element.get("href") is None
            ):
                _remove_keeping_tail(element)
                removed += 1
    return removed


# A link to one of the site's tag pages (/blog/tag/research, /tags/apt).
_TAG_PATH = re.compile(r"/(?:tag|tags)/[^/]+/?$")
# The label a tag list may carry beside its links ("Tags", "Tags:").
_TAG_LABEL = re.compile(r"^(?:tags?|topics?)\s*:?$", re.IGNORECASE)


def _tag_list_label(element: lxml.etree._Element) -> str | None:
    """The label of an element that holds only tag links and a label.

    "" when it holds tag links alone, None when it holds anything else.
    """
    links = list(element.iter("a"))
    if not links or not all(
        _TAG_PATH.search(urlparse(link.get("href") or "").path) for link in links
    ):
        return None
    rest = element.text_content()
    for link in links:
        rest = rest.replace(link.text_content(), " ", 1)
    rest = rest.strip()
    if rest and not _TAG_LABEL.match(rest):
        return None
    return rest


def _drop_tag_lists(document: lxml.etree._Element) -> int:
    """Remove the post's list of tags ("Tags #Research") at the article end.

    The tags block of a blog post (a "Tags" label and links to the site's
    tag pages) sits inside the <article>: trafilatura dropped the label and
    kept the links as the report's last paragraph ("#Research"). The
    largest element that holds only tag links and a label is removed when
    it carries the label or is a list of them: a tag link inside the
    article's own text or table ("Vulnerabilities discussed: CVE-...")
    is content and stays. Returns the number of tag lists removed.
    """
    removed = 0
    for link in list(document.iter("a")):
        # A link of a tag list removed with an earlier link is gone already.
        if document not in link.iterancestors() or _tag_list_label(link) is None:
            continue
        block, label = link, ""
        for ancestor in link.iterancestors():
            if ancestor.tag in ("body", "html", "article", "main"):
                break
            found = _tag_list_label(ancestor)
            if found is None:
                break
            block, label = ancestor, found
        if not label and block.tag not in ("ul", "ol"):
            continue
        _remove_keeping_tail(block)
        removed += 1
    return removed


def _unwrap_list_paragraphs(document: lxml.etree._Element) -> int:
    """Unwrap the single <p> that is the whole content of a list item.

    <ul><li><p>prose <a href>link</a>.</p></li>...</ul>: the readability
    fallback's conditional cleaning drops such a list whole (a paragraph
    and a link in every item), prose and links included. <li><p>x</p></li>
    becomes <li>x</li>, which both extractors keep. An item that holds
    anything else next to its paragraph is left alone. Returns the number
    of paragraphs unwrapped.
    """
    unwrapped = 0
    for item in list(document.iter("li")):
        if (
            len(item) == 1
            and item[0].tag == "p"
            and not (item.text or "").strip()
            and not (item[0].tail or "").strip()
        ):
            item[0].drop_tag()
            unwrapped += 1
    return unwrapped


# Cloudflare's email obfuscation rewrites every "x@y" string of a page (an
# address, an npm or PyPI "name@version") as a placeholder whose real text
# is in a hex attribute or a link fragment that only a script decodes.
_CF_EMAIL_PATH = "/cdn-cgi/l/email-protection"
_CF_PLACEHOLDER = "[email protected]"


def _cf_decode(encoded: str) -> str | None:
    """Decode a Cloudflare email-protection hex string, None when malformed.

    The first byte is the key; each following byte XOR the key is one byte
    of the UTF-8 text.
    """
    encoded = encoded.strip()
    if len(encoded) < 4 or len(encoded) % 2:
        return None
    try:
        data = bytes.fromhex(encoded)
        text = bytes(byte ^ data[0] for byte in data[1:]).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if text.isprintable() and text.strip() else None


def _replace_with_text(element: lxml.etree._Element, text: str) -> None:
    """Put text in place of the element, its tail kept."""
    parent = element.getparent()
    text += element.tail or ""
    previous = element.getprevious()
    if previous is not None:
        previous.tail = (previous.tail or "") + text
    else:
        parent.text = (parent.text or "") + text
    parent.remove(element)


def _decode_cloudflare_emails(document: lxml.etree._Element) -> int:
    """Restore the "x@y" strings Cloudflare's email obfuscation hid.

    trafilatura keeps an element's text, not its data-* attributes, so the
    placeholder "[email protected]" was stored instead of "axios@1.14.1".
    - An element carrying data-cfemail (span.__cf_email__, or the older
      a.__cf_email__) becomes its decoded text.
    - A link to /cdn-cgi/l/email-protection is unwrapped: its text stays
      (already decoded by the step above), or the decoded #HEX fragment
      when the link holds only the placeholder.
    A malformed hex value leaves the element as it is. Returns the number of
    elements changed.
    """
    changed = 0
    for element in document.xpath("//*[@data-cfemail]"):
        if element.getparent() is None:
            continue
        text = _cf_decode(element.get("data-cfemail") or "")
        if text is not None:
            _replace_with_text(element, text)
            changed += 1
    for link in document.xpath("//a[@href]"):
        href = link.get("href") or ""
        if _CF_EMAIL_PATH not in href or link.getparent() is None:
            continue
        label = " ".join(link.text_content().replace("\xa0", " ").split())
        text = _cf_decode(href.partition("#")[2])
        if text is not None and label in ("", _CF_PLACEHOLDER):
            _replace_with_text(link, text)
        elif label == _CF_PLACEHOLDER:
            continue
        else:
            link.drop_tag()
        changed += 1
    return changed


# trafilatura discards any block whose class mentions "expand" (its
# _MISC_CLASS_TOKENS): an accordion that folds the article's own content
# (the per-CVE boxes of a CISA ICS advisory) was lost with its controls.
_EXPAND_TOKEN = "expand"
_CONTENT_TAGS = frozenset(
    {"p", "table", "ul", "ol", "dl", "pre", "blockquote"} | set(_HEADINGS)
)
_TITLE_TOKENS = ("title", "head")
# A toggle control ("Read More", "Expand All +") holds at most this many
# characters, all of them inside its links or buttons.
_CONTROL_TEXT = 40


def _expandable(element: lxml.etree._Element) -> bool:
    return isinstance(element.tag, str) and any(
        _EXPAND_TOKEN in name.lower() for name in (element.get("class") or "").split()
    )


def _is_toggle(element: lxml.etree._Element) -> bool:
    """A block holding only an in-page link or a button with a short label."""
    text = _length(element.text_content())
    if not text or text > _CONTROL_TEXT:
        return False
    if any(True for _ in element.iter(*_CONTENT_TAGS, "img", "picture", "svg")):
        return False
    controls = [
        node
        for node in element.iter("a", "button")
        if node.tag == "button" or (node.get("href") or "#").strip().startswith("#")
    ]
    if element.tag in ("a", "button") and element in controls:
        return True
    return (
        bool(controls)
        and sum(_length(node.text_content()) for node in controls) == text
        and not any(True for node in element.iter("a") if node not in controls)
    )


def _holds_content(element: lxml.etree._Element) -> bool:
    if any(True for _ in element.iter(*_CONTENT_TAGS)):
        return True
    return bool(_length(element.text_content())) and not _is_toggle(element)


def _heading_level(box: lxml.etree._Element, boxes: set) -> int:
    """One level below the last heading before the box, outside any box."""
    for heading in reversed(
        box.xpath("preceding::*[" + " or ".join(f"self::{h}" for h in _HEADINGS) + "]")
    ):
        if not any(ancestor in boxes for ancestor in heading.iterancestors()):
            return min(6, int(heading.tag[1]) + 1)
    return 3


def _drop_repeated_runs(box: lxml.etree._Element) -> int:
    """Drop a run between <hr>s that repeats an earlier run of the same box.

    The per-CVE product lists of a CISA advisory are cumulative: each one
    repeats the rows (a product heading, its status and remediations) of
    the CVEs before it. Only runs that open with a heading count.
    """
    seen: set = set()
    dropped = 0
    for container in [box, *box.iterdescendants()]:
        if not isinstance(container.tag, str):
            continue
        children = [child for child in container if isinstance(child.tag, str)]
        if sum(child.tag == "hr" for child in children) < 2:
            continue
        runs: list[list] = [[]]
        for child in children:
            if child.tag == "hr":
                runs.append([child])
            else:
                runs[-1].append(child)
        for run in runs:
            content = [child for child in run if child.tag != "hr"]
            if not content or content[0].tag not in _HEADINGS:
                continue
            key = tuple(
                (child.tag, " ".join(child.text_content().split())) for child in content
            )
            if key not in seen:
                seen.add(key)
                continue
            for child in run:
                _remove_keeping_tail(child)
            dropped += 1
    return dropped


def _open_expandable_blocks(document: lxml.etree._Element) -> int:
    """Unfold the accordion boxes that hold the article's own content.

    trafilatura discards every block whose class mentions "expand" as page
    chrome. A CISA ICS advisory lays out each CVE as such a box (a title,
    a one-line summary, a "Read More" link and the products, remediations,
    CWE and CVSS table): the whole Vulnerabilities section was lost. For
    each box that holds content: its toggle controls ("Read More", an
    "Expand All" bar beside it) are removed, a bare-text title becomes a
    heading and a bare-text body a paragraph, a product run that repeats
    one already in the box is dropped, and the "expand" class names are
    dropped from the box so trafilatura keeps it. An empty control (a code
    viewer's "Expand Code" button) is left as it was. Returns the number of
    boxes unfolded.
    """
    marked = [element for element in document.iter() if _expandable(element)]
    boxes = [
        element
        for element in marked
        if _holds_content(element)
        and not any(_expandable(ancestor) for ancestor in element.iterancestors())
    ]
    if not boxes:
        return 0
    marked_set = set(marked)
    levels = {box: _heading_level(box, marked_set) for box in boxes}
    for box in boxes:
        parent = box.getparent()
        for sibling in (box.getprevious(), box.getnext()):
            if (
                sibling is not None
                and sibling.getparent() is parent
                and isinstance(sibling.tag, str)
                and not _expandable(sibling)
                and _is_toggle(sibling)
            ):
                _remove_keeping_tail(sibling)
        for element in list(box.iterdescendants()):
            if not isinstance(element.tag, str) or element.getparent() is None:
                continue
            if _is_toggle(element) and (
                _expandable(element)
                or any(_expandable(node) for node in element.iter())
            ):
                _remove_keeping_tail(element)
                continue
            if (
                _expandable(element)
                and element.tag in ("div", "span")
                and len(element) == 0
                and _length(element.text or "")
            ):
                classes = (element.get("class") or "").lower()
                if any(token in classes for token in _TITLE_TOKENS):
                    element.tag = f"h{levels[box]}"
                else:
                    element.tag = "p"
        _drop_repeated_runs(box)
        for element in box.iter():
            if not _expandable(element):
                continue
            kept = [
                name
                for name in element.get("class").split()
                if _EXPAND_TOKEN not in name.lower()
            ]
            if kept:
                element.set("class", " ".join(kept))
            else:
                del element.attrib["class"]
    return len(boxes)


_PROMOTION_TAGS = _UNIT_TAGS | {"article"}
# Blocks a link may wrap to make a whole banner clickable.
_WRAPPED_TAGS = _PROMOTION_TAGS | {"p", "span", "strong"} | set(_HEADINGS)
# The button text of a clickable banner, beside the calls to action.
_WRAPPED_CTA = re.compile(
    r"(?:read|learn|find out|see) more|apply(?: now| today)?|register(?: now)?",
    re.IGNORECASE,
)


def _wrapped_cta_text(text: str) -> bool:
    text = re.sub(r"\s+", " ", text).strip(" " + "".join(_CTA_ARROWS))
    return _is_cta_text(text) or bool(_WRAPPED_CTA.fullmatch(text))


def _wrapped_banner(link: lxml.etree._Element, url: str) -> bool:
    """The link wraps a whole clickable banner: a block with a button of its own.

    The link goes to a page of the site, wraps at least one block element,
    holds no other link, is plain (_plain_block) and holds a button (an
    element with a button class, _BUTTON_CLASS) or a short call-to-action
    text (_is_cta_text, or "Read more", "Apply now").
    """
    href = (link.get("href") or "").strip()
    if link.tag != "a" or not href or href.startswith("#"):
        return False
    if not _same_site(urljoin(url, href), url):
        return False
    descendants = [node for node in link.iterdescendants() if isinstance(node.tag, str)]
    if any(node.tag == "a" for node in descendants):
        return False
    if not any(node.tag in _PROMOTION_TAGS for node in descendants):
        return False
    if not _plain_block(link):
        return False
    return any(
        any(_BUTTON_CLASS.match(name) for name in (node.get("class") or "").split())
        or (node.tag in _WRAPPED_TAGS and _wrapped_cta_text(node.text_content()))
        for node in descendants
    )


def _banner_slot(link: lxml.etree._Element) -> lxml.etree._Element:
    """The link, or the wrappers that hold it alone (a slide of a slider)."""
    slot = link
    while True:
        parent = slot.getparent()
        if parent is None or parent.getparent() is None:
            return slot
        children = [child for child in parent if isinstance(child.tag, str)]
        if children != [slot] or _length(parent.text or ""):
            return slot
        slot = parent


def _wrapped_promotion(link: lxml.etree._Element, url: str) -> bool:
    """The link wraps a whole promotion block of the publisher.

    <a href=/launchpad><article>pitch <div class=btn-text>Read more</div>
    </article></a>: the link to a product page of the site (_is_product_link)
    is the block's container, so _cta_links, which reads the links inside a
    block, never sees it. The link wraps at least one block element, holds
    no other link, is plain (_plain_block) and holds a button (an element
    with a button class, _BUTTON_CLASS) or a short call-to-action text
    (_is_cta_text, or "Read more", "Apply now") of its own.
    """
    if link.tag != "a" or not _is_product_link(link.get("href") or "", url):
        return False
    return _wrapped_banner(link, url)


def _banner_run(link: lxml.etree._Element, url: str) -> list:
    """The slots of the promotion banner and of its sibling banners.

    A slider of announcements holds one clickable banner per slide; a slide
    may link a post of the blog ("We raised our Series B") rather than a
    product page. Once one banner is a promotion (_wrapped_promotion), the
    sibling slots holding a banner of the same shape (a link with the same
    class wrapping a banner, _wrapped_banner) go with it, so the slider
    leaves no slide behind. A banner alone, with no promotion beside it,
    is kept.
    """
    slot = _banner_slot(link)
    parent = slot.getparent()
    if parent is None:
        return [slot]
    shape = (link.get("class") or "").split()
    run = []
    for sibling in parent:
        if sibling is slot:
            run.append(slot)
            continue
        if not isinstance(sibling.tag, str):
            continue
        links = [sibling] if sibling.tag == "a" else list(sibling.iter("a"))
        if (
            len(links) == 1
            and (links[0].get("class") or "").split() == shape
            and _banner_slot(links[0]) is sibling
            and _wrapped_banner(links[0], url)
        ):
            run.append(sibling)
    return run


def _drop_outer_promotions(document: lxml.etree._Element, url: str) -> int:
    """Remove the publisher's promotion cards that sit outside the article.

    A footer card with a heading, a one-line pitch and a "Get Free Trial"
    button to the publisher's own trial page: trafilatura kept it as the
    first lines of the report on a page with no article container. A div,
    section, aside or article outside the main article (_main_article),
    plain (_plain_block), whose links are all calls to action to a product
    page of the site (_cta_links), is removed. So is a link that wraps a
    whole promotion block (_wrapped_promotion: a site announcement bar,
    with the sibling banners of its slider, _banner_run). Nothing inside
    the main article
    is a candidate: the in-body rules (_drop_promotion_units,
    _drop_trailing_promotion) stay the stricter ones there. Returns the
    number of blocks removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    main = _main_article(document)
    if main is None:
        return 0
    protected = {main, *main.iterancestors()}
    inside = set(main.iter())
    dropped = 0
    for element in list(document.iter(*_PROMOTION_TAGS, "a")):
        if element in inside or element in protected:
            continue
        # A banner of a run already removed with an earlier one of its slider
        # is no longer in the document (drop_tree of it raised).
        if not _attached(element, document):
            continue
        if element.tag == "a":
            if _wrapped_promotion(element, url):
                for slot in _banner_run(element, url):
                    if (
                        slot not in inside
                        and slot not in protected
                        and _attached(slot, document)
                    ):
                        slot.drop_tree()
                        dropped += 1
            continue
        if _plain_block(element) and _cta_links(element, url) is not None:
            element.drop_tree()
            dropped += 1
    return dropped


# The whole text of a navigation link ("Back", "Back to blog", "All posts").
_NAVIGATION_TEXT = re.compile(
    r"(?:back(?: to (?:the )?[\w ]{1,30})?|home|all (?:posts|articles|blogs?|news"
    r"|stories|resources|insights|research)|see all (?:posts|articles))",
    re.IGNORECASE,
)
_NAVIGATION_MARKS = "\u2190\u2039\u00ab<\u276e\u27f5 \t\r\n\u00a0.:"
# What a breadcrumb holds beside its links.
_BREADCRUMB_SEPARATORS = re.compile(r"^[\s/>|\u203a\u00bb\u2022\u00b7\u2192\u25b8-]*$")


def _is_ancestor_link(href: str, url: str) -> bool:
    """The link points at the site root or an ancestor path of the page."""
    href = href.strip()
    if not href or href.startswith("#"):
        return False
    target = urljoin(url, href)
    if not _same_site(target, url) or urlparse(target).query:
        return False
    segments = [part.lower() for part in _path_segments(target)]
    page = [part.lower() for part in _path_segments(url)]
    return len(segments) < len(page) and page[: len(segments)] == segments


def _navigation_link(element: lxml.etree._Element, url: str) -> bool:
    """A back link or a breadcrumb to the page's own section or the site root.

    A link whose whole text is a navigation word (_NAVIGATION_TEXT, arrows
    aside), or a block made only of such links and separators ("Home /
    Blog"), every link going to the site root or an ancestor path of the
    page (_is_ancestor_link).
    """
    links = [element] if element.tag == "a" else list(element.iter("a"))
    if not links or not all(
        _is_ancestor_link(link.get("href") or "", url) for link in links
    ):
        return False
    if element.tag == "a":
        text = re.sub(r"\s+", " ", element.text_content()).strip(_NAVIGATION_MARKS)
        return bool(_NAVIGATION_TEXT.fullmatch(text))
    rest = copy.deepcopy(element)
    for link in list(rest.iter("a")):
        if link.getparent() is not None:
            link.drop_tree()
    return bool(_BREADCRUMB_SEPARATORS.match(rest.text_content())) and len(links) > 1


def _drop_navigation_links(document: lxml.etree._Element, url: str) -> int:
    """Remove the back links and breadcrumbs that precede the article's title.

    A Webflow blog post opens with <a href=/blog>Back</a> above its <h1>:
    trafilatura (favor_recall) kept the one-word link as the report's first
    paragraph. A navigation link or breadcrumb (_navigation_link) to the
    site root or an ancestor path of the page is removed when it comes
    before the title in document order: the first <h1> outside a link, or
    the main article (_main_article) when the page has no <h1>. The title
    sits above the block trafilatura picks, so the order is read on the
    whole page. Nothing after the title is a candidate: a "Back" link or
    sentence of the article body stays. Returns the number removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    title = next(
        (
            heading
            for heading in document.iter("h1")
            if not any(ancestor.tag == "a" for ancestor in heading.iterancestors())
        ),
        None,
    )
    if title is None:
        title = _main_article(document)
        if title is None or title is document:
            return 0
    order = {node: index for index, node in enumerate(document.iter())}
    start = order[title]
    before = {*title.iterancestors()}
    dropped = 0
    for element in list(document.iter("a", "nav", "ol", "ul", "p", "div")):
        if order.get(element, start) >= start or element in before:
            continue
        if element.getroottree().getroot() is not document:
            continue  # dropped with an earlier block
        if element.tag != "a" and _length(element.text_content()) > _CARD_LEFTOVER:
            continue
        if _navigation_link(element, url):
            element.drop_tree()
            dropped += 1
    return dropped


# A class token or id that names the site's page header, whole ("header",
# "main-nav") or as the block prefix of a BEM or dashed name
# ("main-nav__report", "site-header-inner"). "post-header" or
# "entry-header" (the article's own title block) does not match. A
# navbar inside a <nav> or a <header> is left to trafilatura, which already
# discards those elements.
_PAGE_CHROME = re.compile(
    r"(?:header|site-header|masthead|main-nav)(?:(?:__|-)[\w-]*)?",
    re.IGNORECASE,
)
# Links of a contact panel: telephone numbers and email addresses.
_CONTACT_SCHEMES = ("tel:", "mailto:")
# Longest text of a contact panel (a sentence and a few numbers).
_CONTACT_PANEL = 400


def _page_chrome(element: lxml.etree._Element) -> bool:
    """The element's class or id names the site's page header."""
    names = (element.get("class") or "").split() + (element.get("id") or "").split()
    return any(_PAGE_CHROME.fullmatch(name) for name in names)


def _contact_panel(element: lxml.etree._Element) -> bool:
    """A short block whose links are all telephone or email links."""
    links = list(element.iter("a"))
    return (
        bool(links)
        and all(
            (link.get("href") or "").strip().lower().startswith(_CONTACT_SCHEMES)
            for link in links
        )
        and _length(element.text_content()) <= _CONTACT_PANEL
    )


def _drop_page_header(document: lxml.etree._Element, url: str) -> int:
    """Remove the page header and contact panels that precede the article.

    A site whose header is a <div class="header"> (not a <header> element)
    holding an incident-response panel (a sentence and tel: links, Group-IB):
    trafilatura took the panel's "main-nav__report" block for the article
    (BODY_XPATH matches a class starting with "main"), fell back to its
    wild-text recovery, which keeps no heading, and stored the panel first.
    A div, section, aside, nav or list that comes before the title in
    document order (the first <h1> outside a link, or the main article
    when the page has no <h1>) is removed when its class or id names the
    page header (_page_chrome) or when it is a contact panel
    (_contact_panel). A block that holds the title or the main article is
    kept, and nothing after the title is a candidate: a contact list of an
    advisory's body stays. Returns the number removed.
    """
    if get_fld(url, fail_silently=True) is None:
        return 0
    main = _main_article(document)
    if main is None or main is document:
        return 0
    title = next(
        (
            heading
            for heading in document.iter("h1")
            if not any(ancestor.tag == "a" for ancestor in heading.iterancestors())
        ),
        main,
    )
    order = {node: index for index, node in enumerate(document.iter())}
    start = min(order[title], order[main])
    protected = {*title.iterancestors(), *main.iterancestors(), main, title}
    dropped = 0
    for element in list(document.iter("div", "section", "aside", "nav", "ul")):
        if order.get(element, start) >= start or element in protected:
            continue
        if element.getroottree().getroot() is not document:
            continue  # dropped with an earlier block
        if _page_chrome(element) or _contact_panel(element):
            element.drop_tree()
            dropped += 1
    if dropped and not document.xpath("//article|//main"):
        # With the header gone no block matches trafilatura's article paths:
        # its wild-text recovery keeps no heading. The article column (the
        # widest block around the main article that does not hold the
        # title: the lead and the body, not the hero) is named an
        # <article>, so the main pass takes it.
        column = main
        while (
            column.getparent() is not None
            and column.getparent().tag == "div"
            and title not in column.getparent().iter()
        ):
            column = column.getparent()
        if column.tag == "div":
            column.tag = "article"
            # A lead written as a bare <div> of text (the intro above the
            # first section) is skipped by the main pass: it becomes a <p>.
            for block in column.iter("div"):
                if len(block) == 0 and (block.text or "").strip():
                    block.tag = "p"
    return dropped


# A bracketed insert ("[ Join webinar: ... ]") holds at most this much text.
_INSERT_TEXT = 200


def _drop_bracketed_inserts(document: lxml.etree._Element, url: str) -> int:
    """Remove the bracketed inserts that point at the publisher's own pages.

    "[ Join webinar: <a href=/events/...>Title</a> ]": a short paragraph
    wrapped in square brackets whose links all go to a product or event page
    of the page's own site, outside the article's section (_is_product_link).
    A bracketed sentence citing another site, or with no link, is kept. The
    page must sit in a section (/blog/post), so a link to another post can
    be told from a link to a product or event page. Returns the number of
    paragraphs removed.
    """
    if get_fld(url, fail_silently=True) is None or len(_path_segments(url)) < 2:
        return 0
    dropped = 0
    for paragraph in list(document.iter("p")):
        if paragraph.getroottree().getroot() is not document:
            continue
        text = re.sub(r"\s+", " ", paragraph.text_content()).strip()
        if not (text.startswith("[") and text.endswith("]")):
            continue
        if len(text) > _INSERT_TEXT or _has_indicator(text):
            continue
        links = list(paragraph.iter("a"))
        if links and all(
            _is_product_link(link.get("href") or "", url) for link in links
        ):
            paragraph.drop_tree()
            dropped += 1
    return dropped


# The whole text of a CMS shortcode the page never rendered: a tag name and at
# least one name=value attribute in square brackets ('[contact-form-7
# id="26727" title="..."]'), the quotes straight or typographic as WordPress
# writes them. A bracketed number ("[1]"), a defanged indicator ("[.]",
# "hxxp[:]//...") or a bracketed sentence has no such attribute.
_SHORTCODE = re.compile(
    r"^\[[a-z][\w-]*(?:\s+[\w-]+\s*=\s*[\"'\u2018\u2019\u201c\u201d\u2033][^\]]*)+\]$",
    re.IGNORECASE,
)


def _is_shortcode(element: lxml.etree._Element) -> bool:
    """The paragraph's whole text is an unrendered shortcode (_SHORTCODE)."""
    if len(element):
        return False
    text = re.sub(r"\s+", " ", element.text_content()).strip()
    return bool(_SHORTCODE.match(text)) and not _has_indicator(text)


def _drop_unrendered_shortcodes(document: lxml.etree._Element) -> int:
    """Remove the paragraphs that hold only a CMS shortcode, and their heading.

    A WordPress newsletter popup after the footer (hidden until opened): a
    heading and a paragraph whose whole text is the shortcode of a form
    plugin that never rendered it ('[contact-form-7 id=... title=...]').
    trafilatura (favor_recall) kept both as the first lines of the report.
    Such a paragraph (_is_shortcode) is removed wherever it sits: it is
    never article text. A heading is removed with it when the shortcodes
    were all its container held beside headings, so the heading is left
    with nothing under it. Returns the number of paragraphs removed.
    """
    dropped = 0
    for paragraph in list(document.iter("p")):
        if paragraph.getroottree().getroot() is not document:
            continue
        if not _is_shortcode(paragraph):
            continue
        parent = paragraph.getparent()
        siblings = list(parent) if parent is not None else []
        rest = [
            sibling
            for sibling in siblings
            if isinstance(sibling.tag, str) and not _is_shortcode(sibling)
        ]
        if (
            rest
            and all(sibling.tag in _HEADINGS for sibling in rest)
            and not (parent.text or "").strip()
            and not any((sibling.tail or "").strip() for sibling in siblings)
        ):
            for heading in rest:
                _remove_keeping_tail(heading)
        _remove_keeping_tail(paragraph)
        dropped += 1
    return dropped


def _bold_cell(cell: lxml.etree._Element) -> bool:
    """The cell's whole text is one <strong> or <b>, as a header cell."""
    children = [child for child in cell if isinstance(child.tag, str)]
    if len(children) != 1 or children[0].tag not in ("strong", "b"):
        return False
    if (cell.text or "").strip() or (children[0].tail or "").strip():
        return False
    text = _squash(cell)
    return bool(text) and text == _squash(children[0])


def _grid_rows(container: lxml.etree._Element) -> list | None:
    """The rows and cells of a div grid laid out as a table, else None.

    A grid is a div whose class list holds "table" (the block name of Adobe
    Edge Delivery Services), with at least 2 rows: every child a div whose
    children are all divs (the cells), at least 2 cells per row and the same
    count in every row, no loose text between them. A grid whose cells hold
    a code block or a table is left alone: a one-cell code grid already
    comes out as a code block.
    """
    if "table" not in (container.get("class") or "").split():
        return None
    if (container.text or "").strip() or container.xpath("ancestor::table"):
        return None
    rows = [row for row in container if isinstance(row.tag, str)]
    if len(rows) < 2:
        return None
    grid = []
    for row in rows:
        if row.tag != "div" or (row.text or "").strip() or (row.tail or "").strip():
            return None
        cells = [cell for cell in row if isinstance(cell.tag, str)]
        if len(cells) < 2 or any(
            cell.tag != "div" or (cell.tail or "").strip() for cell in cells
        ):
            return None
        if grid and len(cells) != len(grid[0][1]):
            return None
        grid.append((row, cells))
    if container.xpath(".//pre | .//table"):
        return None
    return grid


def _div_tables(document: lxml.etree._Element) -> int:
    """Turn the div grids laid out as tables into <table> elements.

    Adobe Edge Delivery Services pages (Recorded Future) write a table as a
    div.table of row divs, each a div of cell divs. trafilatura took each
    short cell for page chrome and dropped every data row: the header row
    alone survived, its cells as bold paragraphs, and the indicators (IPs,
    hashes) of an "Indicators of Compromise" table were lost. Each grid
    (_grid_rows) becomes a <table>, each row a <tr>, each cell a <td>; the
    first row is a header row (<th>) when every one of its cells is bold.
    Returns the number of tables written.
    """
    written = 0
    for container in list(document.iter("div")):
        grid = _grid_rows(container)
        if grid is None:
            continue
        container.tag = "table"
        container.attrib.clear()
        header = all(_bold_cell(cell) for cell in grid[0][1])
        for index, (row, cells) in enumerate(grid):
            row.tag = "tr"
            row.attrib.clear()
            for cell in cells:
                cell.tag = "th" if header and index == 0 else "td"
                cell.attrib.clear()
        written += 1
    return written


def _prepare(html: str, url: str = "") -> str:
    """Rework the layouts that make trafilatura drop indicators.

    - Strings hidden by Cloudflare's email obfuscation ("[email protected]"
      over a data-cfemail hex value or a /cdn-cgi/l/email-protection#HEX
      link): an npm or PyPI "name@version" was lost. Each is decoded first
      (_decode_cloudflare_emails).
    - A page streamed by React (hidden <div id="S:x"> segments that inline
      scripts move into <template> placeholders): the segments are put in
      page order first, as the browser would, so the article, the footer
      and the cards get their layout back (_reassemble_streamed_segments).
    - Inline code written "##term##" in the rich text of a Webflow page whose
      inline script turns the markers into highlight spans in the browser
      (CloudSEK): the report kept the raw markers. The script's replacement
      is applied here, as inline <code> (_apply_highlight_markers).
    - Inline code with formatting inside it (<code><strong>wget</strong>
      </code>, Huntress): trafilatura kept only the code's own text, so the
      code came out empty with the bold text after it, and a code holding an
      element was taken for a code block. Its formatting is dropped, the
      text kept (_flatten_inline_code).
    - Sponsored ad units inside the article (paid display callouts): their
      heading, promo text and call to action are not the article. They are
      removed first (_drop_paid_ads).
    - Blocks that name themselves a call to action (a div.cta, a newsletter
      or webinar box: a teaser and a registration link, Adobe Edge Delivery
      Services): removed wherever they sit, whatever host their links point
      to (_drop_cta_blocks).
    - A closing presentation of the team or company that wrote the post
      ("About Insikt Group" and a short paragraph, after a one-line
      disclaimer): removed when it ends the article (_drop_trailing_about).
    - The publisher's own promotion section after the last separator of the
      article body (a bold slogan, a sentence naming its product, sometimes a
      button): judged as a whole and removed when the page's URL is known
      (_drop_promotion_section), before the passes that read one block.
    - The publisher's own promotion units in the middle of the article body
      (an image, a slogan heading and a button to one of its products,
      between hr separators): removed when the page's URL is known
      (_drop_promotion_units), while the button still tells them apart.
    - The publisher's own promotion block at the end of the article body (a
      review quote and a link to its premium page, or a bold teaser and a
      "Try it free" call to action): removed when the page's URL is known
      (_drop_trailing_promotion).
    - A list of cards of the site's other posts outside the article (a
      "Continue reading" section: title, author, date and a one-line
      excerpt each): trafilatura kept the excerpts as the article's last
      paragraphs. Removed when the page's URL is known (_drop_post_cards).
    - Blocks the page hides (a hidden attribute, aria-hidden, an inline
      display:none or visibility:hidden, a hide class): Darktrace's hidden
      "Continue reading" block holds another post whole and was taken for
      the article. Removed right after the streamed segments are in place
      (_drop_hidden_blocks).
    - Text for screen readers only (visually-hidden, sr-only): an icon
      link's label ("LinkedIn", "Menu") became a bare paragraph. Removed
      first (_drop_screen_reader_text).
    - A section whose anchor id is the slug of its heading and holds one of
      trafilatura's discard tokens ("case-4--fake-us-social-security-
      portal"): trafilatura dropped the whole section. The id is removed
      (_neutralise_anchor_ids).
    - Accordion boxes that fold the article's own content (the per-CVE
      boxes of a CISA ICS advisory): trafilatura discards any block whose
      class mentions "expand". Each box is unfolded, its toggle controls
      removed (_open_expandable_blocks).
    - A Tailwind "prose" article body styled with variant classes
      ("prose-figcaption:text-gray-dark"): trafilatura read "caption" in
      the class and discarded the whole body, then fell back to readability
      (Wiz blog). The variant classes are dropped (_drop_variant_classes).
    - Empty layout elements and in-page anchors at the start of a heading
      (<h1><div></div><a id="x"></a>Summary</h1>): the readability fallback
      turned the <div> into a <p> and the heading lost its tag. They are
      removed (_clean_heading_fillers).
    - List items whose whole content is one paragraph with a link
      (<li><p>prose <a>link</a></p></li>): the readability fallback dropped
      the whole list. The paragraph is unwrapped (_unwrap_list_paragraphs).
    - The post's tag list ("Tags" and links to the site's tag pages) inside
      the <article>: trafilatura kept "#Research" as the last paragraph once
      it extracted such a body. Removed (_drop_tag_lists).
    - A promotion card of the publisher outside the article (a footer trial
      card: heading, pitch, "Get Free Trial" button) and a bracketed insert
      linking its own event page ("[ Join webinar: ... ]"): removed when
      the page's URL is known (_drop_outer_promotions,
      _drop_bracketed_inserts). A link that wraps a whole promotion block
      (a site announcement bar with a "Read more" button) goes with the
      outer promotions.
    - A paragraph that is only a CMS shortcode the page never rendered (a
      hidden newsletter popup after the footer: a heading and
      '[contact-form-7 id=... title=...]'), with the heading it leaves
      alone: trafilatura kept them at the top of the report
      (_drop_unrendered_shortcodes).
    - A "Back" link or a breadcrumb to the site root or the page's own
      section, before the article's <h1>: trafilatura kept it as the first
      paragraph. Removed when the page's URL is known
      (_drop_navigation_links).
    - A page header written as a <div class="header"> (not a <header>)
      holding an incident-response panel with tel: links, before the
      article's <h1>: trafilatura took the panel for the article, kept it
      first and dropped every heading of the body. A block before the title
      whose class names the page header, or a contact panel, is removed
      when the page's URL is known (_drop_page_header). When the page then
      has no <article> or <main>, its article column becomes an <article>
      and its bare text <div>s paragraphs, so trafilatura's main pass reads
      it with its headings.
    - Code shown by a syntax highlighter with a line-number gutter (Crayon,
      SyntaxHighlighter, Pygments, GitHub...) is a <table>: trafilatura
      kept the numbers as a column of paragraphs and each line of code as
      a paragraph of its own, indentation lost. Each such table becomes a
      single <pre><code> block of its code lines.
    - A table written as a grid of divs (Adobe Edge Delivery Services'
      div.table, Recorded Future): trafilatura kept the bold header cells as
      paragraphs and dropped every data row, indicators included. Each grid
      becomes a <table> (_div_tables).
    - Tables inside a chain of <div>s that only wrap them (Google Docs
      exports): trafilatura drops tables that deep, and the indicators of
      the Google Threat Intelligence posts were lost that way. Each table
      is lifted out of its wrappers.
    - Tables inside an "embed" block (Webflow's w-embed, Team Cymru):
      trafilatura discards any element whose class mentions "embed". The
      class is dropped from the ancestors of each table.
    - Indicators listed one per bare <div> (AhnLab ASEC): trafilatura takes
      the short blocks for page chrome. Such a run of <div>s becomes a list.
    - In-page links ("#part"): trafilatura rewrites them against the site
      root, so their href is dropped here, while it is still recognisable,
      and _drop_page_anchors unwraps them after the extraction.
    - An article split across sibling blocks (Adobe AEM): trafilatura keeps
      one of them. The blocks are gathered into one element
      (_join_sibling_blocks).
    - A markdown pipe table shipped as text in one paragraph (Rapid7): it
      becomes a <table> (_pipe_tables) here, while its line breaks are still
      there; trafilatura joins the lines of a paragraph's text.
    """
    try:
        document = lxml.html.fromstring(html)
    except (lxml.etree.ParserError, ValueError):
        return html
    emails = _decode_cloudflare_emails(document)
    if emails:
        LOGGER.debug("Decoded %d Cloudflare-obfuscated string(s)", emails)
    streamed = _reassemble_streamed_segments(document)
    if streamed:
        LOGGER.debug("Put %d streamed segment(s) in place", streamed)
    invisible = _drop_hidden_blocks(document)
    if invisible:
        LOGGER.debug("Dropped %d block(s) the page hides", invisible)
    highlights = _apply_highlight_markers(document)
    if highlights:
        LOGGER.debug("Turned %d '##term##' highlight(s) into code", highlights)
    flattened = _flatten_inline_code(document)
    if flattened:
        LOGGER.debug("Flattened the formatting of %d inline code(s)", flattened)
    hidden = _drop_screen_reader_text(document)
    if hidden:
        LOGGER.debug("Dropped %d screen-reader-only element(s)", hidden)
    anchors = _neutralise_anchor_ids(document)
    if anchors:
        LOGGER.debug("Removed %d heading anchor id(s) trafilatura discards", anchors)
    unfolded = _open_expandable_blocks(document)
    if unfolded:
        LOGGER.debug("Unfolded %d expandable content box(es)", unfolded)
    variants = _drop_variant_classes(document)
    if variants:
        LOGGER.debug("Dropped the variant classes of %d element(s)", variants)
    fillers = _clean_heading_fillers(document)
    if fillers:
        LOGGER.debug("Removed %d empty element(s) inside headings", fillers)
    items = _unwrap_list_paragraphs(document)
    if items:
        LOGGER.debug("Unwrapped %d list item paragraph(s)", items)
    tags = _drop_tag_lists(document)
    if tags:
        LOGGER.debug("Dropped %d tag list(s)", tags)
    dropped = _drop_paid_ads(document)
    if dropped:
        LOGGER.debug("Dropped %d sponsored ad unit(s) from the page", dropped)
    changed = (
        _join_sibling_blocks(document)
        or bool(dropped)
        or bool(hidden)
        or bool(invisible)
        or bool(streamed)
        or bool(unfolded)
        or bool(anchors)
        or bool(variants)
        or bool(fillers)
        or bool(items)
        or bool(tags)
        or bool(emails)
        or bool(highlights)
        or bool(flattened)
    )
    boxes = _drop_cta_blocks(document)
    if boxes:
        LOGGER.debug("Dropped %d call-to-action block(s)", boxes)
        changed = True
    sections = _drop_promotion_section(document, url)
    if sections:
        LOGGER.debug("Dropped %d closing promotion section(s)", sections)
        changed = True
    units = _drop_promotion_units(document, url)
    if units:
        LOGGER.debug("Dropped %d in-body promotion unit(s)", units)
        changed = True
    promoted = _drop_trailing_promotion(document, url)
    if promoted:
        LOGGER.debug("Dropped %d trailing promotion block(s)", promoted)
        changed = True
    about = _drop_trailing_about(document)
    if about:
        LOGGER.debug("Dropped %d closing 'About' section(s)", about)
        changed = True
    cards = _drop_post_cards(document, url)
    if cards:
        LOGGER.debug("Dropped %d post card(s) outside the article", cards)
        changed = True
    outer = _drop_outer_promotions(document, url)
    if outer:
        LOGGER.debug("Dropped %d promotion card(s) outside the article", outer)
        changed = True
    navigation = _drop_navigation_links(document, url)
    if navigation:
        LOGGER.debug("Dropped %d navigation link(s) before the title", navigation)
        changed = True
    header = _drop_page_header(document, url)
    if header:
        LOGGER.debug("Dropped %d page header block(s) before the title", header)
        changed = True
    inserts = _drop_bracketed_inserts(document, url)
    if inserts:
        LOGGER.debug("Dropped %d bracketed insert(s)", inserts)
        changed = True
    shortcodes = _drop_unrendered_shortcodes(document)
    if shortcodes:
        LOGGER.debug("Dropped %d unrendered shortcode(s)", shortcodes)
        changed = True
    changed = _pipe_tables(document) or changed
    grids = _div_tables(document)
    if grids:
        LOGGER.debug("Turned %d div grid(s) into tables", grids)
        changed = True
    for table in list(document.iter("table")):
        if table.getparent() is None or table.xpath("ancestor::table"):
            continue
        lines = _gutter_code(table)
        if lines is not None:
            table.getparent().replace(table, _code_block(lines, table.tail))
            changed = True
    for link in document.iter("a"):
        if (link.get("href") or "").strip().startswith("#"):
            del link.attrib["href"]
            changed = True
    for table in list(document.iter("table")):
        wrapper = table.getparent()
        while (
            wrapper is not None
            and wrapper.tag == "div"
            and len(wrapper) == 1
            and not (wrapper.text or "").strip()
            and wrapper.getparent() is not None
        ):
            parent = wrapper.getparent()
            table.tail = wrapper.tail
            parent.replace(wrapper, table)
            changed = True
            wrapper = parent
    for table in list(document.iter("table")):
        for ancestor in table.iterancestors():
            classes = (ancestor.get("class") or "").split()
            kept = [name for name in classes if "embed" not in name.lower()]
            if kept != classes:
                ancestor.set("class", " ".join(kept))
                changed = True
    for container in document.xpath("//div[div]"):
        items = list(container)
        if items and all(
            item.tag == "div"
            and len(item) == 0
            and _INDICATOR.match((item.text or "").strip())
            for item in items
        ):
            container.tag = "ul"
            for item in items:
                item.tag = "li"
            changed = True
    if not changed:
        return html
    return lxml.html.tostring(document, encoding="unicode")


def _strip_document(html: str) -> str:
    """trafilatura wraps its HTML in <html><body>: keep the inside only."""
    match = re.search(r"<body[^>]*>(.*)</body>", html, re.DOTALL)
    return (match.group(1) if match else html).strip()


def _normalise_title(title: str) -> str:
    return re.sub(r"[^\w ]+", " ", title.lower()).strip()


def _tokens(text: str) -> set[str]:
    return {token for token in re.split(r"[\W_]+", text.lower()) if len(token) > 2}


def article_match(report_name: str, article: Article) -> float:
    """How surely the page is the article the report names, from 0 to 1.

    The page title is not enough: sites append their name ("Title | Site"),
    use a generic title ("Avis du CERT-FR") or rename a post after the feed
    published it. So the best of three signals counts: the page title, the
    share of the report name's words found at the top of the article text,
    and the words of the URL slug all found in the report name.
    """
    name = _normalise_title(report_name)
    if not name:
        return 0.0
    scores = []
    if article.title:
        title = _normalise_title(article.title)
        # A page title inside the report name counts only when it is a
        # title of its own, not a generic word ("Blog", "News").
        if title and (
            name in title or (title in name and len(_tokens(article.title)) >= 3)
        ):
            return 1.0
        scores.append(SequenceMatcher(None, name, title).ratio())
    name_tokens = _tokens(report_name)
    if name_tokens:
        head_tokens = _tokens(article.text[:1000])
        scores.append(len(name_tokens & head_tokens) / len(name_tokens))
    slug = urlparse(article.url).path.rstrip("/").rsplit("/", 1)[-1]
    slug_tokens = _tokens(slug)
    if len(slug_tokens) >= 3 and slug_tokens <= name_tokens:
        return 1.0
    return max(scores, default=0.0)


def judge(
    article: Article,
    report_name: str,
    current_content: str,
    min_length: int,
    length_ratio: float,
    min_title_similarity: float,
) -> Verdict:
    """Accept the article only if it is clearly the article.

    ``current_content`` is the text of the report's content today. When it
    is empty, nothing is replaced (the description is never touched), so the
    article only has to be the article. When it is filled, the article must
    also be longer than it by ``length_ratio``, so a full text is never
    replaced by less.
    """
    length = len(article.text)
    head = (article.title or "").lower() + " " + article.text[:2000].lower()
    blocked = next((marker for marker in _BLOCKED_MARKERS if marker in head), None)
    if blocked and length < 3000:
        return Verdict(False, f"blocked page ({blocked!r})")
    if length < min_length:
        return Verdict(False, f"too short ({length} characters)")
    if article.body_length and _length(article.text) < (
        _BODY_SHARE * article.body_length
    ):
        return Verdict(
            False,
            f"partial article ({_length(article.text)} of"
            f" {article.body_length} characters of the article body)",
        )
    if current_content and length < length_ratio * len(current_content):
        return Verdict(
            False,
            f"not longer than the report content ({length} vs {len(current_content)})",
        )
    match = article_match(report_name, article)
    if match < min_title_similarity:
        return Verdict(False, f"not the article ({article.title!r}, match {match:.2f})")
    return Verdict(True, f"{length} characters, match {match:.2f}")
