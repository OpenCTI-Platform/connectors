"""Convert GTI HTML text fields to Markdown for OpenCTI fields rendered as Markdown."""

import re

from connector.src.utils.markdown_to_html import HTML_TAG_PATTERN, has_markdown_syntax
from markdownify import markdownify  # type: ignore[import-untyped]

PARAGRAPH_BREAK = re.compile(r"\n\s*\n")


def html_to_markdown(text: str | None) -> str:
    """Return the text as Markdown, converting it only when it holds HTML tags.

    OpenCTI renders note content as Markdown, so HTML shows as raw tags. GTI text
    can be HTML fragments, e.g. prose with links and a closing </p> but no opening
    tag. Text that is already Markdown, or mixes Markdown with HTML, is returned as
    is: converting it would collapse its line breaks and escape its syntax.
    """
    if not text or not text.strip():
        return text or ""
    if not HTML_TAG_PATTERN.search(text) or has_markdown_syntax(text):
        return text
    html = text.strip()
    if not html.startswith("<"):
        # Prose with inline tags: markdownify collapses blank lines, so keep its
        # paragraphs as <p> elements.
        html = "".join(
            f"<p>{block}</p>" for block in PARAGRAPH_BREAK.split(html) if block.strip()
        )
    converted = str(markdownify(html, heading_style="ATX")).strip()
    return converted or text
