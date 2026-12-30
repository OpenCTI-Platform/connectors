import re
import socket
import sys
import threading
from html import unescape
from http.server import BaseHTTPRequestHandler, HTTPServer

import lxml.etree
import lxml.html
import pytest
from connector.article import (
    Article,
    FetchError,
    _cf_decode,
    _code_lines,
    _decode_cloudflare_emails,
    _div_tables,
    _drop_empty_headings,
    _drop_empty_list_items,
    _drop_leading_date,
    _drop_unrendered_shortcodes,
    _is_link_list,
    _is_paid_link,
    _neutralise_anchor_ids,
    _open_expandable_blocks,
    _prepare,
    _restore_code_elements,
    article_match,
    check_public_url,
    extract_article,
    fetch_html,
    find_article_reference,
    judge,
)

NAME = "Akira ransomware targets VPN appliances"
RSS_REFERENCE = {
    "source_name": NAME,
    "description": f"Some feed {NAME}. Retrieved 2026-11-03T10:00:00.000Z.",
    "url": "https://blog.example.com/akira-ransomware-vpn-appliances",
}
OTHER_REFERENCE = {"source_name": "MITRE", "url": "https://attack.mitre.org/"}


def _article(text: str, title: str | None = NAME, url: str = RSS_REFERENCE["url"]):
    return Article(url=url, title=title, html=f"<p>{text}</p>", text=text)


_SECTION_TEXT = (
    "The operators registered a lookalike domain and served a signed "
    "installer for a remote management tool to every visitor of the page. "
)


def _sectioned_page(share_bar: str = "") -> str:
    sections = "".join(
        f'<div class="paragraph-blog-container" id="{anchor}">'
        f'<div class="module"><h2>{heading}</h2>'
        f"<p>{_SECTION_TEXT * 3}{marker}</p></div></div>"
        for anchor, heading, marker in (
            ("case-3--fake-news-blogs", "Case 3: Fake news blogs", "third"),
            (
                "case-4--fake-us-social-security-portal",
                "Case 4: Fake US Social Security portal",
                "cfgomma[.]com",
            ),
            (
                "case-5--author-of-the-toll-scam",
                "Case 5: Author of the toll scam",
                "fifth",
            ),
        )
    )
    return (
        "<html><head><title>Report</title></head><body><article>"
        f"<h1>Report</h1>{sections}{share_bar}</article></body></html>"
    )


_LINK_PAGE_URL = "https://blog.example.com/akira-ransomware-vpn-appliances"


def _link_items(*hrefs: str) -> str:
    return "".join(
        f'<li><a class="link" href="{href}">{href}</a></li>' for href in hrefs
    )


_REFERENCES = (
    "https://redcanary.com/blog/yellow-cockatoo",
    "https://www.crowdstrike.com/blog/solarmarker-backdoor-analysis",
    "https://blog.morphisec.com/jupyter-infostealer-backdoor",
    "https://squiblydoo.blog/2021/06/20/mars-deimos-part-two",
    "https://www.bankinfosecurity.com/seo-poisoning-deploys-malware",
)


def _link_list_page(aside: str = "") -> str:
    return (
        "<html><head><title>Report</title></head><body><main><article>"
        f"<h1>Report</h1><p>{_SECTION_TEXT * 4}</p>"
        "<h2>Impact</h2><p>The intrusion sets use these tactics.</p>"
        "<h3>Tactics</h3><ul>"
        + _link_items(
            "https://attack.mitre.org/tactics/TA0001",
            "https://attack.mitre.org/tactics/TA0002",
            "https://attack.mitre.org/tactics/TA0005",
        )
        + f"</ul><h2>Analysis</h2><p>{_SECTION_TEXT * 4}</p>"
        "<h2>References</h2><p>The following research was referenced:</p>"
        "<ul>" + _link_items(*_REFERENCES) + "</ul>"
        f"<h2>Indicators</h2><p>{_SECTION_TEXT}</p>"
        f"</article>{aside}</main></body></html>"
    )


def test_link_lists_of_the_article_are_kept_with_their_headings():
    article = extract_article(_LINK_PAGE_URL, _link_list_page())
    html = article.html
    assert "<h3>Tactics</h3>" in html
    for href in ("https://attack.mitre.org/tactics/TA0005", *_REFERENCES):
        assert f'href="{href}"' in html
    # In place: the tactics under their heading, the references before the
    # next section.
    assert (
        html.find("<h3>Tactics</h3>")
        < html.find("TA0001")
        < html.find("<h2>Analysis</h2>")
    )
    assert (
        html.find("<h2>References</h2>")
        < html.find("yellow-cockatoo")
        < html.find("<h2>Indicators</h2>")
    )
    assert html.count("yellow-cockatoo") == 2  # href and text, once
    assert "class=" not in html


def _large_table_page() -> str:
    paragraphs = "".join(
        f"<p>Paragraph {index}: the worm steals maintainer tokens and "
        "republishes the packages with a preinstall hook.</p>"
        for index in range(20)
    )
    hashes = "".join(f"<tr><td>{index:064x}</td></tr>" for index in range(1, 4))
    packages = "".join(
        f"<tr><td>package-{index}</td><td>= 1.0.{index}</td></tr>"
        for index in range(500)
    )
    return (
        "<html><head><title>Report</title></head><body><nav><a href='/'>Home</a>"
        "</nav><article><h1>Report</h1><h2>Key takeaways</h2>"
        f"{paragraphs}<h2>Malware Hashes</h2>"
        '<div class="overflow-x-auto"><table><thead><tr><th>SHA256</th></tr>'
        f"</thead><tbody>{hashes}</tbody></table></div>"
        '<h2>Impacted Packages</h2><div class="overflow-x-auto"><table><thead>'
        "<tr><th>Package</th><th>Version</th></tr></thead>"
        f"<tbody>{packages}</tbody></table></div>"
        "<h1>References</h1><ul>" + _link_items(*_REFERENCES) + "</ul>"
        "</article><footer>Footer</footer></body></html>"
    )


def test_a_very_large_table_keeps_the_article_and_its_closing_references():
    article = extract_article(_LINK_PAGE_URL, _large_table_page())
    document = lxml.html.fromstring(article.html)
    assert not document.xpath("//tr[not(ancestor::table)]")
    assert [len(table.xpath(".//tr")) for table in document.xpath("//table")] == [
        4,
        501,
    ]
    assert "Key takeaways" in article.text
    assert article.text.count("Paragraph ") == 20
    html = article.html
    # The closing h1 is a section heading of the report: written h2, after
    # the table, with its list.
    assert (
        html.find("package-499")
        < html.find("<h2>References</h2>")
        < html.find("yellow-cockatoo")
    )
    for href in _REFERENCES:
        assert f'href="{href}"' in html


def test_a_link_list_whose_heading_is_already_kept_gets_no_second_heading():
    html = extract_article(_LINK_PAGE_URL, _link_list_page()).html
    assert html.count("References") == 1


def test_a_link_list_outside_the_article_stays_out():
    aside = (
        "<aside><h2>Elsewhere on the web</h2><ul>"
        + _link_items(
            "https://news.example.org/one",
            "https://news.example.net/two",
            "https://news.example.io/three",
        )
        + "</ul></aside>"
    )
    html = extract_article(_LINK_PAGE_URL, _link_list_page(aside)).html
    assert "news.example" not in html


@pytest.mark.parametrize(
    "items, kept",
    [
        # Links to other sites: a reference list.
        (_link_items(*_REFERENCES[:3]), True),
        # The publisher's own pages: navigation or a tag cloud.
        (
            _link_items(
                "https://blog.example.com/tag/ransomware",
                "https://blog.example.com/tag/vpn",
                "/tag/akira",
            ),
            False,
        ),
        # Prose with a link in it: not a link list.
        (
            "<li>Review the detection logic with <a href='https://a.example.org/x'>"
            "Sysmon</a> and apply it to every endpoint of the network.</li>"
            "<li>Keep offline backups of the critical systems for a quick "
            "recovery, as <a href='https://b.example.org/y'>the guide</a> says.</li>",
            False,
        ),
        # An item without a link: not a link list.
        (_link_items(*_REFERENCES[:2]) + "<li>Internal notes</li>", False),
        # A single item is no list.
        (_link_items(_REFERENCES[0]), False),
    ],
)
def test_tells_a_link_list(items, kept):
    element = lxml.html.fragment_fromstring(f"<ul>{items}</ul>")
    assert _is_link_list(element, _LINK_PAGE_URL) is kept


def test_heading_anchor_id_with_a_discard_token_is_removed():
    document = lxml.html.fromstring(
        _sectioned_page(
            '<div id="social-share"><a href="https://x.com/share">X</a></div>'
            '<div id="author-box"><h3>About the author</h3><p>Jane</p></div>'
        )
    )
    assert _neutralise_anchor_ids(document) == 2
    ids = [element.get("id") for element in document.iter() if element.get("id")]
    assert ids == ["case-3--fake-news-blogs", "social-share", "author-box"]


def test_section_with_a_social_anchor_id_is_extracted_and_share_bar_dropped():
    share_bar = (
        '<div id="social-share"><a href="https://x.com/share">X</a>'
        '<a href="https://www.linkedin.com/share">LinkedIn</a></div>'
    )
    article = extract_article(RSS_REFERENCE["url"], _sectioned_page(share_bar))
    assert article is not None
    order = ["Case 3", "Case 4: Fake US Social Security portal", "cfgomma[.]com"]
    order.append("Case 5: Author of the toll scam")
    positions = [article.html.find(text) for text in order]
    assert -1 not in positions, dict(zip(order, positions))
    assert positions == sorted(positions)
    assert "LinkedIn" not in article.html


def _cf_encode(text: str, key: int = 0x5A) -> str:
    """Encode text the way Cloudflare's email obfuscation does."""
    return f"{key:02x}" + "".join(f"{byte ^ key:02x}" for byte in text.encode())


_CF_LINK = '<a href="/cdn-cgi/l/email-protection#{fragment}">{label}</a>'
_CF_SPAN = (
    '<span class="__cf_email__" data-cfemail="{encoded}">'
    "[email&#160;protected]</span>"
)


def _cf_page(sentence: str) -> str:
    filler = "<p>" + _SECTION_TEXT * 3 + "</p>"
    return (
        "<html><head><title>Report</title></head><body><article>"
        f"<h1>Report</h1>{filler}<p>{sentence}</p>{filler}</article></body></html>"
    )


def test_decodes_a_cloudflare_hex_string():
    assert _cf_decode(_cf_encode("axios@1.14.1")) == "axios@1.14.1"
    assert _cf_decode(_cf_encode("plain-crypto-js@4.2.1", 0xC3)) == (
        "plain-crypto-js@4.2.1"
    )


@pytest.mark.parametrize("encoded", ["", "5a", "5a3", "zz3b2a", "5a5a", "5a9a"])
def test_a_malformed_cloudflare_hex_string_decodes_to_none(encoded):
    assert _cf_decode(encoded) is None


@pytest.mark.parametrize(
    "markup",
    [
        # The link around the span (the usual Cloudflare rewrite).
        _CF_LINK.format(
            fragment=_cf_encode("axios@1.14.1", 0x21),
            label=_CF_SPAN.format(encoded=_cf_encode("axios@1.14.1")),
        ),
        # A bare span outside a link.
        _CF_SPAN.format(encoded=_cf_encode("axios@1.14.1")),
        # A link whose only data is the #HEX fragment.
        _CF_LINK.format(
            fragment=_cf_encode("axios@1.14.1"), label="[email&#160;protected]"
        ),
        # The older form: the link itself carries data-cfemail.
        '<a class="__cf_email__" href="/cdn-cgi/l/email-protection" '
        f'data-cfemail="{_cf_encode("axios@1.14.1")}">[email&#160;protected]</a>',
    ],
)
def test_cloudflare_obfuscated_version_is_restored(markup):
    sentence = f"Downgrade to {markup} (for 1.x users) now."
    article = extract_article(RSS_REFERENCE["url"], _cf_page(sentence))
    assert article is not None
    assert "Downgrade to axios@1.14.1 (for 1.x users) now." in article.html
    assert "protected]" not in article.html
    assert "email-protection" not in article.html


def test_two_cloudflare_strings_in_one_sentence_keep_their_order():
    sentence = (
        "Downgrade to "
        + _CF_SPAN.format(encoded=_cf_encode("axios@1.14.0"))
        + " or "
        + _CF_SPAN.format(encoded=_cf_encode("axios@0.30.3", 0x7E))
        + "."
    )
    document = lxml.html.fromstring(f"<div><p>{sentence}</p></div>")
    assert _decode_cloudflare_emails(document) == 2
    assert document.text_content() == "Downgrade to axios@1.14.0 or axios@0.30.3."


@pytest.mark.parametrize("encoded", ["5a3", "not-hex!", ""])
def test_a_malformed_cloudflare_value_is_left_alone(encoded):
    markup = (
        f"<div><p>Use {_CF_LINK.format(fragment=encoded, label=_CF_SPAN.format(encoded=encoded))}"
        " today.</p></div>"
    )
    document = lxml.html.fromstring(markup)
    assert _decode_cloudflare_emails(document) == 0
    assert "protected]" in document.text_content()
    article = extract_article(
        RSS_REFERENCE["url"], _cf_page(f"Use {_CF_SPAN.format(encoded=encoded)}.")
    )
    assert article is not None


def test_an_email_protection_link_with_real_text_is_unwrapped():
    document = lxml.html.fromstring(
        '<div><p>Write to <a href="/cdn-cgi/l/email-protection#zz">'
        "<b>security</b> team</a> today.</p></div>"
    )
    assert _decode_cloudflare_emails(document) == 1
    assert not document.xpath("//a")
    assert document.text_content() == "Write to security team today."


def test_unrendered_shortcode_and_its_lone_heading_are_dropped():
    document = lxml.html.fromstring(
        "<html><body><article><h1>Title</h1><p>Body text.</p></article>"
        '<footer>Footer</footer><div class="popup"><div class="form">'
        "<h2>SUBSCRIBE TO REPORTS</h2>"
        "<p>[contact-form-7 id=\u201d26727\u2033 "
        "title=\u201dSUBSCRIBE TO REPORTS\u201d]</p>"
        "</div></div></body></html>"
    )
    assert _drop_unrendered_shortcodes(document) == 1
    html = lxml.html.tostring(document, encoding="unicode")
    assert "SUBSCRIBE" not in html
    assert "contact-form-7" not in html
    assert "<h1>Title</h1><p>Body text.</p>" in html


def test_shortcode_beside_article_text_keeps_the_heading():
    document = lxml.html.fromstring(
        "<html><body><div><h2>Contact</h2><p>Write to us.</p>"
        '<p>[gallery ids="1,2"]</p></div></body></html>'
    )
    assert _drop_unrendered_shortcodes(document) == 1
    html = lxml.html.tostring(document, encoding="unicode")
    assert "<h2>Contact</h2><p>Write to us.</p>" in html
    assert "gallery" not in html


@pytest.mark.parametrize(
    "text",
    [
        "[1] reference to the vendor advisory",
        "[1]",
        "hxxp[:]//evil[.]example/payload",
        "[ Join webinar: Threat briefing ]",
        "[redacted]",
        '[url="hxxp://198.51.100[.]7/a"]',
    ],
)
def test_bracketed_article_text_is_not_a_shortcode(text):
    document = lxml.html.fromstring(
        f"<html><body><div><h2>Indicators</h2><p>{text}</p></div></body></html>"
    )
    assert _drop_unrendered_shortcodes(document) == 0
    assert "<h2>Indicators</h2>" in lxml.html.tostring(document, encoding="unicode")


@pytest.mark.parametrize(
    "date",
    ["\n\t\tNovember 3, 2026\t\t", "3 Nov 2026", "2026-11-03", "Sept. 4th, 2026"],
)
def test_leading_date_paragraph_is_dropped(date):
    body = lxml.etree.fromstring("<body><p/><p>Key points.</p></body>")
    body[0].text = date
    _drop_leading_date(body)
    assert lxml.etree.tostring(body, encoding="unicode") == (
        "<body><p>Key points.</p></body>"
    )


def test_date_after_the_first_block_or_in_a_sentence_is_kept():
    body = lxml.etree.fromstring(
        "<body><p>On November 3, 2026 the actor struck.</p>"
        "<p>November 4, 2026</p></body>"
    )
    before = lxml.etree.tostring(body, encoding="unicode")
    _drop_leading_date(body)
    assert lxml.etree.tostring(body, encoding="unicode") == before
    heading_first = lxml.etree.fromstring(
        "<body><head>Timeline</head><p>November 3, 2026</p></body>"
    )
    before = lxml.etree.tostring(heading_first, encoding="unicode")
    _drop_leading_date(heading_first)
    assert lxml.etree.tostring(heading_first, encoding="unicode") == before


def test_an_expandable_box_with_content_is_unfolded():
    document = lxml.html.fromstring(
        "<div><h2>Vulnerabilities</h2>"
        '<div class="etb-toggle-wrapper"><a href="#">Expand All +</a></div>'
        '<div class="c-expandable-textbox etb">'
        '<div class="c-expandable-textbox__title">CVE-2026-1</div>'
        '<div class="c-expandable-textbox__body">A short summary.</div>'
        '<div class="c-expandable-textbox-morebutton-wrapper">'
        '<a class="c-expandable-textbox-morebutton" href="#">Read More</a></div>'
        '<div class="c-expandable-textbox__body2"><p>Fixed in 1.2.</p></div>'
        "</div></div>"
    )
    assert _open_expandable_blocks(document) == 1
    html = lxml.html.tostring(document, encoding="unicode")
    assert "expand" not in html.lower()
    assert "Read More" not in html
    assert "<h3>CVE-2026-1</h3>" in html
    assert "<p>A short summary.</p>" in html
    assert "Fixed in 1.2." in html


def test_an_empty_expand_control_is_left_alone():
    # A code viewer's "Expand Code" button: no content, nothing to unfold.
    markup = (
        '<div><div class="crayon-button crayon-expand-button" title="Expand Code">'
        '<div class="crayon-button-icon"></div></div><p>Text.</p></div>'
    )
    document = lxml.html.fromstring(markup)
    assert _open_expandable_blocks(document) == 0
    assert lxml.html.tostring(document, encoding="unicode") == markup


def test_a_repeated_product_run_of_a_box_is_dropped():
    document = lxml.html.fromstring(
        '<div><div class="expandable"><h4>2 Affected Products</h4>'
        "<hr><h5>Product A</h5><p>Fix 1</p>"
        "<hr><h5>Product B</h5><p>Fix 2</p>"
        "<hr><h5>Product A</h5><p>Fix 1</p>"
        "<hr><h6>Additional Metrics</h6></div></div>"
    )
    _open_expandable_blocks(document)
    text = document.text_content()
    assert text.count("Product A") == 1
    assert "Product B" in text and "Additional Metrics" in text


def test_finds_the_reference_written_by_the_rss_ingestion():
    report = {"name": NAME, "external_references": [OTHER_REFERENCE, RSS_REFERENCE]}
    assert find_article_reference(report, False) == RSS_REFERENCE


def test_refuses_a_report_without_an_rss_reference():
    report = {"name": NAME, "external_references": [OTHER_REFERENCE]}
    with pytest.raises(ValueError):
        find_article_reference(report, False)
    assert find_article_reference(report, True) == OTHER_REFERENCE


def test_refuses_a_report_with_several_references_when_none_is_rss():
    report = {"name": NAME, "external_references": [OTHER_REFERENCE] * 2}
    with pytest.raises(ValueError):
        find_article_reference(report, True)


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1"]
)
def test_refuses_internal_addresses(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_: [(family, 0, 0, "", (address, 0))]
    )
    with pytest.raises(FetchError):
        check_public_url("https://feed-controlled.example.com/post")


def test_refuses_other_schemes():
    with pytest.raises(FetchError):
        check_public_url("file:///etc/passwd")


def test_accepts_a_longer_article_with_the_same_title():
    verdict = judge(_article("word " * 400), NAME, "teaser " * 20, 500, 1.5, 0.6)
    assert verdict.accepted


def test_never_replaces_a_full_text_with_less():
    verdict = judge(_article("word " * 400), NAME, "full " * 1000, 500, 1.5, 0.6)
    assert not verdict.accepted


def test_rejects_an_anti_bot_page():
    text = "Just a moment... Checking your browser before accessing. " * 20
    verdict = judge(_article(text, title="Just a moment..."), NAME, "", 500, 1.5, 0.6)
    assert not verdict.accepted
    assert "blocked" in verdict.reason


def test_rejects_another_page():
    article = _article(
        "word " * 400, title="Our blog", url="https://blog.example.com/archive"
    )
    assert not judge(article, NAME, "", 500, 1.5, 0.6).accepted


def test_matches_a_generic_page_title_on_the_text():
    article = _article(f"Avis du CERT-FR. Objet : {NAME}. " + "word " * 400)
    article.title = "Avis du CERT-FR"
    assert article_match(f"{NAME} (19 octobre 2026)", article) >= 0.6


def test_matches_a_renamed_post_on_its_url_slug():
    article = _article("word " * 400, title="A completely new headline")
    assert article_match(NAME, article) == 1.0


def test_fills_an_empty_content_whatever_the_description():
    # The description is never touched, so an empty content replaces nothing
    verdict = judge(_article("word " * 400), NAME, "", 500, 1.5, 0.6)
    assert verdict.accepted


def test_keeps_tables_nested_in_wrapper_divs():
    sha256 = "3768f470934a111f1c3e3d098eb1392a3cb6f3e298ef5fd2a6309e6a98ee1e18"
    paragraphs = "".join(
        f"<p>Paragraph {i} of the analysis of the botnet and its operators.</p>"
        for i in range(30)
    )
    table = (
        "<table><tr><td><p><span>Tool</span></p></td><td><p>SHA256</p></td></tr>"
        f"<tr><td><p><span>XCPE</span></p></td><td><p>{sha256}</p></td></tr></table>"
    )
    wrapped = '<div style="overflow-x:auto">' * 12 + table + "</div>" * 12
    html = (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        f"{paragraphs}<h3>Indicators of Compromise</h3>{wrapped}"
        f"<p>Closing words of the article.</p></article></body></html>"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert "<table" in article.html
    assert sha256 in article.html


def test_keeps_indicators_listed_one_per_div():
    paragraphs = "".join(
        f"<p>Paragraph {i} of the report on the phishing campaign and its loaders.</p>"
        for i in range(30)
    )
    indicators = (
        "<section><span>MD5</span><div><div>"
        "<div>0585a54a7edc2b8d84de952c748b62d8</div>"
        "<div>05c510fc70d4bdeba2253d563720ff24</div></div></div>"
        "<span>IP</span><div><div><div>103[.]81[.]116[.]10</div></div></div>"
        "<span>URL</span><div><div><div>hxxps[:]//link24[.]kr/3CQmvGA</div>"
        "</div></div></section>"
    )
    html = (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        f"{paragraphs}{indicators}</article></body></html>"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    for indicator in (
        "0585a54a7edc2b8d84de952c748b62d8",
        "103[.]81[.]116[.]10",
        "hxxps[:]//link24[.]kr/3CQmvGA",
    ):
        assert indicator in article.html


def test_keeps_tables_inside_embed_blocks():
    paragraphs = "".join(
        f"<p>Paragraph {i} of the hunt for the command and control servers.</p>"
        for i in range(30)
    )
    embed = (
        '<div class="w-embed"><!-- IOC table --><link href="https://fonts.example/x"'
        ' rel="stylesheet"><style>.ioc { color: red; }</style>'
        '<div class="ioc-wrap"><table class="ioc"><thead><tr><th>C2 IP</th>'
        "<th>First Seen</th></tr></thead><tbody><tr><td>194.87.128.243</td>"
        "<td>2026-02-07</td></tr></tbody></table></div></div>"
    )
    html = (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        f"{paragraphs}<h4>Indicators of Compromise</h4>{embed}</article></body></html>"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert "<table" in article.html
    assert "194.87.128.243" in article.html


# The shape of a vendor blog post whose headings carry in-page anchors: an
# <a id> or <a name> with no href before the heading text.
ANCHORED_POST = (
    f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
    + "".join(
        f"<p>Paragraph {i} of the analysis of the intrusion and its tooling.</p>"
        for i in range(20)
    )
    + '<h2><a id="overview"></a>Overview</h2>'
    + "<p>The operators gained access through an unpatched appliance.</p>"
    + '<h3><a name="tooling"></a>Tooling</h3>'
    + "<p>They deployed a loader described in "
    + '<a href="https://intel.example.org/loader">this analysis</a>.</p>'
    + '<h2><a href="#iocs">Indicators of Compromise</a></h2>'
    + "<ul><li>194.87.128.243</li><li>malicious-domain.example</li></ul>"
    + "<p>Closing words of the article.</p></article></body></html>"
)

_NON_VOID_SELF_CLOSED = re.compile(
    r"<(?!(?:area|base|br|col|embed|hr|img|input|link|meta|source|track|wbr)\b)"
    r"[a-z][a-z0-9]*\b[^>]*/>",
    re.IGNORECASE,
)


def test_drops_empty_heading_anchors():
    article = extract_article(RSS_REFERENCE["url"], ANCHORED_POST)
    assert "<h2>Overview</h2>" in article.html
    assert "<h3>Tooling</h3>" in article.html
    assert '<a href=""' not in article.html
    assert not _NON_VOID_SELF_CLOSED.search(article.html)


def test_drops_fragment_links_and_keeps_real_links():
    article = extract_article(RSS_REFERENCE["url"], ANCHORED_POST)
    assert '<a href="https://intel.example.org/loader">this analysis</a>' in (
        article.html
    )
    assert 'href="#' not in article.html
    assert "Indicators of Compromise" in article.html
    assert "194.87.128.243" in article.html


def test_keeps_an_explicit_link_to_a_fragment_of_the_site_root():
    html = ANCHORED_POST.replace(
        "<p>Closing words of the article.</p>",
        '<p>See <a href="https://blog.example.com/#about">the team</a>.</p>'
        "<p>Closing words of the article.</p>",
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert 'href="https://blog.example.com/#about"' in article.html
    assert "blog.example.com#iocs" not in article.html
    assert "blog.example.com/#iocs" not in article.html


def test_never_self_closes_an_element():
    html = (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        + "".join(
            f"<p>Paragraph {i} of the report on the campaign.<span></span></p>"
            for i in range(20)
        )
        + "<table><tr><td></td><td>2026-02-07</td></tr></table>"
        + "<p>Closing words.</p></article></body></html>"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert not _NON_VOID_SELF_CLOSED.search(article.html)


# A hunting query shown by a syntax highlighter: the second line is
# indented, the third is empty.
QUERY = [
    "config case_sensitive = false",
    "    | dataset = xdr_data",
    "",
    '| filter action_process_image_name ~= "php"',
]


def _post(block: str, after: str = "") -> str:
    return (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        + "".join(
            f"<p>Paragraph {i} of the threat brief and its hunting queries.</p>"
            for i in range(20)
        )
        + f"<h2>Hunting queries</h2>{block}{after}"
        + "<p>Closing words of the article.</p></article></body></html>"
    )


def _crayon(lines: list[str]) -> str:
    """Crayon (WordPress): a <div> per number, a <div> per line of code."""
    numbers = "".join(
        f'<div class="crayon-num" data-line="c-{n}">{n}</div>'
        for n in range(1, len(lines) + 1)
    )
    code = "".join(
        f'<div class="crayon-line" id="c-{n}">'
        + (
            "&nbsp;"
            if not line
            else line.replace(" ", '<span class="crayon-h"> </span>', 1)
        )
        + "</div>"
        for n, line in enumerate(lines, 1)
    )
    return (
        '<div class="crayon-syntax"><div class="crayon-main">'
        '<table class="crayon-table"><tbody><tr class="crayon-row">'
        f'<td class="crayon-nums"><div class="crayon-nums-content">{numbers}</div></td>'
        f'<td class="crayon-code"><div class="crayon-pre">{code}</div></td>'
        "</tr></tbody></table></div></div>"
    )


def _pygments(lines: list[str]) -> str:
    """Pygments / SyntaxHighlighter: the numbers and the code in two <pre>."""
    numbers = "\n".join(str(n) for n in range(1, len(lines) + 1))
    code = "\n".join(f'<span class="k">{line[:6]}</span>{line[6:]}' for line in lines)
    return (
        '<div class="highlight"><table class="highlighttable"><tr>'
        f'<td class="linenos"><div class="linenodiv"><pre>{numbers}</pre></div></td>'
        f'<td class="code"><div class="highlight"><pre>{code}\n</pre></div></td>'
        "</tr></table></div>"
    )


def _github(lines: list[str]) -> str:
    """GitHub-style blob table: one row per line, the number in an attribute."""
    rows = "".join(
        f'<tr><td id="L{n}" class="blob-num" data-line-number="{n}"></td>'
        f'<td class="blob-code">{line}</td></tr>'
        for n, line in enumerate(lines, 1)
    )
    return f'<table class="highlight"><tbody>{rows}</tbody></table>'


# The connector writes every code element <code translate="no">, so pycti's
# import does not rewrite it as markdown backticks.
CODE = '<code translate="no">'


def _code_blocks(html: str) -> list[str]:
    return re.findall(r'<pre><code translate="no">(.*?)</code></pre>', html, re.DOTALL)


@pytest.mark.parametrize("markup", [_crayon, _pygments, _github])
def test_turns_a_line_numbered_code_table_into_one_code_block(markup):
    article = extract_article(RSS_REFERENCE["url"], _post(markup(QUERY)))
    blocks = _code_blocks(article.html)
    assert len(blocks) == 1
    assert unescape(blocks[0]) == "\n".join(QUERY)
    assert "<table" not in article.html
    assert "<p>1</p>" not in article.html


def test_keeps_each_code_block_of_a_page_apart():
    """A threat brief with two hunting queries of 117 and 12 lines."""
    first = (QUERY * 30)[:117]
    second = ["dataset = panw_ngfw_threat_raw", '  | filter sub_type = "vuln"'] * 6
    article = extract_article(
        RSS_REFERENCE["url"], _post(_crayon(first), _crayon(second))
    )
    blocks = [unescape(block) for block in _code_blocks(article.html)]
    assert blocks == ["\n".join(first), "\n".join(second)]
    assert "<p>117</p>" not in article.html


def test_keeps_a_table_whose_first_column_counts_the_rows():
    table = (
        "<table><tr><th>#</th><th>Indicator</th></tr>"
        "<tr><td>1</td><td>194.87.128.243</td></tr>"
        "<tr><td>2</td><td>malicious-domain.example</td></tr>"
        "<tr><td>3</td><td>3768f470934a111f1c3e3d098eb1392a</td></tr></table>"
    )
    article = extract_article(RSS_REFERENCE["url"], _post(table))
    assert "<table" in article.html
    assert "194.87.128.243" in article.html
    assert not _code_blocks(article.html)


def test_keeps_a_two_cell_table_whose_numbers_do_not_match_the_code():
    table = (
        "<table><tr><td>1<br>2<br>3</td>"
        "<td>194.87.128.243<br>malicious-domain.example</td></tr></table>"
    )
    article = extract_article(RSS_REFERENCE["url"], _post(table))
    assert "194.87.128.243" in article.html
    assert not _code_blocks(article.html)


def test_keeps_an_unmarked_two_cell_table_whose_numbers_match_its_lines():
    """Same shape as a gutter table, but no highlighter class and no <pre>."""
    table = (
        "<table><tr><td>1<br>2</td>"
        '<td><a href="https://malicious-domain.example/">194.87.128.243</a>'
        "<br><b>malicious-domain.example</b></td></tr></table>"
    )
    article = extract_article(RSS_REFERENCE["url"], _post(table))
    assert "194.87.128.243" in article.html
    assert "malicious-domain.example" in article.html
    assert not _code_blocks(article.html)


def test_keeps_an_unmarked_table_with_line_number_attributes():
    rows = "".join(
        f'<tr><td data-line-number="{n}"></td><td>{value}</td></tr>'
        for n, value in enumerate(
            ["194.87.128.243", "malicious-domain.example", "3768f470934a"], 1
        )
    )
    article = extract_article(RSS_REFERENCE["url"], _post(f"<table>{rows}</table>"))
    assert "194.87.128.243" in article.html
    assert not _code_blocks(article.html)


HASH = "de8d4e2bd3a6a3ab9e22e19c6c1c4f8f5e1c7a7f2c5a1e3b2d9f8e7c6b5aabf4"


def _tables(html: str) -> list[list[list[tuple[str, str]]]]:
    """Each table of the HTML: its rows, each a list of (cell tag, text)."""
    document = lxml.html.fromstring(html)
    return [
        [
            [(cell.tag, cell.text_content().strip()) for cell in row]
            for row in table.iter("tr")
        ]
        for table in document.iter("table")
    ]


def test_turns_a_markdown_pipe_paragraph_into_a_table():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            '<p>| <a href="https://msrc.example.com/CVE-2026-1">CVE-2026-1</a>'
            " | Title one | <em>Detected</em> | 9.0 |\n"
            '| <a href="https://msrc.example.com/CVE-2026-2">CVE-2026-2</a>'
            " | Title two | N/A | 7.5 |</p>"
        ),
    )
    assert "| " not in _section(article.html)
    assert _tables(article.html) == [
        [
            [("td", "CVE-2026-1"), ("td", "Title one"), ("td", "Detected")]
            + [("td", "9.0")],
            [("td", "CVE-2026-2"), ("td", "Title two"), ("td", "N/A")]
            + [("td", "7.5")],
        ]
    ]
    assert '<td><a href="https://msrc.example.com/CVE-2026-1">CVE-2026-1</a></td>' in (
        article.html
    )
    assert "<td><i>Detected</i></td>" in article.html


def test_turns_the_line_before_a_separator_into_a_header_row():
    article = extract_article(
        RSS_REFERENCE["url"], _post("<p>| A | B |\n|---|:---:|\n| 1 | 2 |</p>")
    )
    assert _tables(article.html) == [
        [[("th", "A"), ("th", "B")], [("td", "1"), ("td", "2")]]
    ]


def test_a_pipe_in_inline_code_is_not_a_cell_separator():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post("<p>| <code>a|b</code> | c |\n| d | e |</p>"),
    )
    assert _tables(article.html) == [
        [[("td", "a|b"), ("td", "c")], [("td", "d"), ("td", "e")]]
    ]
    assert f"<td>{CODE}a|b</code></td>" in article.html


def test_an_escaped_pipe_is_a_literal_pipe_of_the_cell():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post("<p>| a \\| b | c |\n| d | e |</p>"),
    )
    assert _tables(article.html) == [
        [[("td", "a | b"), ("td", "c")], [("td", "d"), ("td", "e")]]
    ]


def test_a_pipe_after_an_escaped_backslash_is_a_cell_separator():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post("<p>| C:\\\\ | c |\n| d \\\\\\| e | f |</p>"),
    )
    assert _tables(article.html) == [
        [[("td", "C:\\"), ("td", "c")], [("td", "d \\| e"), ("td", "f")]]
    ]


@pytest.mark.parametrize(
    "block",
    [
        "<p>Chain the commands with a | b to read the output.</p>",
        "<p>| one cell |\n| other |</p>",
        "<p>| a | b |\n| c | d | e |</p>",
        "<p>| a | b |\nand some prose after the rows.</p>",
    ],
)
def test_leaves_a_paragraph_that_is_not_a_pipe_table(block):
    article = extract_article(RSS_REFERENCE["url"], _post(block))
    assert "<table" not in article.html
    # The paragraph is kept as text (its line breaks joined, as before).
    text = " ".join(lxml.html.fromstring(block).text_content().split())
    assert f"<p>{text}</p>" in unescape(article.html)


def test_leaves_pipe_lines_of_a_code_block():
    article = extract_article(
        RSS_REFERENCE["url"], _post("<pre><code>| a | b |\n| c | d |</code></pre>")
    )
    assert "<table" not in article.html
    assert _code_blocks(article.html) == ["| a | b |\n| c | d |"]


def test_drops_a_heading_whose_section_held_only_images():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            "<p>Queries of the brief.</p>"
            '<h2>Summary charts</h2><p><img src="https://cdn.example.com/a.png"></p>'
            '<span><img src="https://cdn.example.com/b.png"></span>'
            "<h2>Summary tables</h2><h3>Apps</h3><p>Apps text.</p>"
        ),
    )
    assert "Summary charts" not in article.html
    assert "<h2>Summary tables</h2>" in article.html
    assert "<h3>Apps</h3>" in article.html
    assert "<h2>Hunting queries</h2>" in article.html


@pytest.mark.parametrize(
    ("markup", "kept"),
    [
        ("<h2>A</h2><p>x</p><h2>B</h2>", ["A"]),
        ("<h2>A</h2><h3>B</h3><h2>C</h2><p>x</p>", ["C"]),
        ("<h2>A</h2><h3>B</h3><p>x</p><h2>C</h2>", ["A", "B"]),
        ("<h2>A</h2><div><p>x</p></div>", ["A"]),
        ("<h2>A</h2>tail text<h2>B</h2><p>x</p>", ["A", "B"]),
    ],
)
def test_drops_only_the_headings_with_nothing_under_them(markup, kept):
    tree = lxml.html.fromstring(f"<div>{markup}</div>")
    _drop_empty_headings(tree)
    assert [heading.text for heading in tree.xpath("//h2|//h3")] == kept
    assert "x" in tree.text_content()


DRIVERS = [
    "Geopolitical tensions",
    "Commercial incentives",
    "Open-weight models",
    "Compute availability",
    "Talent mobility",
    "Regulatory gaps",
]


def _driver_card(title: str) -> str:
    """A card list item as the NCSC report lays it out: an icon and a
    heading, with an empty rich-text block under the heading."""
    return (
        '<li class="flex gap-fl-md items-start">'
        '<span><div><svg><use href="#icon-chevron-right-thick"></use></svg></div>'
        "</span><div>"
        f'<h3 class="h4 font-semibold mb-0">{title}</h3>'
        '<div><div data-component-id="lakes:wysiwyg" class="c-wysiwyg"></div></div>'
        "</div></li>"
    )


DRIVER_CARDS = (
    "<h2>Possible drivers</h2>"
    + "<ul>"
    + "".join(_driver_card(title) for title in DRIVERS)
    + "</ul>"
    + "<h2>Scenarios</h2><ul>"
    + "<li><h3>Scenario one</h3><p>Scenario one text.</p></li>"
    + "<li><h3>Scenario two</h3><p>Scenario two text.</p></li>"
    + "</ul>"
)


def test_keeps_the_headings_of_a_card_list():
    tree = lxml.html.fromstring(f"<div>{DRIVER_CARDS}</div>")
    _drop_empty_headings(tree)
    assert [heading.text for heading in tree.xpath("//h3")][:6] == DRIVERS
    assert [heading.text for heading in tree.xpath("//h2")] == [
        "Possible drivers",
        "Scenarios",
    ]


@pytest.mark.parametrize("tag", ["li", "dd", "td"])
def test_a_heading_inside_item_content_is_never_dropped(tag):
    parent = {"li": "ul", "dd": "dl", "td": "table><tr"}[tag]
    close = {"li": "ul", "dd": "dl", "td": "tr></table"}[tag]
    tree = lxml.html.fromstring(
        f"<div><{parent}><{tag}><h3>A</h3></{tag}><{tag}><h3>B</h3></{tag}>"
        f"</{close}><h2>C</h2><p>x</p></div>"
    )
    _drop_empty_headings(tree)
    assert [heading.text for heading in tree.xpath("//h2|//h3")] == ["A", "B", "C"]


def test_extracts_a_card_list_with_its_titles_and_no_empty_item():
    article = extract_article(RSS_REFERENCE["url"], _post(DRIVER_CARDS))
    assert "<li> </li>" not in article.html
    assert not re.search(r"<li>\s*</li>", article.html)
    for title in DRIVERS:
        assert title in article.html
    assert "Scenario one text." in article.html


def test_still_drops_a_section_heading_with_only_images_after_a_card_list():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            DRIVER_CARDS
            + '<h2>Summary charts</h2><p><img src="https://cdn.example.com/a.png"></p>'
            + "<h2>Summary tables</h2><p>Tables text.</p>"
        ),
    )
    assert "Summary charts" not in article.html
    assert "Summary tables" in article.html
    for title in DRIVERS:
        assert title in article.html


def test_drops_the_list_items_left_empty():
    tree = lxml.html.fromstring(
        "<div><ul><li> </li><li>kept</li></ul><ol><li> </li><li></li></ol>"
        "<p>after</p></div>"
    )
    assert _drop_empty_list_items(tree) == 3
    assert [item.text for item in tree.iter("li")] == ["kept"]
    assert tree.find("ol") is None
    assert "after" in tree.text_content()


def _section(html: str) -> str:
    """The extracted HTML between the code section's heading and the end."""
    return html[html.index("<h2>Hunting queries</h2>") : html.index("Closing words")]


def test_keeps_inline_code_of_a_paragraph_inline():
    article = extract_article(
        RSS_REFERENCE["url"], _post(f"<p>(SHA256 hash: <code>{HASH}</code>)</p>")
    )
    assert f"<p>(SHA256 hash: {CODE}{HASH}</code>)</p>" in article.html
    assert "<pre" not in _section(article.html)


def test_keeps_two_inline_codes_in_one_paragraph():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            "<p>from the default web user <code>www-data</code> to <code>root</code></p>"
        ),
    )
    assert (
        f"<p>from the default web user {CODE}www-data</code> to {CODE}root</code></p>"
        in article.html
    )
    assert "<pre" not in _section(article.html)


def test_keeps_inline_code_in_table_cells_and_list_items():
    table = (
        "<table><tr><th>Function</th><th>File</th></tr>"
        "<tr><td><code>exec()</code></td><td><code>a.dll</code></td></tr>"
        "<tr><td><code>system()</code></td><td><code>b.exe</code></td></tr></table>"
        "<ul><li>run <code>whoami</code> first</li><li><code>ls</code></li></ul>"
    )
    article = extract_article(RSS_REFERENCE["url"], _post(table))
    section = _section(article.html)
    assert "<table>" in section
    for value in ("exec()", "a.dll", "system()", "b.exe"):
        assert f"<td>{CODE}{value}</code></td>" in section
    assert f"<li>run {CODE}whoami</code> first</li>" in section
    assert f"<li>{CODE}ls</code></li>" in section
    assert "<pre" not in section


# Inline code with bold inside it (Huntress): trafilatura kept only the
# code's direct text, so the code came out empty with its bold text after
# it, and a code holding any element was taken for a code block.
@pytest.mark.parametrize("tag", ["strong", "b", "em", "i", "span"])
def test_inline_code_wrapping_formatting_stays_in_place(tag):
    block = (
        f"<p>PowerShell's <code><{tag}>Invoke-WebRequest</{tag}></code> (IWR for"
        " short) method, which sends HTTP and HTTPS requests to"
        f" <code><{tag}>hxxps[://]onerecoveryclick</{tag}></code><strong>.</strong></p>"
        f"<p>The script is then retrieved via the <code><{tag}>wget</{tag}></code>"
        " command and run.</p>"
        f"<ul><li>The attacker then launched <code><{tag}>go.bat</{tag}></code></li>"
        f"<li>It reached <code><{tag}>88[.]119[.]175[.]55</{tag}></code> twice</li></ul>"
    )
    article = extract_article(RSS_REFERENCE["url"], _post(block))
    section = _section(article.html)
    assert f"PowerShell's {CODE}Invoke-WebRequest</code> (IWR for short)" in section
    assert f"requests to {CODE}hxxps[://]onerecoveryclick</code>" in section
    assert f"via the {CODE}wget</code> command" in section
    assert re.search(
        rf"<li>The attacker then launched {re.escape(CODE)}go\.bat</code>\s*</li>",
        section,
    )
    assert f"<li>It reached {CODE}88[.]119[.]175[.]55</code> twice</li>" in section
    assert f"{CODE}</code>" not in section
    assert "<pre" not in section
    for value in ("Invoke-WebRequest", "wget", "go.bat", "onerecoveryclick"):
        assert section.count(value) == 1


def test_writes_a_code_block_as_pre_code_without_backticks():
    rule = 'rule X {\n  strings:\n    $a = "y"\n  condition:\n    $a\n}'
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            f"<pre><code>{rule}</code></pre><pre><code>Get-Process\nStop-Process</code></pre>"
        ),
    )
    blocks = [unescape(block) for block in _code_blocks(article.html)]
    assert blocks == [rule, "Get-Process\nStop-Process"]
    assert "`" not in _section(article.html)


def test_keeps_the_backticks_of_the_code_itself():
    article = extract_article(
        RSS_REFERENCE["url"],
        _post(
            "<pre><code>echo `whoami` &gt; out\ncat out</code></pre>"
            "<p>run <code>echo `id`</code> now</p>"
        ),
    )
    assert _code_blocks(article.html) == ["echo `whoami` &gt; out\ncat out"]
    assert f"<p>run {CODE}echo `id`</code> now</p>" in article.html


@pytest.mark.parametrize(
    "markup, code",
    [
        ("<pre>```yara\nrule X {\n}\n```</pre>", "rule X {\n}"),
        ("<pre><pre>```\nselect 1\nselect 2\n```</pre></pre>", "select 1\nselect 2"),
        ("<pre>`rule X { condition: true }`</pre>", "rule X { condition: true }"),
        ("<pre>``rule `X` {}``</pre>", "rule `X` {}"),
        ("<pre>```\nrule <b>X</b>\n```</pre>", "rule X"),
    ],
)
def test_drops_the_backtick_fence_around_a_code_block(markup, code):
    tree = lxml.html.fromstring(f"<div><h2>Code</h2>{markup}</div>")
    _restore_code_elements(tree)
    blocks = tree.xpath("//pre")
    assert len(blocks) == 1 and [child.tag for child in blocks[0]] == ["code"]
    assert blocks[0][0].text_content() == code


@pytest.mark.parametrize(
    "text",
    ["echo `id`", "`a` and `b`", "x = 1 # `", "``", "`"],
)
def test_keeps_backticks_that_do_not_fence_the_whole_code(text):
    tree = lxml.html.fromstring(f"<div><h2>Code</h2><pre>{text}\nline 2</pre></div>")
    _restore_code_elements(tree)
    assert tree.xpath("//pre/code")[0].text == f"{text}\nline 2"


def test_reads_a_deeply_nested_code_cell_without_recursion():
    """A code cell nested deeper than the recursion limit is still read."""
    cell = lxml.html.Element("td")
    node = lxml.etree.SubElement(cell, "div")
    for _ in range(sys.getrecursionlimit() * 2):
        node = lxml.etree.SubElement(node, "span")
    node.text = "select 1"
    lxml.etree.SubElement(cell, "div").text = "select 2"
    assert _code_lines(cell) == ["select 1", "select 2"]


# The shape of an Adobe AEM blog post: the article is a run of sibling
# div.text blocks, each holding one div.cmp-text, with figures between them,
# under the page's menus, related posts and footer.
AEM_URL = "https://www.example.com/en-us/blog/akira-ransomware-vpn-appliances/"


def _aem_block(index: int, paragraphs: int) -> str:
    return (
        '<div class="text text--blog-content">'
        f'<div class="cmp-text" id="text-{index:04d}" data-cmp-name="cmp-text-">'
        '<span style=" ">'
        + (f"<h2>Part {index}</h2>" if index else "")
        + "".join(
            f"<p>Block {index} paragraph {i}: the operators reused the VPN "
            "appliance access to stage their tooling before encryption.</p>"
            for i in range(paragraphs)
        )
        + "</span></div></div>"
    )


def _aem_page(sizes: list[int]) -> str:
    figures = (
        '<div class="image"><div class="cmp-image"><img src="https://cdn.example/f.png"'
        ' alt="Figure"><span class="cmp-image__title">Figure of the part</span>'
        "</div></div>"
    )
    menu = "".join(
        f'<li><a href="/en-us/blog/post-{i}/">Another post number {i} of the blog'
        "</a> Nov 0{i % 9 + 1}, 2026</li>"
        for i in range(40)
    )
    related = "".join(
        f'<div class="card"><a href="/en-us/blog/related-{i}/">Related post {i}'
        "</a><p>Short teaser of a related post.</p></div>"
        for i in range(3)
    )
    blocks = figures.join(_aem_block(i, size) for i, size in enumerate(sizes))
    return (
        f"<html><head><title>{NAME}</title></head><body>"
        f'<header><nav><ul class="menu">{menu}</ul></nav></header>'
        '<main><div class="aem-Grid">'
        f'<div class="headline"><h1>{NAME}</h1><p>November 04, 2026</p></div>'
        f'<div class="container-wp"><div class="cmp-container-wp">{blocks}</div></div>'
        f'<div class="relatedcontent">{related}</div>'
        "</div></main><footer><p>Copyright 2026. Privacy. Contact us.</p>"
        "</footer></body></html>"
    )


@pytest.mark.parametrize("sizes", [[4, 3, 9, 7], [10, 6, 5]])
def test_keeps_every_block_of_an_article_split_across_siblings(sizes):
    article = extract_article(AEM_URL, _aem_page(sizes))
    starts = [article.text.find(f"Block {i} paragraph 0:") for i in range(len(sizes))]
    assert -1 not in starts, starts
    assert starts == sorted(starts)
    last = len(sizes) - 1
    assert f"Block {last} paragraph {sizes[last] - 1}:" in article.text
    assert "cmp-text" not in article.html
    assert "data-report-article-body" not in article.html
    assert ' id="' not in article.html and " class=" not in article.html
    assert "Another post number" not in article.text
    assert judge(article, NAME, "", 500, 1.5, 0.6).accepted


def test_leaves_a_single_block_article_unchanged():
    page = _aem_page([12])
    article = extract_article(AEM_URL, page)
    assert article.body_length == 0
    assert "Block 0 paragraph 11:" in article.text


def test_refuses_an_extraction_that_kept_part_of_the_article_body():
    article = _article("word " * 400)
    article.body_length = 5000
    verdict = judge(article, NAME, "", 500, 1.5, 0.6)
    assert not verdict.accepted
    assert "partial article" in verdict.reason


def test_retries_on_the_article_body_when_the_extraction_is_partial(monkeypatch):
    from connector import article as module

    extract = module._extract
    calls = []

    def first_partial(html, url):
        calls.append(html)
        document = extract(html, url)
        if len(calls) == 1:
            # Keep the first paragraph only, as trafilatura did on such pages
            for paragraph in list(document.body.iter("p"))[1:]:
                paragraph.getparent().remove(paragraph)
        return document

    monkeypatch.setattr(module, "_extract", first_partial)
    article = extract_article(AEM_URL, _aem_page([4, 3, 9, 7]))
    assert len(calls) == 2
    assert "Block 3 paragraph 6:" in article.text
    assert article.title == NAME


def test_refuses_a_connection_that_lands_on_an_internal_address(monkeypatch):
    """DNS rebinding: the check before the request passed, the socket did not."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>internal</body></html>")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr("connector.article.check_public_url", lambda url: None)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)
    try:
        with pytest.raises(FetchError, match="non-public"):
            fetch_html(f"http://127.0.0.1:{server.server_port}/", "test", 5, 1000)
    finally:
        server.shutdown()


PAID = (
    "https://ads.example.net/lp?utm_source=display_network&amp;utm_medium=paid_display"
)
PARTNER = "https://partner.example.org/post?utm_source=blog&amp;utm_medium=3rd-party"


@pytest.mark.parametrize(
    ("href", "paid"),
    [
        ("https://a.example/?utm_medium=paid_display", True),
        ("https://a.example/?utm_medium=paid_social&utm_source=x", True),
        ("https://a.example/?utm_medium=Paid", True),
        ("https://a.example/?utm_source=display_network", True),
        ("https://a.example/?utm_medium=3rd-party", False),
        ("https://a.example/?utm_medium=referral", False),
        ("https://a.example/?utm_source=blog&utm_medium=display", False),
        ("https://a.example/paid_display", False),
        ("", False),
        (None, False),
    ],
)
def test_tells_paid_advertising_links(href, paid):
    assert _is_paid_link(href) is paid


def _ad_post(ad: str, closing: str = "Closing words of the article.") -> str:
    return (
        f"<html><head><title>{NAME}</title></head><body><article><h1>{NAME}</h1>"
        + "".join(
            f"<p>Paragraph {i} of the report on the ransomware campaign.</p>"
            for i in range(20)
        )
        + f"<p>{closing}</p>{ad}</article></body></html>"
    )


def test_drops_a_paid_ad_callout_inside_the_article():
    ad = (
        f'<div class="callout"><div class="media"><a href="{PAID}"></a></div>'
        f'<div class="text"><h2><a href="{PAID}">Try our scanner today.</a></h2>'
        "<p>Our agents find what your tools miss.</p>"
        f'<a class="cta" href="{PAID}">Start your free scan.</a></div></div>'
    )
    article = extract_article(RSS_REFERENCE["url"], _ad_post(ad))
    assert "Try our scanner" not in article.text
    assert "Our agents find" not in article.text
    assert "Start your free scan" not in article.text
    assert "ads.example.net" not in article.html
    assert article.text.rstrip().endswith("Closing words of the article.")
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


def test_drops_a_paid_heading_and_its_promo_siblings_without_a_container():
    ad = (
        f'<h2><a href="{PAID}">Try our scanner today.</a></h2>'
        "<p>Our agents find what your tools miss.</p>"
        f'<p><a href="{PAID}">Start your free scan.</a></p>'
        "<p>Last words written by the author.</p>"
    )
    html = _ad_post("").replace(
        "<p>Closing words of the article.</p>",
        f"<p>Closing words of the article.</p>{ad}",
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert "Try our scanner" not in article.text
    assert "Our agents find" not in article.text
    assert "Start your free scan" not in article.text
    assert "Last words written by the author." in article.text


def test_keeps_a_paragraph_with_a_non_paid_tracked_link():
    closing = f'Read the <a href="{PARTNER}">partner analysis</a> of the loader.'
    article = extract_article(RSS_REFERENCE["url"], _ad_post("", closing))
    assert "partner analysis" in article.text
    assert "partner.example.org/post?utm_source=blog" in article.html


def test_keeps_an_article_paragraph_that_holds_a_paid_link():
    closing = (
        "The loader was spread through a malvertising campaign that bought "
        f'<a href="{PAID}">this display ad</a> on several news sites.'
    )
    article = extract_article(RSS_REFERENCE["url"], _ad_post("", closing))
    assert "malvertising campaign" in article.text
    assert "on several news sites." in article.text


REVIEW = "https://reviews.example.net/software/example-antivirus-review/"


def _promo_post(tail: str, closing: str = "Closing words of the article.") -> str:
    return (
        f"<html><head><title>{NAME}</title></head><body><h1>{NAME}</h1>"
        '<article><div class="entry-content">'
        + "".join(
            f"<p>Paragraph {i} of the report on the ransomware campaign.</p>"
            for i in range(20)
        )
        + f"<p>{closing}</p>{tail}</div></article></body></html>"
    )


def test_drops_the_publisher_promotion_block_that_ends_the_article():
    promo = (
        '<hr class="separator"><div class="columns">'
        f'<div class="column"><figure><a href="{REVIEW}"></a></figure></div>'
        '<div class="column"><h3>"One of the best suites on the planet."</h3>'
        f'<p>According to Reviews. <a href="{REVIEW}">Read their review</a> '
        '<a href="https://www.example.com/premium">Get premium</a></p></div>'
        '<div class="column"></div></div><hr class="separator">'
    )
    article = extract_article(RSS_REFERENCE["url"], _promo_post(promo))
    assert "best suites" not in article.text
    assert "Read their review" not in article.text
    assert "example.com/premium" not in article.html
    assert "reviews.example.net" not in article.html
    assert "<hr" not in article.html
    assert article.text.rstrip().endswith("Closing words of the article.")
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


def test_keeps_a_last_paragraph_citing_the_publisher_product_page():
    closing = (
        "Customers of the vendor can check their exposure with the "
        '<a href="https://www.example.com/products/scanner">scanner</a> '
        "described in the advisory before patching."
    )
    article = extract_article(RSS_REFERENCE["url"], _promo_post("", closing))
    assert "before patching." in article.text
    assert "example.com/products/scanner" in article.html


def test_keeps_a_promotion_like_block_in_the_middle_of_the_article():
    promo = '<p><a href="https://www.example.com/premium">Get premium</a></p>'
    html = _promo_post("").replace("<p>Paragraph 10 of", f"{promo}<p>Paragraph 10 of")
    # trafilatura drops a link-only line by itself: _prepare must keep it.
    assert "Get premium" in _prepare(html, RSS_REFERENCE["url"])


@pytest.mark.parametrize(
    "tail",
    [
        # A link to another site that is not a review of the publisher.
        '<p><a href="https://www.example.com/premium">Get premium</a> '
        '<a href="https://partner.example.org/blog/post">partner</a></p>',
        # An indicator inside.
        '<p><a href="https://www.example.com/download">Download</a> '
        "192.168.10.20</p>",
        # A list inside.
        '<div><ul><li><a href="https://www.example.com/pricing">Pricing</a>'
        "</li></ul></div>",
        # Only a review link, no commercial page of the site.
        f'<p><a href="{REVIEW}">Read the review</a></p>',
    ],
)
def test_keeps_a_trailing_block_that_is_not_only_promotion(tail):
    html = _promo_post(tail)
    assert _prepare(html, RSS_REFERENCE["url"]) == html


CTA_TEASER = "<p><strong>Browse like no one is watching.</strong> </p>"
CTA_PARAGRAPH = (
    "<p>Example VPN encrypts your connection and never logs what you do, so "
    "the next story you read does not have to feel personal. "
    '<a href="https://www.example.com/vpn">Try it free \u2192</a> </p>'
)


def test_drops_the_trailing_call_to_action_pair():
    tail = f'<hr class="wp-block-separator">{CTA_TEASER}{CTA_PARAGRAPH}'
    article = extract_article(RSS_REFERENCE["url"], _promo_post(tail))
    assert "Browse like no one" not in article.text
    assert "Try it free" not in article.text
    assert "example.com/vpn" not in article.html
    assert "<hr" not in article.html
    assert article.text.rstrip().endswith("Closing words of the article.")
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


@pytest.mark.parametrize(
    "anchor",
    ["Try it free \u2192", "Get started", "INSTALL NOW", "Learn more \u00bb"],
)
def test_drops_a_trailing_call_to_action_paragraph(anchor):
    tail = (
        "<p>Our product keeps you safe while you browse the web every day. "
        f'<a href="/browserguard">{anchor}</a></p>'
    )
    html = _promo_post(tail)
    prepared = _prepare(html, RSS_REFERENCE["url"])
    assert anchor not in prepared
    assert "Closing words of the article." in prepared


@pytest.mark.parametrize(
    "tail",
    [
        # A descriptive anchor to the product page inside a long sentence.
        "<p>Customers can check their exposure with the "
        '<a href="https://www.example.com/vpn">privacy VPN we described last '
        "week</a> before they travel.</p>",
        # A call to action to an article of the publisher's own section.
        "<p>Read the full story of the campaign on our blog. "
        '<a href="/blog/news/2026/12/campaign">Read more \u2192</a></p>',
        # A call to action to another site.
        "<p>The researchers published their tool. "
        '<a href="https://tools.example.org/scanner">Try it free \u2192</a></p>',
        # A call to action to a deep content page of the site.
        "<p>What is identity theft? "
        '<a href="/cybersecurity/basics/identity-theft">Get the basics</a></p>',
        # A file of the site (the report itself).
        '<p>The full report. <a href="/report.pdf">DOWNLOAD</a></p>',
    ],
)
def test_keeps_a_last_paragraph_that_is_not_a_call_to_action(tail):
    html = _promo_post(tail)
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def test_keeps_a_call_to_action_sentence_that_is_not_the_last_block():
    html = _promo_post("", CTA_PARAGRAPH[3:-5])
    html = html.replace("</div></article>", "<p>A last paragraph.</p></div></article>")
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def test_keeps_a_bold_paragraph_that_does_not_lead_into_a_call_to_action():
    html = _promo_post("", "<strong>Bold closing words of the article.</strong>")
    assert _prepare(html, RSS_REFERENCE["url"]) == html


PROMO_UNIT = (
    '<hr class="wp-block-separator"><div class="wp-block-columns">'
    '<div class="wp-block-column"><figure class="wp-block-image"><img src="/i.png">'
    "</figure></div>"
    '<div class="wp-block-column"><h3>Safer. Cleaner. Ad-free browsing.</h3></div>'
    '<div class="wp-block-column"><div class="mb-button"><p class="btn-main">'
    '<a href="https://www.example.com/browserguard">Install the guard</a></p>'
    '</div></div></div><hr class="wp-block-separator">'
)


def test_drops_a_promotion_unit_in_the_middle_of_the_article():
    html = _promo_post("").replace(
        "<p>Paragraph 10 of", f"{PROMO_UNIT}<p>Paragraph 10 of"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    assert "Safer. Cleaner." not in article.text
    assert "Install the guard" not in article.text
    assert "example.com/browserguard" not in article.html
    assert "<hr" not in article.html
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


@pytest.mark.parametrize(
    "unit",
    [
        # A genuine short section heading followed by its own paragraph.
        '<div class="section"><h3>Indicators</h3><p>The campaign used two '
        "servers.</p></div>",
        # A heading and a link to an article of the blog.
        '<div class="related"><h3>Related</h3>'
        '<p class="btn-main"><a href="/blog/news/2026/12/other">READ</a></p></div>',
        # Two headings: a section of the article, not a unit.
        '<div class="cols"><h3>First</h3><h3>Second</h3>'
        '<p class="btn-main"><a href="/browserguard">INSTALL</a></p></div>',
        # A paragraph of text beside the button.
        '<div class="cols"><h3>Protect yourself</h3><p>Turn on two-factor '
        'authentication.</p><p class="btn-main"><a href="/browserguard">'
        "INSTALL</a></p></div>",
    ],
)
def test_keeps_a_block_in_the_middle_that_is_not_a_promotion_unit(unit):
    html = _promo_post("").replace("<p>Paragraph 10 of", f"{unit}<p>Paragraph 10 of")
    assert _prepare(html, RSS_REFERENCE["url"]) == html


SLOGAN = "<strong>Scammers only need you to click once.</strong>"
IDENTITY = (
    '<a href="https://www.example.com/identity-theft-protection">Example Identity '
    "Theft Protection</a>"
)
HR = '<hr class="wp-block-separator">'
# The shapes of a closing promotion section, each after the last separator.
PROMO_SECTIONS = {
    "slogan_and_product_in_one_paragraph": (
        "<p><strong><strong>A private window can only do so much.</strong> <br>"
        f"<br></strong>Breaches, credit fraud. {IDENTITY} monitors for all of it "
        "and alerts you fast.</p>"
    ),
    "product_paragraph": (
        f"<p>{SLOGAN} </p><p>{IDENTITY} catches suspicious activity before it "
        "becomes a problem.</p>"
    ),
    "long_arrow_link": (
        "<p><strong>Stop threats before they can do any harm.</strong></p>"
        "<p>Example Browser Guard blocks phishing pages. Free, one click to install. "
        '<a href="/browserguard">Add it to your browser \u2192</a></p>'
    ),
    "button_to_the_product": (
        "<p><strong>Your address may already be for sale. </strong> </p>"
        "<p>Example Personal Data Remover finds your details and removes them.</p>"
        '<div class="mb-button"><p class="btn-main"><a href="/personal-data-remover">'
        '</a><a href="/personal-data-remover">SCAN NOW</a></p></div>'
    ),
    "button_to_another_host": (
        f"<p>{SLOGAN}</p><p>Example Mobile Security protects you from phishing.</p>"
        '<div class="kb-buttons-wrap"><a class="kb-button" '
        'href="https://app.example.com/AgCJ/grb5w2g1"><span>Try it now</span></a>'
        '</div><p><a id="_msocom_1"></a></p>'
    ),
    "heading_and_several_products": (
        "<h3><strong>Something feel off? Check it before you click. </strong> </h3>"
        "<p><strong>Example Scam Guard</strong> helps you analyze links.</p>"
        '<p>Available with <a href="/premium">Example Premium Security</a> and in the '
        '<a href="/mobile">Example app for iOS and Android</a>.</p>'
        '<p><a href="/solutions/scam-guard">Try it free \u2192</a> </p>'
    ),
    "columns": (
        '<div class="columns"><div><p><strong>What do criminals know about you?'
        "</strong></p><p>Use Example\u2019s free <strong>Digital Footprint scan "
        '</strong>to see it.</p><div class="mb-button"><p class="btn-main">'
        '<a href="/digital-footprint">SCAN NOW</a></p></div></div></div>'
    ),
}


@pytest.mark.parametrize("end", ["", HR])
@pytest.mark.parametrize("shape", PROMO_SECTIONS)
def test_drops_the_closing_promotion_section_as_a_whole(shape, end):
    html = _promo_post(f"{HR}{PROMO_SECTIONS[shape]}{end}")
    assert _prepare(html, RSS_REFERENCE["url"]) == _promo_post("")
    article = extract_article(RSS_REFERENCE["url"], html)
    assert article.text.rstrip().endswith("Closing words of the article.")
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


@pytest.mark.parametrize(
    "section",
    [
        # A dated update linking an advisory of the publisher.
        "<p><strong>Update, 12 December:</strong> the vendor published "
        '<a href="/advisories/2026-014">its advisory</a>.</p>',
        # The same, opened by a sentence that speaks to the reader.
        "<p><strong>You should patch your servers now.</strong> Example published "
        '<a href="/advisories/2026-014">Example Advisory 2026 014</a>.</p>',
        # Research and indicators of the publisher.
        "<p><strong>Indicators of compromise</strong></p><p>The full list is in "
        '<a href="/research/apt99-loader">our analysis of the loader</a>.</p>',
        "<p><strong>Check your network for these servers today.</strong></p>"
        "<p>Example Threat Intelligence keeps the list for your firewall: "
        '<a href="/threat-intelligence">Example Threat Intelligence</a>.</p>',
        # A product link beside a link to a page that is no product.
        f"<p>{SLOGAN} {IDENTITY} alerts you. Read "
        '<a href="/security/loader">how the loader works</a>.</p>',
        # A disclosure and a contact section.
        "<p><strong>Disclosure timeline</strong> We told the vendor on 3 March, see "
        '<a href="/security/disclosure">our policy</a>.</p>',
        "<p><strong>Do you have a sample for us?</strong> Send it to your contact at "
        '<a href="/threat-research">Example Threat Research</a>.</p>',
        # No lead-in, a label for a lead-in, a lead-in holding the link.
        f"<p>{IDENTITY} alerts you when your data leaks.</p>",
        f"<p><strong>Our recommendation</strong> {IDENTITY} alerts you.</p>",
        f"<p><strong>You can use {IDENTITY} for this.</strong></p>",
        # An editorial page, another site, no link at all.
        f"<p>{SLOGAN} {IDENTITY} alerts you, as "
        '<a href="/cybersecurity/basics/identity-theft">this guide</a> says.</p>',
        f"<p>{SLOGAN} {IDENTITY} alerts you, and so does "
        '<a href="https://www.example.org/monitor">this service</a>.</p>',
        f"<p>{SLOGAN} Example Browser Guard helps you.</p>",
        # A product of one word cannot be told from a page of the site.
        f'<p>{SLOGAN} <a href="/team">Example Team</a> looks after you.</p>',
        # It does not speak to the reader.
        f"<p><strong>The attackers sold the data twice.</strong> {IDENTITY} "
        "flagged both sales.</p>",
        # Data, an indicator, loose text.
        f"<p>{SLOGAN}</p><ul><li>{IDENTITY} alerts you.</li></ul>",
        f"<p>{SLOGAN} {IDENTITY} blocks 203.0.113.7 for you.</p>",
        f"<p>{SLOGAN} {IDENTITY} alerts you.</p> The editors.",
    ],
)
def test_keeps_a_closing_section_that_is_not_a_promotion(section):
    html = _promo_post(f"{HR}{section}")
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def test_keeps_the_text_of_a_closing_section_with_a_button_to_a_document():
    text = (
        "<p><strong>Are you running an affected version?</strong></p>"
        "<p>Example Security has the details your team needs.</p>"
    )
    button = (
        '<div class="mb-button"><p class="btn-main"><a href="/security/loader">'
        "See the affected versions</a></p></div>"
    )
    prepared = _prepare(_promo_post(f"{HR}{text}{button}"), RSS_REFERENCE["url"])
    assert f"{HR}{text}" in prepared


def test_keeps_a_product_paragraph_with_no_separator_before_it():
    html = _promo_post(PROMO_SECTIONS["slogan_and_product_in_one_paragraph"])
    assert _prepare(html, RSS_REFERENCE["url"]) == html


@pytest.mark.parametrize("before", ["", "<p>By the news desk, 12 December.</p>"])
def test_keeps_a_short_page_whose_body_follows_its_only_separator(before):
    html = (
        f'<html><body><h1>{NAME}</h1><article><div class="entry-content">{before}'
        f"{HR}{PROMO_SECTIONS['product_paragraph']}</div></article></body></html>"
    )
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def test_drops_no_promotion_unit_without_the_page_url():
    html = _promo_post("").replace(
        "<p>Paragraph 10 of", f"{PROMO_UNIT}<p>Paragraph 10 of"
    )
    assert _prepare(html) == html


def test_drops_no_trailing_block_without_the_page_url():
    promo = '<p><a href="https://www.example.com/premium">Get premium</a></p>'
    html = _promo_post(promo)
    assert _prepare(html) == html
    assert _prepare(html, RSS_REFERENCE["url"]) != html


def _card(slug: str, title: str, excerpt: str, site: str = "") -> str:
    return (
        f'<article class="card"><a href="{site}/{slug}"><img src="/i.png"></a>'
        f'<a href="{site}/{slug}"><h3>{title}</h3></a>'
        '<a href="/authors/jane">Jane Doe</a><time>December 1, 2026</time>'
        f"<p>{excerpt}</p></article>"
    )


CARDS = _card(
    "funding-round", "Our funding round", "We raised a Series B round today."
) + _card("new-scanner", "A new scanner", "Our scanner now covers containers.")


def _cards_post(after: str, body_extra: str = "") -> str:
    return (
        f"<html><head><title>{NAME}</title></head><body><h1>{NAME}</h1>"
        "<div><article>"
        + "".join(
            f"<p>Paragraph {i} of the report on the ransomware campaign.</p>"
            for i in range(20)
        )
        + f"{body_extra}<p>Closing words of the article.</p></article>"
        f"<aside><p>Table of contents</p></aside></div>{after}</body></html>"
    )


def test_drops_the_related_post_cards_after_the_article():
    html = _cards_post(
        f"<section><h2>Continue reading</h2><div>{CARDS}</div></section>"
    )
    article = extract_article(RSS_REFERENCE["url"], html)
    for text in (
        "Series B",
        "covers containers",
        "Our funding round",
        "Continue reading",
    ):
        assert text not in article.text
    assert article.text.rstrip().endswith("Closing words of the article.")
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


def test_drops_related_post_cards_listed_as_items():
    items = "".join(
        f'<li><a href="/post-{i}">Title of post {i}</a><p>Teaser of post {i}.</p></li>'
        for i in range(3)
    )
    prepared = _prepare(_cards_post(f"<ul>{items}</ul>"), RSS_REFERENCE["url"])
    assert "Teaser of post" not in prepared
    assert "Closing words of the article." in prepared


def test_keeps_a_related_reading_sentence_inside_the_article():
    sentence = (
        '<p>Related reading: <a href="/new-scanner">our post on the scanner</a> '
        "explains the detection.</p>"
    )
    article = extract_article(RSS_REFERENCE["url"], _cards_post("", sentence))
    assert "our post on the scanner" in article.text
    assert "/new-scanner" in article.html


@pytest.mark.parametrize(
    "after",
    [
        # One card is not a list.
        _card("funding-round", "Our funding round", "We raised a Series B round."),
        # Cards of another site are not the site's own post list.
        _card("a", "First", "One.", "https://news.example.org")
        + _card("b", "Second", "Two.", "https://news.example.org"),
        # A bare link per item is a menu, not a card.
        '<ul><li><a href="/about">About</a></li><li><a href="/blog">Blog</a></li></ul>',
    ],
)
def test_keeps_what_is_not_a_list_of_post_cards(after):
    html = _cards_post(after)
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def test_drops_no_post_card_without_the_page_url():
    html = _cards_post(f"<section>{CARDS}</section>")
    assert _prepare(html) == html
    assert _prepare(html, RSS_REFERENCE["url"]) != html


def test_drops_screen_reader_only_labels():
    links = (
        '<p><a href="https://www.linkedin.com/company/x">'
        '<svg></svg><span class="visually-hidden">LinkedIn</span></a></p>'
        '<p><span class="sr-only">Menu</span></p>'
    )
    article = extract_article(RSS_REFERENCE["url"], _cards_post(links))
    assert "LinkedIn" not in article.text
    assert "Menu" not in article.text
    assert article.text.rstrip().endswith("Closing words of the article.")


def test_drops_a_promotion_card_outside_the_article():
    card = (
        '<footer><article class="trial"><h3>Scanner Free Trial</h3>'
        "<p>Get your 14-day free trial of the scanner.</p>"
        '<a class="cta" href="/free-trial">Get Free Trial</a></article></footer>'
    )
    prepared = _prepare(_cards_post(card), RSS_REFERENCE["url"])
    assert "Free Trial" not in prepared
    assert "14-day free trial" not in prepared
    assert "Closing words of the article." in prepared


BLOG_POST = "https://blog.example.com/blog/akira-ransomware-vpn-appliances"


def test_drops_a_bracketed_insert_linking_the_site_event_page():
    insert = (
        "<p><strong>[ Join webinar: </strong>"
        '<a href="/events/agentic-soc"><strong>Agentic SOC</strong></a>'
        "<strong> ]</strong></p>"
    )
    article = extract_article(BLOG_POST, _cards_post("", insert))
    assert "Join webinar" not in article.text
    assert "/events/agentic-soc" not in article.html
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


@pytest.mark.parametrize(
    "insert",
    [
        # Brackets around a link to another site: a citation.
        '<p>[ Source: <a href="https://news.example.org/x">the advisory</a> ]</p>',
        # Brackets with no link: an editor's note.
        "<p>[ Updated on December 2 with the vendor's statement. ]</p>",
        # Brackets around a link to another post of the blog: article content.
        '<p>[ Read also: <a href="/blog/akira-ransomware-esxi">our ESXi post</a> ]</p>',
    ],
)
def test_keeps_a_bracketed_paragraph_that_is_not_an_insert(insert):
    html = _cards_post("", insert)
    assert _prepare(html, BLOG_POST) == html


def test_drops_no_bracketed_insert_on_a_page_outside_a_section():
    # At the site root, a link to another post cannot be told from a product page.
    insert = '<p>[ Join webinar: <a href="/events/agentic-soc">Agentic SOC</a> ]</p>'
    html = _cards_post("", insert)
    assert _prepare(html, RSS_REFERENCE["url"]) == html


def _streamed_part(part: int) -> str:
    return "".join(
        f"<p>Part {part}, paragraph {i} of the report on the ransomware campaign.</p>"
        for i in range(6)
    )


def _streamed_post(scripts: bool) -> str:
    # React streaming: the layout holds placeholders (P:x templates and a
    # B:0 Suspense boundary with its fallback), the content arrives after it
    # as hidden S:x segments in reverse page order, plus a segment no
    # placeholder takes (never rendered).
    calls = (
        '<script>$RS("S:3","P:3")</script>'
        '<script>$RS("S:2","P:2")</script>'
        '<script>$RC("B:0","S:0")</script>'
        if scripts
        else ""
    )
    return (
        f"<html><head><title>{NAME}</title></head><body><h1>{NAME}</h1>"
        "<main><article>"
        '<!--$?--><template id="B:0"></template><p>Loading...</p><!--/$-->'
        '<template id="P:2"></template>'
        '<template id="P:3"></template>'
        "</article></main>"
        '<div hidden id="S:9"><p>Our scanner free trial starts today.</p></div>'
        f'<div hidden id="S:3">{_streamed_part(3)}<p>Closing words of the article.</p></div>'
        f'<div hidden id="S:2">{_streamed_part(2)}</div>'
        f'<div hidden id="S:0">{_streamed_part(1)}</div>'
        f"{calls}</body></html>"
    )


@pytest.mark.parametrize("scripts", [True, False])
def test_streamed_segments_are_read_in_page_order(scripts):
    article = extract_article(RSS_REFERENCE["url"], _streamed_post(scripts))
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    assert lines[0] == "Part 1, paragraph 0 of the report on the ransomware campaign."
    assert lines[-1] == "Closing words of the article."
    parts = [int(line.split(",")[0].split()[1]) for line in lines[:-1]]
    assert parts == sorted(parts) == [1] * 6 + [2] * 6 + [3] * 6
    for text in (article.text, article.html):
        assert "Loading..." not in text
        assert "free trial" not in text


def test_streamed_segment_inside_a_segment_is_put_in_place():
    # A placeholder carried by another segment is filled once that segment
    # is in place, whatever the order of the calls.
    html = (
        f"<html><head><title>{NAME}</title></head><body><main>"
        '<template id="P:1"></template></main>'
        f'<div hidden id="S:2">{_streamed_part(2)}</div>'
        f'<div hidden id="S:1"><article>{_streamed_part(1)}'
        '<template id="P:2"></template></article></div>'
        '<script>$RS("S:2","P:2");$RS("S:1","P:1")</script>'
        "</body></html>"
    )
    prepared = lxml.html.fromstring(_prepare(html))
    assert not prepared.xpath("//template | //div[@hidden]")
    texts = [p.text for p in prepared.iter("p")]
    assert texts == [
        f"Part {part}, paragraph {i} of the report on the ransomware campaign."
        for part in (1, 2)
        for i in range(6)
    ]
    assert prepared.xpath("//main/article")


@pytest.mark.parametrize("scripts", [True, False])
def test_streamed_table_segments_are_put_in_place(scripts):
    # In table context the segment is the row group or the row itself, in a
    # hidden table; its rows (or cells) replace the placeholder of the table
    # and the emptied hidden table goes.
    calls = '<script>$RS("S:2","P:2");$RS("S:1","P:1")</script>' if scripts else ""
    html = (
        f"<html><head><title>{NAME}</title></head><body><main><table><tbody>"
        "<tr><th>Field</th><th>Value</th></tr>"
        '<tr><td>Name</td><template id="P:1"></template></tr>'
        '<template id="P:2"></template></tbody></table></main>'
        '<table hidden><tr id="S:1"><td>123.exe</td></tr></table>'
        '<table hidden><tbody id="S:2"><tr><td>Hash</td><td>be99</td></tr>'
        "<tr><td>Size</td><td>7.7 MB</td></tr></tbody></table>"
        f"{calls}</body></html>"
    )
    prepared = lxml.html.fromstring(_prepare(html))
    assert not prepared.xpath("//template | //*[@hidden]")
    (table,) = prepared.xpath("//table")
    assert [
        [cell.text for cell in row.xpath("td | th")] for row in table.xpath(".//tr")
    ] == [
        ["Field", "Value"],
        ["Name", "123.exe"],
        ["Hash", "be99"],
        ["Size", "7.7 MB"],
    ]


def test_streamed_segments_without_placeholders_are_left_as_they_are():
    # The server resolved the boundaries: hidden segments, no template.
    html = (
        f"<html><head><title>{NAME}</title></head><body>"
        f'<div hidden id="S:1"><article>{_streamed_part(1)}</article></div>'
        "</body></html>"
    )
    assert _prepare(html) == html


def _banner(href: str, pitch: str = "Introducing our incubator, apply today!") -> str:
    """A clickable announcement banner: the link wraps the block and its button."""
    return (
        f'<div class="slide"><a class="banner-link" href="{href}"><article>'
        f"<div><strong>New: </strong>{pitch}</div>"
        '<div class="primary-button"><div class="btn-text">Read more</div></div>'
        "</article></a></div>"
    )


def _titled_post(before: str, body_extra: str = "") -> str:
    """A post whose title sits above the article, after the page chrome."""
    return (
        f"<html><head><title>{NAME}</title></head><body>{before}"
        f'<section class="hero"><h1>{NAME}</h1></section>'
        "<div><article>"
        + "".join(
            f"<p>Paragraph {i} of the report on the ransomware campaign.</p>"
            for i in range(20)
        )
        + f"{body_extra}<p>Closing words of the article.</p></article></div>"
        "</body></html>"
    )


def test_drops_a_link_wrapped_banner_outside_the_article():
    slider = f'<div class="slider">{_banner("/launchpad")}</div>'
    article = extract_article(BLOG_POST, _titled_post(slider))
    for text in (article.text, article.html):
        assert "incubator" not in text
        assert "Read more" not in text
        assert "/launchpad" not in text
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


def test_drops_every_slide_of_a_banner_slider_with_a_promotion():
    # The second slide links a post of the blog: it goes with the slider.
    slider = (
        f'<div class="slider">{_banner("/launchpad")}'
        f'{_banner("/blog/series-b", "We raised our Series B round.")}</div>'
    )
    prepared = _prepare(_titled_post(slider), BLOG_POST)
    assert "incubator" not in prepared
    assert "Series B" not in prepared
    assert "Closing words of the article." in prepared


def test_keeps_a_link_wrapped_block_to_another_post_of_the_section():
    # A clickable card of another post, with no promotion beside it.
    html = _titled_post(_banner("/blog/akira-ransomware-esxi", "Our ESXi post."))
    assert _prepare(html, BLOG_POST) == html


def test_drops_a_back_link_to_the_section_before_the_title():
    back = (
        '<div class="main"><a class="back-btn" href="/blog"><div>Back</div></a></div>'
    )
    article = extract_article(BLOG_POST, _titled_post(back))
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    assert "Back" not in lines
    assert 'href="https://blog.example.com/blog"' not in article.html
    assert all(f"Paragraph {i} of the report" in article.text for i in range(20))


def test_drops_a_breadcrumb_before_the_title():
    crumbs = '<nav><a href="/">Home</a> / <a href="/blog">Blog</a></nav>'
    prepared = _prepare(_titled_post(crumbs), BLOG_POST)
    assert "<nav>" not in prepared
    assert f"<h1>{NAME}</h1>" in prepared


@pytest.mark.parametrize(
    "body_extra",
    [
        # A "Back" link of the article body, after the title.
        '<p><a href="/blog">Back</a></p>',
        # A sentence that starts with the word.
        "<p>Back in 2024, the group first targeted VPN appliances.</p>",
    ],
)
def test_keeps_a_back_link_or_sentence_inside_the_article(body_extra):
    html = _titled_post("", body_extra)
    assert _prepare(html, BLOG_POST) == html


def test_keeps_a_back_link_to_another_page_before_the_title():
    # Not the page's own section nor the site root: not a navigation link.
    html = _titled_post('<p><a href="/research">Back</a></p>')
    assert _prepare(html, BLOG_POST) == html


def test_drops_no_banner_or_back_link_without_the_page_url():
    before = _banner("/launchpad") + '<p><a href="/blog">Back</a></p>'
    html = _titled_post(before)
    assert _prepare(html) == html
    assert _prepare(html, BLOG_POST) != html


_CONTACT_PANEL_HTML = (
    '<div class="main-nav__report"><div class="main-nav__report-title">'
    'Report an incident</div><div class="main-nav__report-content">'
    "<p>Get 24/7 incident response assistance from our global team</p>"
    '<ul><li>APAC: <a href="tel:+6531594398">+65 3159 4398</a></li>'
    '<li>EU: <a href="tel:+31208905559">+31 20 890 55 59</a></li></ul>'
    "</div></div>"
)


def _header_post(header: str, body_extra: str = "") -> str:
    """A post with no <header>, <article> or <main>: a div.header, the title
    and an article column of headed sections under a lead."""
    return (
        f"<html><head><title>{NAME}</title></head><body>{header}"
        f'<div class="hero"><h1>{NAME}</h1></div>'
        '<div class="row"><div class="post-column">'
        '<div class="intro"><div class="lead">Lead paragraph of the report.</div>'
        "</div>"
        + "".join(
            f'<div class="section"><h2>Section {i}</h2><div class="modules">'
            + "".join(
                f"<p>Paragraph {j} of section {i} on the ransomware campaign.</p>"
                for j in range(4)
            )
            + "</div></div>"
            for i in range(6)
        )
        + f"{body_extra}</div></div></body></html>"
    )


def test_drops_a_header_contact_panel_and_keeps_the_section_headings():
    html = _header_post(f'<div class="header">{_CONTACT_PANEL_HTML}</div>')
    article = extract_article(BLOG_POST, html)
    for text in (article.text, article.html):
        assert "24/7 incident response" not in text
        assert "Report an incident" not in text
        assert "tel:" not in text
    assert article.html.startswith("<p>Lead paragraph of the report.</p>")
    assert [f"<h2>Section {i}</h2>" in article.html for i in range(6)] == [True] * 6


def test_drops_a_contact_panel_with_no_header_class_before_the_title():
    panel = (
        '<div class="incident"><p>Under attack? Call us.</p>'
        '<a href="tel:+33100000000">+33 1 00 00 00 00</a> '
        '<a href="mailto:ir@example.com">ir@example.com</a></div>'
    )
    prepared = _prepare(_titled_post(panel), BLOG_POST)
    assert "Under attack" not in prepared
    assert "tel:" not in prepared
    assert "Closing words of the article." in prepared


def test_keeps_a_contact_list_inside_the_article_body():
    # The contact section of an advisory, after the title.
    contacts = (
        '<div class="contacts"><p>Report incidents to the CERT:</p><ul>'
        '<li><a href="tel:+33100000000">+33 1 00 00 00 00</a></li>'
        '<li><a href="mailto:cert@example.com">cert@example.com</a></li></ul></div>'
    )
    html = _titled_post("", contacts)
    assert _prepare(html, BLOG_POST) == html


def test_keeps_a_header_div_that_wraps_the_title():
    html = (
        f"<html><head><title>{NAME}</title></head><body>"
        f'<div class="header"><h1>{NAME}</h1></div>'
        "<div><article>"
        + "".join(
            f"<p>Paragraph {i} of the report on the ransomware campaign.</p>"
            for i in range(20)
        )
        + "</article></div></body></html>"
    )
    assert _prepare(html, BLOG_POST) == html


def test_keeps_a_post_header_title_block():
    # The article's own title block is not page chrome.
    html = _titled_post('<div class="post-header"><p>By the research team</p></div>')
    assert _prepare(html, BLOG_POST) == html


def test_drops_no_header_panel_without_the_page_url():
    html = _header_post(f'<div class="header">{_CONTACT_PANEL_HTML}</div>')
    assert "tel:+6531594398" in _prepare(html)
    assert "tel:+6531594398" not in _prepare(html, BLOG_POST)


def _div_grid(rows: list[list[str]], classes: str = "table") -> str:
    """An Adobe Edge Delivery Services table: a div of row divs of cell divs."""
    return (
        f'<div class="{classes}">'
        + "".join(
            "<div>" + "".join(f"<div>{cell}</div>" for cell in row) + "</div>"
            for row in rows
        )
        + "</div>"
    )


IOC_GRID = [
    ["<strong>Indicator</strong>", "<strong>Description</strong>"],
    ["193[.]5[.]65[.]114", "TAG-218 MeshCentral C2"],
    ["45[.]158[.]196[.]81", "TAG-218 GhostFrame C2"],
    [
        "a05eae6d07b82e2e5451a72266f21fbaf76486ef4920a820988de93e15353a10",
        "GhostFrame SHA-256 Hash",
    ],
]


def test_div_grid_table_keeps_every_row():
    article = extract_article(RSS_REFERENCE["url"], _post(_div_grid(IOC_GRID)))
    table = lxml.html.fromstring(article.html).xpath("//table")
    assert len(table) == 1
    rows = table[0].xpath(".//tr")
    assert len(rows) == 4
    assert [cell.text_content() for cell in rows[0]] == ["Indicator", "Description"]
    assert all(cell.tag == "th" for cell in rows[0])
    assert all(cell.tag == "td" for row in rows[1:] for cell in row)
    for value in ("193[.]5[.]65[.]114", "45[.]158[.]196[.]81", "a05eae6d07b82e2e"):
        assert value in article.html
        # The text is markdown: a defanged "[.]" is written escaped.
        assert value.replace("[", "\\[").replace("]", "\\]") in article.text
    assert "Closing words of the article." in article.text


def test_div_grid_without_bold_header_has_no_header_row():
    document = lxml.html.fromstring(
        "<div>" + _div_grid([["a", "b"], ["c", "d"]], "table striped") + "</div>"
    )
    assert _div_tables(document) == 1
    assert document.xpath("//th") == []
    assert len(document.xpath("//table/tr/td")) == 4
    assert document.xpath("//table/@class") == []


@pytest.mark.parametrize(
    "grid",
    [
        # Not a table block: an ordinary layout div of divs.
        _div_grid([["a", "b"], ["c", "d"]], "columns"),
        # A class holding the word, not the block name.
        _div_grid([["a", "b"], ["c", "d"]], "table-of-contents"),
        # One row only.
        _div_grid([["a", "b"]]),
        # One cell per row.
        _div_grid([["a"], ["b"]]),
        # Rows of different lengths.
        _div_grid([["a", "b"], ["c", "d", "e"]]),
        # A row that is not a div of cell divs.
        '<div class="table"><div><div>a</div><div>b</div></div><p>c</p></div>',
        '<div class="table"><div><div>a</div><p>b</p></div><div><div>c</div>'
        "<div>d</div></div></div>",
        # Cells holding a code block.
        _div_grid([["<pre><code>x = 1</code></pre>", "a"], ["b", "c"]]),
    ],
)
def test_div_grid_that_is_not_a_table_is_left_alone(grid):
    document = lxml.html.fromstring(f"<div>{grid}</div>")
    assert _div_tables(document) == 0
    assert document.xpath("//table") == []


def test_div_table_with_a_code_block_stays_a_code_block():
    code = "rule ghostframe { condition: true }"
    grid = (
        f'<div class="table"><div><div><pre><code>{code}</code></pre></div></div></div>'
    )
    article = extract_article(RSS_REFERENCE["url"], _post(grid))
    assert re.search(rf"<pre><code[^>]*>{re.escape(code)}</code></pre>", article.html)
    assert "<table>" not in article.html


EDS_POST = "https://www.example.com/blog/esxi-implant"
EDS_WEBINAR = (
    "https://example.registration.goldcast.io/series/1"
    "?utm_source=website&utm_campaign=webinar"
)


def _eds_post(*tail: str) -> str:
    """An Adobe Edge Delivery Services page: classless section divs in <main>."""
    sections = "".join(
        f"<div><h2>Section {i}</h2>"
        + "".join(
            f"<p>Paragraph {i}.{j} of the report on the ESXi implant, its "
            "loader, its persistence and the infrastructure of its operators.</p>"
            for j in range(4)
        )
        + "</div>"
        for i in range(5)
    )
    return (
        "<html><head><title>ESXi implant</title></head><body><header></header>"
        f"<main><div><h1>ESXi implant</h1></div>{sections}{''.join(tail)}"
        "<div></div></main><footer></footer></body></html>"
    )


WEBINAR_CTA = (
    '<div><div class="cta"><div><div data-align="center">'
    "<p>Get the research from the source. Every month, our researchers brief "
    "a live audience on the threat actors they track.</p>"
    f'<p><a href="{EDS_WEBINAR}">Join the Monthly Briefings</a></p>'
    "</div></div></div></div>"
)
ABOUT_TEAM = (
    "<div><p><em>The team adheres to responsible disclosure procedures.</em></p>"
    "<h2>About Threat Research Group</h2>"
    "<p><em>The company's threat research division comprises analysts and "
    "security researchers with government experience.</em></p></div>"
)


def test_drops_a_cta_block_and_the_closing_about_section_of_an_eds_page():
    article = extract_article(EDS_POST, _eds_post(WEBINAR_CTA, ABOUT_TEAM))
    assert "Join the Monthly Briefings" not in article.text
    assert "Get the research from the source" not in article.text
    assert "About Threat Research Group" not in article.text
    assert "responsible disclosure" not in article.text
    assert "goldcast" not in article.html
    assert all(f"Paragraph {i}.3 of the report" in article.text for i in range(5))


def test_drops_a_cta_block_in_the_middle_of_the_article():
    html = _eds_post().replace("<h2>Section 2</h2>", WEBINAR_CTA + "<h2>Section 2</h2>")
    prepared = _prepare(html, EDS_POST)
    assert "Join the Monthly Briefings" not in prepared
    assert "Paragraph 2.0 of the report" in prepared


@pytest.mark.parametrize(
    "block",
    [
        # A cta class around data: an indicator is never a call to action.
        '<div class="cta"><p>Block 203.0.113.7 now. '
        f'<a href="{EDS_WEBINAR}">Register</a></p></div>',
        # A cta class around a list.
        '<div class="cta"><ul><li>One</li><li>Two</li></ul>'
        f'<a href="{EDS_WEBINAR}">Register</a></div>',
        # A cta class with no link: nothing to call to.
        '<div class="cta"><p>The operators rotate their servers weekly.</p></div>',
        # A class that only contains a token ("subscribe-form-wp").
        '<div class="subscribe-form-wp"><p>Stay informed.</p>'
        f'<a href="{EDS_WEBINAR}">Subscribe</a></div>',
    ],
)
def test_keeps_a_block_that_is_not_a_call_to_action(block):
    html = _eds_post(f"<div>{block}</div>")
    document = lxml.html.fromstring(_prepare(html, EDS_POST))
    assert len(document.xpath("//main/div")) == 8
    assert lxml.html.fromstring(block).text_content().split()[0] in (
        document.text_content()
    )


def test_keeps_a_webinar_cited_in_a_paragraph_of_the_article():
    sentence = (
        "<div><p>The vendor detailed the campaign in a "
        f'<a href="{EDS_WEBINAR}">webinar on the ESXi implant</a> held in '
        "November, with the operators' servers and their loader.</p></div>"
    )
    article = extract_article(EDS_POST, _eds_post(sentence))
    assert "webinar on the ESXi implant" in article.text


@pytest.mark.parametrize(
    "section",
    [
        # An "About" section of the article: a determiner after "About".
        "<div><h2>About the vulnerability</h2><p>The flaw lets an attacker "
        "bypass the authentication of the management interface.</p></div>",
        # A capitalised subject followed by an indicator.
        "<div><h2>About GhostFrame</h2><p>The implant connects to "
        "198.51.100.24 on several ports at once.</p></div>",
        # Followed by a link.
        "<div><h2>About Insikt Group</h2><p>Read the "
        '<a href="https://www.example.com/research">research</a> of the team.'
        "</p></div>",
        # Followed by a table.
        "<div><h2>About CVE-2026-0257</h2><table><tr><td>CVSS</td>"
        "<td>9.8</td></tr></table></div>",
    ],
)
def test_keeps_an_about_section_that_is_article_content(section):
    html = _eds_post(section)
    heading = lxml.html.fromstring(section).xpath("//h2")[0].text_content()
    assert heading in _prepare(html, EDS_POST)
