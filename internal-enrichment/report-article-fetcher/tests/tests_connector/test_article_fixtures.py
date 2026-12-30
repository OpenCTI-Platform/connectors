"""Code of real report pages, through the extraction and the platform import.

The fixtures are the article parts of public report pages (scripts,
styles and images removed), so the tests cover the markup of the real pages
and not only hand-built trees. Each report is checked as the platform stores
it: the connector's HTML goes through pycti's import of a report, which
rewrites a bare <code>...</code> of the content as markdown backticks.
"""

import re
from html import unescape
from pathlib import Path

import lxml.etree
import lxml.html
import pytest
from connector.article import _drop_outer_promotions, _prepare, extract_article
from pycti.utils.opencti_stix2 import OpenCTIStix2

FIXTURES = Path(__file__).parent / "fixtures"
PAGES = {
    "crowdstrike": "https://www.crowdstrike.com/en-us/blog/"
    "adversaries-turn-vulnerability-ecosystem-against-defenders/",
    "peerstitch": "https://unit42.paloaltonetworks.com/"
    "fortimanager-cve-2024-47575-peerstitch-malware/",
    "cairn": "https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/",
    "php2shell": "https://unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619/",
    "rapid7": "https://www.rapid7.com/blog/post/em-patch-tuesday-november-2026",
    "bleepingcomputer": "https://www.bleepingcomputer.com/news/security/"
    "tsmc-employee-data-breach-linked-to-cloud-provider/",
    "malwarebytes": "https://www.malwarebytes.com/blog/bugs/2026/11/"
    "java4shell-a-critical-flaw-with-a-narrow-reach",
    "malwarebytes_cta": "https://www.malwarebytes.com/blog/privacy/2026/12/"
    "your-bank-may-have-sent-your-ssn-to-reddit-and-x",
    # A closing promotion section: a slogan and a product link in one
    # paragraph, the same product page being linked in the body as advice.
    "malwarebytes_section": "https://www.malwarebytes.com/blog/data-breaches/2026/12/"
    "booking-com-data-breach-puts-customers-passports-and-ids-at-risk",
    # The same with the slogan and the product sentence in two paragraphs.
    "malwarebytes_slogan": "https://www.malwarebytes.com/blog/ai/2026/12/"
    "why-you-shouldnt-leave-kids-alone-with-ai-chatbots",
    "wiz_solarwinds": "https://www.wiz.io/blog/the-solarwinds-attack",
    "wiz_third_parties": "https://www.wiz.io/blog/"
    "82-of-companies-unknowingly-give-3rd-parties-access-to-all-their-cloud-data",
    # Tailwind "prose" body: in-body headings open with an empty div and an
    # anchor, prose lists wrap each item in a paragraph with a link.
    "wiz_vuln_pain": "https://www.wiz.io/blog/"
    "eight-questions-to-measure-vulnerability-remediation-pain",
    # Tailwind "prose" body whose IOC table sits in a scroll wrapper
    # (div.max-w-[90vw].overflow-x-auto), with the MITRE section after it.
    "wiz_soco404": "https://www.wiz.io/blog/"
    "soco404-multiplatform-cryptomining-campaign-uses-fake-error-pages-to-hide-payload",
    "reversinglabs": "https://www.reversinglabs.com/blog/ai-agents-containment",
    "reversinglabs_takeover": "https://www.reversinglabs.com/blog/"
    "ai-domain-takeover-takeaway",
    "reversinglabs_owasp": "https://www.reversinglabs.com/blog/"
    "owasp-top-10-for-llm-apps-excessive-agency",
    "reversinglabs_midnight_blizzard": "https://www.reversinglabs.com/blog/"
    "how-rl-mapped-a-midnight-blizzard-linked-campaign-from-two-hashes",
    "cloudsek_azure_ad": "https://www.cloudsek.com/blog/"
    "50-000-azure-ad-users-exposed-via-unsecured-api-bevigil-uncovers-critical-flaw",
    # Webflow rich text with "##term##" inline code and the script that
    # turns the markers into highlight spans in the browser.
    "cloudsek_worm": "https://www.cloudsek.com/blog/inside-a-tor-backed-supply-chain-worm",
    "cisa_icsa": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-323-02",
    "cisa_icsa_csaf": "https://www.cisa.gov/news-events/ics-advisories/icsa-26-342-03",
    "checkpoint_artex": "https://research.checkpoint.com/2026/"
    "hacking-on-autopilot-inside-artex-cybercrime-campaigns/",
    "zscaler_sections": "https://www.zscaler.com/blogs/security-research/"
    "middle-east-conflict-fuels-opportunistic-cyber-attacks",
    # The live page with its 13 "name@version" strings as Cloudflare's email
    # obfuscation serves them (one wrapped in an email-protection link).
    "zscaler_cfemail": "https://www.zscaler.com/blogs/security-research/"
    "supply-chain-attacks-surge-march-2026",
    "elastic_deimos": "https://www.elastic.co/security-labs/threat-command/"
    "going-coast-to-coast-climbing-the-pyramid-with-the-deimos-implant",
    # Adobe Edge Delivery Services: the indicator table is a div.table grid.
    "recordedfuture_ghostframe": "https://www.recordedfuture.com/blog/"
    "ghostframe-esxi-implant-settra-ransomware",
    # A div.header (no <header>, <article> or <main>) holding an
    # incident-response panel with tel: links before the title.
    "groupib_patchwork": "https://www.group-ib.com/blog/patchwork-exposed/",
    "groupib_predictions": "https://www.group-ib.com/blog/"
    "cybersecurity-predictions-2027/",
    # An appendix with a 799-row package table in a scroll wrapper, then a
    # closing "References" h1 and its link list.
    "wiz_shai_hulud": "https://www.wiz.io/blog/"
    "shai-hulud-2-0-ongoing-supply-chain-attack",
    # Webflow: the newest post of the blog, whole, in a hidden "Continue
    # reading" block (div.contiuned-blog-post-wrap.hide), and sliders of
    # product banners in the mega menu.
    "darktrace_email": "https://www.darktrace.com/blog/"
    "how-multi-layered-ai-works-in-darktrace-email",
}
CODE = r"<code[^>]*>(.*?)</code>"


def _stored(name: str) -> str:
    """The report content as the platform stores it after the worker import."""
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    article = extract_article(PAGES[name], html)
    assert article is not None
    # convert_markdown does not use its instance: the import path, unchanged.
    return OpenCTIStix2.convert_markdown(None, article.html)


def _blocks(html: str) -> list[str]:
    return [
        unescape(block)
        for block in re.findall(r"<pre>" + CODE + r"</pre>", html, re.DOTALL)
    ]


def _outside_code(html: str) -> str:
    return re.sub(CODE, "", html, flags=re.DOTALL)


@pytest.mark.parametrize("name", list(PAGES))
def test_no_backtick_outside_the_code_of_the_page(name):
    assert "`" not in _outside_code(_stored(name))


def test_inline_code_of_a_report_stays_inline_code():
    html = _stored("crowdstrike")
    inline = [unescape(code) for code in re.findall(CODE, html, re.DOTALL)]
    for value in (
        "de8d1b25e8965dc98c62d675ee7c451ed12502194890f6cc691322ad66f3abf4",
        "www-data",
        "root",
        "exec()",
        "157.20.182[.]49",
        "test",
        "test2",
        "FortiWiFi",
        "super_admin",
    ):
        assert value in inline
    assert "<pre" not in html
    assert re.search(r"default web user <code[^>]*>www-data</code> to <code", html)
    assert re.search(r"<td><code[^>]*>test</code></td>", html)


def test_yara_rule_is_one_code_block_without_a_fence():
    blocks = _blocks(_stored("peerstitch"))
    assert len(blocks) == 1
    assert blocks[0].startswith("rule u42_apt_linux_PEERSTITCH_fortigate_implant\n{")
    assert blocks[0].rstrip().endswith("}")
    assert "`" not in blocks[0]


def test_prompt_blocks_are_code_blocks_without_a_fence():
    blocks = _blocks(_stored("cairn"))
    assert len(blocks) == 2
    assert blocks[0].startswith("以拿到实质性高价值权限为止")
    assert blocks[1].startswith("你工作在已获授权的安全测试")
    assert not any(block.startswith("`") or block.endswith("`") for block in blocks)


def _section_table(html: str, heading: str) -> lxml.etree._Element:
    """The table right after a heading of the stored report."""
    document = lxml.html.fromstring(html)
    (title,) = document.xpath(f'//h2[normalize-space()="{heading}"]')
    table = title.getnext()
    assert table.tag == "table"
    return table


@pytest.mark.parametrize(
    ("heading", "rows"),
    [("Zero-Day Vulnerabilities: Known Exploited", 1), ("Critical RCEs and EoPs", 21)],
)
def test_markdown_pipe_tables_of_a_report_are_tables(heading, rows):
    table = _section_table(_stored("rapid7"), heading)
    assert len(table.xpath("./tr")) == rows
    for row in table.xpath("./tr"):
        cells = row.xpath("./td")
        assert len(cells) == 5
        (link,) = cells[0].xpath("./a")
        assert link.get("href").startswith(
            "https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-"
        )
        assert link.text == cells[0].text_content().strip()
        assert link.text.startswith("CVE-")


def test_html_tables_of_a_report_are_unchanged_and_no_pipe_text_is_left():
    html = _stored("rapid7")
    document = lxml.html.fromstring(html)
    tables = document.xpath("//table")
    # 13 HTML tables on the page, plus the 2 written from pipe text.
    assert len(tables) == 15
    headed = [table for table in tables if table.xpath("./tr[1]/th")]
    assert len(headed) == 13
    for table in headed:
        assert [th.text for th in table.xpath("./tr[1]/th")][:2] == ["CVE", "Title"]
    assert not re.search(r"<p>\s*\|", html)


def test_headings_left_without_content_by_the_images_are_dropped():
    html = _stored("rapid7")
    assert "Summary charts" not in html
    # Followed by another h2 at once: nothing under it either.
    assert "Summary tables" not in html
    assert "<h2>Vulnerabilities by Product Family</h2>" in html
    assert "<h3>Apps vulnerabilities</h3>" in html


def test_sponsored_ad_unit_inside_the_article_body_is_dropped():
    html = (FIXTURES / "bleepingcomputer.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["bleepingcomputer"], html)
    for text in (article.text, article.html):
        assert "Uncover email threats" not in text
        assert "Adaptive Security" not in text
        assert "Start your free email security scan" not in text
        assert "adaptivesecurity.com" not in text
    assert article.text.rstrip().endswith(
        "A spokesperson declined to comment at this stage."
    )
    page = lxml.html.fromstring(html)
    (body,) = page.xpath('//div[@class="articleBody"]')
    paragraphs = [
        re.sub(r"\s+", " ", p.text_content()).strip()
        for p in body.xpath("./p")
        if p.text_content().strip()
    ]
    assert len(paragraphs) == 15
    # The stored content's text: the text output writes links as markdown.
    text = re.sub(r"\s+", " ", lxml.html.fromstring(article.html).text_content())
    for paragraph in paragraphs:
        assert paragraph in text


def test_publisher_promotion_block_at_the_end_of_the_article_is_dropped():
    html = (FIXTURES / "malwarebytes.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["malwarebytes"], html)
    for text in (article.text, article.html):
        assert "CNET" not in text
        assert "best cybersecurity suites" not in text
        assert "malwarebytes.com/premium" not in text
        assert "cnet.com" not in text
    assert article.text.rstrip().endswith("paths to remote code execution.")
    assert not re.search(r"<hr[^>]*>\s*$", article.html)
    # The article's own links to the publisher's blog are kept.
    assert "malwarebytes.com/blog/news/2025/11/how-cvss-v4-0-works" in article.html
    assert "Technical details" in article.text


def test_publisher_call_to_action_and_promotion_unit_are_dropped():
    html = (FIXTURES / "malwarebytes_cta.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["malwarebytes_cta"], html)
    for text in (article.text, article.html):
        assert "Browse like no one" not in text
        assert "Try it free" not in text
        assert "malwarebytes.com/vpn" not in text
        assert "Safer. Cleaner. Ad-free browsing." not in text
        assert "INSTALL BROWSER GUARD" not in text
    assert article.text.rstrip().endswith("need to check what those trackers collect.")
    assert not re.search(r"<hr[^>]*>\s*$", article.html)
    # The paragraphs around the promotion unit are kept, in order.
    text = re.sub(r"\s+", " ", article.text)
    before = text.index("The culprit: the use of third-party trackers")
    after = text.index("The researchers notified all eight institutions")
    assert before < after
    # A link to the product page inside a sentence of the article is kept.
    assert "tracker-blocking browser extension" in article.text
    assert "malwarebytes.com/browserguard" in article.html
    # So are the section heading and the article's own links.
    assert "How to stay safe" in article.text
    assert "malwarebytes.com/cybersecurity/basics/ssn-on-dark-web" in article.html


@pytest.mark.parametrize(
    ("name", "slogan", "last"),
    [
        (
            "malwarebytes_section",
            "an incognito window can only do so much",
            "paints a huge bull\u2019s-eye on their backs.",
        ),
        (
            "malwarebytes_slogan",
            "They just need you to click once",
            "how the personal things they confide are stored or used.",
        ),
    ],
)
def test_closing_promotion_section_is_dropped_as_a_whole(name, slogan, last):
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    assert slogan in html
    article = extract_article(PAGES[name], html)
    assert slogan not in article.text
    assert "Malwarebytes Identity Theft Protection" not in article.text
    assert article.text.rstrip().endswith(last)
    assert not re.search(r"<hr[^>]*>\s*$", article.html)


def test_advice_linking_a_product_page_inside_the_article_is_kept():
    html = (FIXTURES / "malwarebytes_section.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["malwarebytes_section"], html)
    links = lxml.html.fromstring(article.html).xpath(
        '//a[contains(@href, "/identity-theft-protection")]'
    )
    assert [link.text_content().strip() for link in links] == ["sign up independently"]


# The excerpts and titles of the "Continue reading" cards of the two pages.
WIZ_CARDS = (
    "Series A funding round led by Index Ventures",
    "Software vendors can now share which vulnerabilities",
    "With an estimated 90% of cloud workloads running Linux",
    "SolarWinds attack explained by Wiz CTO",
    "Wiz comes out of stealth",
    "Introducing Wiz Vulnerability Intel Exchange",
    "Recent Linux sudo vulnerability",
    "Continue reading",
)


@pytest.mark.parametrize(
    ("name", "last"),
    [
        (
            "wiz_solarwinds",
            "Reach out to our team at [research@wiz.io](mailto:research@wiz.io)",
        ),
        (
            "wiz_third_parties",
            "find me on Twitter [@ShirTamari](https://twitter.com/ShirTamari)",
        ),
    ],
)
def test_related_post_cards_after_the_article_are_dropped(name, last):
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    article = extract_article(PAGES[name], html)
    for text in (article.text, article.html):
        for card in WIZ_CARDS:
            assert card not in text
    # The page's own no-break spaces are kept: the words are compared.
    assert article.text.replace("\xa0", " ").rstrip().endswith(last)


def test_streamed_page_keeps_the_article_alone():
    # Streamed server rendering: hidden div id="S:N" fragments, no article
    # container. Screen-reader labels, the footer trial card and the
    # bracketed webinar insert are not the article.
    html = (FIXTURES / "reversinglabs.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["reversinglabs"], html)
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    for label in ("LinkedIn", "Instagram", "ReversingLabs: Home", "Menu"):
        assert label not in lines
    for text in (article.text, article.html):
        assert "Free Trial" not in text
        assert "software-supply-chain-security-free-trial" not in text
        assert "Join webinar" not in text
    assert article.text.startswith("After AI models from both OpenAI and Anthropic")
    assert article.text.rstrip().endswith("machine-speed governance to keep pace.")
    # The article's own link to another post of the blog is kept.
    assert "reversinglabs.com/blog/ai-domain-takeover-takeaway" in article.html


@pytest.mark.parametrize(
    ("name", "first", "last"),
    [
        (
            "reversinglabs",
            "After AI models from both OpenAI and Anthropic",
            "The attack\u2019s success hinges less on the underlying AI model",
        ),
        (
            "reversinglabs_takeover",
            "Mention offensive AI and expect the discussion",
            "*\u2014*Jim Sherlock",
        ),
        (
            "reversinglabs_owasp",
            "The Open Worldwide Application Security Project\u2019s newest",
            "That containment mindset is fundamentally an identity",
        ),
    ],
)
def test_streamed_pages_hold_the_article_alone(name, first, last):
    # React streaming: the content comes as hidden S:x segments that
    # $RS / $RC calls move into P:x / B:x placeholders. Put in page order,
    # the article is the post's own text, without the footer trial card,
    # the icons' screen-reader labels or the related-post cards.
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    article = extract_article(PAGES[name], html)
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    paragraphs = [line for line in lines if not line.startswith("#")]
    assert paragraphs[0].startswith(first)
    assert paragraphs[-1].startswith(last)
    for label in ("LinkedIn", "Instagram", "Menu", "ReversingLabs: Home", "Home"):
        assert label not in lines
    for text in (article.text, article.html):
        assert "Free Trial" not in text
        assert "free-trial" not in text


def test_streamed_table_segments_keep_every_row_in_order():
    # In table context React streams the row group (<tbody id="S:x">) or the
    # row (<tr id="S:x">) inside a hidden table, and $RS moves its rows or
    # cells into a <template id="P:x"> of the table. Each table of the post
    # holds all its rows, headers first, nothing left hidden or unplaced.
    name = "reversinglabs_midnight_blizzard"
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    prepared = lxml.html.fromstring(_prepare(html, PAGES[name]))
    assert not prepared.xpath("//template | //*[@hidden]")
    article = extract_article(PAGES[name], html)
    tables = lxml.html.fromstring(article.html).xpath("//table")
    rows = [table.xpath(".//tr") for table in tables]
    assert [len(table) for table in rows] == [8, 13, 6, 11, 7, 3, 4, 7, 6, 12, 29, 17]
    for table in rows:
        assert {cell.tag for cell in table[0].xpath("td | th")} == {"th"}

    def first_column(table):
        return [" ".join(row[0].text_content().split()) for row in table]

    assert first_column(rows[0]) == [
        "Field",
        "SHA-256",
        "File name in RL",
        "Type and size",
        "RL first seen (UTC)",
        "RL classification",
        "Spectra Core results",
        "Third-party antivirus, dated",
    ]
    (classification,) = [
        row for row in rows[0] if "RL classification" in row[0].text_content()
    ]
    assert [" ".join(cell.text_content().split()) for cell in classification[1:]] == [
        "malicious, Win32.Trojan.Malgent",
        "malicious, Win64.Trojan.Malgent",
    ]
    assert first_column(rows[3])[1:] == [
        "1",
        "2",
        "3",
        "4",
        "5",
        "6",
        "7",
        "7.1",
        "7.2",
        "7.3",
    ]
    dates = first_column(rows[1])[1:]
    assert dates == sorted(dates)


def test_announcement_bar_and_back_link_before_the_title_are_dropped():
    # Webflow template: a slider of link-wrapped announcement banners with a
    # "Read more" button, then a "Back" link to /blog above the h1.
    html = (FIXTURES / "cloudsek_azure_ad.html").read_text(encoding="utf-8")
    article = extract_article(PAGES["cloudsek_azure_ad"], html)
    assert article.html.startswith(
        "<h1>50,000+ Azure AD Users Exposed via Unsecured API"
    )
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    assert "Back" not in lines
    for text in (article.text, article.html):
        assert "Introducing Cloudsek Launchpad" not in text
        assert "Series B1" not in text
        assert "Read more" not in text
    assert article.text.rstrip().endswith(
        "essential for safeguarding trust in today\u2019s interconnected world."
    )


def _article(name: str):
    html = (FIXTURES / f"{name}.html").read_text(encoding="utf-8")
    article = extract_article(PAGES[name], html)
    assert article is not None
    return article


def test_inline_code_wrapping_bold_keeps_its_text_in_place():
    # <code><strong>loginctl enable-linger</strong></code>: trafilatura kept
    # only the code's own text, so the code was stored empty with the bold
    # text after it, and in a list item it became a <pre> block.
    html = _article("cloudsek_worm").html
    code = '<code translate="no">'
    for text in (
        f"<p>{code}loginctl enable-linger</code> is called to ensure",
        f"logout. {code}Restart=always</code> ensures it recovers",
        f"The eleventh is {code}.claude/binary</code> a 6.4 MB",
        f"Claude Code evaluates {code}.claude/settings.json</code> in the",
        f"reads the {code}_authToken</code> field</li>",
    ):
        assert text in html
    assert f"{code}</code>" not in html
    assert '<pre><code translate="no"><strong>' not in html


def test_expandable_cve_boxes_of_a_cisa_advisory_are_kept():
    # Each CVE is a div.c-expandable-textbox: trafilatura discards any block
    # whose class mentions "expand", so the Vulnerabilities section was lost.
    html = _article("cisa_icsa").html
    order = [
        "<h3>Background</h3>",
        "<h2>Vulnerabilities</h2>",
        "<h3>CVE-2026-124281</h3>",
        "<p>The affected product uses an unprotected firmware-update channel",
        "<h4>3 Affected Products</h4>",
        "<h5>Elecbrakes EB2 &lt;=3.0.4.2.0</h5>",
        "<h6>Remediations</h6>",
        "Elecbrakes has released updated firmware (EB2 3.0.4.4.3).",
        "CWE-749 Exposed Dangerous Method or Function",
        "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:L",
        "<h3>CVE-2026-125273</h3>",
        "No replay or command-integrity protection.",
        "<h2>Acknowledgments</h2>",
    ]
    positions = [html.find(text) for text in order]
    assert -1 not in positions, dict(zip(order, positions))
    assert positions == sorted(positions)
    assert len(re.findall(r"<h3>CVE-\d{4}-\d+</h3>", html)) == 3
    assert "Read More" not in html
    assert "Expand All" not in html


def test_cumulative_product_lists_of_a_csaf_advisory_are_not_repeated():
    # 17 CVE boxes whose "Affected Products" lists repeat the rows of the
    # boxes before them: 787 product rows on the page, 226,700 characters.
    html = _article("cisa_icsa_csaf").html
    boxes = re.split(r"<h3>CVE-\d{4}-\d+</h3>", html)
    assert len(boxes) == 18
    for box in boxes[1:]:
        assert box.lstrip().startswith("<p>")
        rows = re.findall(r"<h5>(.*?)</h5>", box)
        assert rows and len(rows) <= 8
        assert len(rows) == len(set(rows))
    assert len(html) < 80_000
    assert "Read More" not in html


def test_hidden_subscribe_popup_and_post_date_do_not_lead_the_report():
    # WordPress page with no article container: a newsletter popup after the
    # footer (a heading and an unrendered [contact-form-7 ...] shortcode) and
    # the post date block next to the title led the report body.
    article = _article("checkpoint_artex")
    assert article.html.startswith("<ul>\n<li>\n<strong>Agentic hacking platforms")
    for text in (article.text, article.html):
        assert "SUBSCRIBE TO CYBER INTELLIGENCE REPORTS" not in text
        assert "contact-form-7" not in text
        assert "November 5, 2026" not in text
    assert article.text.rstrip().endswith(
        "Systems in the exposed perimeter should be tested and hardened accordingly."
    )


def test_section_anchored_by_a_social_heading_id_is_kept():
    # Each section is a div whose id is its heading's slug: trafilatura
    # discards an id holding "social" anywhere, so "Case 4: Fake US Social
    # Security portal" (id case-4--fake-us-social-security-portal) was lost.
    html = _article("zscaler_sections").html
    order = [
        "Case 3",
        "Figure 4: StealC delivery flow.",
        "Case 4: Fake US Social Security portal",
        "cfgomma[.]com",
        "PDQConnect",
        "Case 5",
    ]
    positions = [html.find(text) for text in order]
    assert -1 not in positions, dict(zip(order, positions))
    assert positions == sorted(positions)


def test_cloudflare_obfuscated_package_versions_are_restored():
    html = _stored("zscaler_cfemail")
    assert "protected]" not in html
    assert "email-protection" not in html
    assert "Downgrade to axios@1.14.0 (for 1.x users) or axios@0.30.3" in html
    for version in ("axios@1.14.1", "axios@0.30.4", "plain-crypto-js@4.2.1"):
        assert version in html


def _section(html: str, heading: str, end: str) -> str:
    start = html.find(heading)
    assert start != -1, heading
    stop = html.find(end, start + len(heading))
    assert stop != -1, end
    return html[start:stop]


def test_link_only_lists_of_the_article_and_their_headings_are_kept():
    # trafilatura prunes a list made of links whatever the focus: the 10
    # reference URLs, and the ATT&CK tactic and technique lists with the h3
    # headings that only introduced them, were lost.
    html = _article("elastic_deimos").html
    references = _section(html, "<h2>References</h2>", "<h2>Indicators</h2>")
    assert len(re.findall(r"<li>", references)) == 10
    for url in (
        "https://redcanary.com/blog/yellow-cockatoo",
        "https://www.bankinfosecurity.com/how-seo-poisoning-used-to-deploy-malware-a-16882",
    ):
        assert f'href="{url}"' in references
    impact = _section(html, "<h2>Impact</h2>", "<h2>Detection</h2>")
    tactics = _section(
        impact, "<h3>Tactics</h3>", "<h3>Techniques / Sub Techniques</h3>"
    )
    assert len(re.findall(r"<li>", tactics)) == 6
    assert 'href="https://attack.mitre.org/tactics/TA0042"' in tactics
    techniques = impact[impact.find("<h3>Techniques / Sub Techniques</h3>") :]
    assert len(re.findall(r"<li>", techniques)) == 9
    assert 'href="https://attack.mitre.org/techniques/T1583/003"' in techniques
    # The prose list of the same page is kept once, as before.
    assert html.count("<h2>Defensive Recommendations</h2>") == 1
    assert "Maintain backups of your critical systems" in html
    # Restored lists carry no layout attribute.
    assert "class=" not in html and "rich-text-link" not in html


def test_div_grid_indicator_table_keeps_every_row():
    # The "Indicators of Compromise" table is a div.table of row divs:
    # trafilatura kept the bold header cells as paragraphs and dropped the
    # 4 data rows, the 3 IPs and the SHA-256 with them.
    article = _article("recordedfuture_ghostframe")
    section = _section(article.html, "<h2>Indicators of Compromise</h2>", "</table>")
    table = lxml.html.fromstring(section + "</table>").xpath("//table")[0]
    rows = table.xpath(".//tr")
    assert len(rows) == 5
    assert [cell.tag for cell in rows[0]] == ["th", "th"]
    for value in (
        "193[.]5[.]65[.]114",
        "45[.]158[.]196[.]81",
        "45[.]158[.]196[.]141",
        "a05eae6d07b82e2e5451a72266f21fbaf76486ef4920a820988de93e15353a10",
    ):
        assert value in section
        # The text is markdown: a defanged "[.]" is written escaped.
        assert value.replace("[", "\\[").replace("]", "\\]") in article.text
    assert "<p><strong>Indicator</strong></p>" not in article.html


def test_webinar_cta_and_closing_about_section_of_an_eds_page_are_dropped():
    # After the IoC table, <main> holds a div.cta (a webinar teaser and a
    # "Join the Monthly Briefings" link to goldcast.io) and an "About Insikt
    # Group" section after a responsible-disclosure line.
    article = _article("recordedfuture_ghostframe")
    for kept in ("Looking Ahead", "Mitigations", "Indicators of Compromise"):
        assert kept in article.text
    assert "a05eae6d07b82e2e5451a72266f21fbaf76486ef4920a820988de93e15353a10" in (
        article.text
    )
    for dropped in (
        "Join the Monthly Briefings",
        "Get the research from the source",
        "About Insikt Group",
        "responsible disclosure",
    ):
        assert dropped not in article.text
    assert "goldcast" not in article.html


def test_webflow_highlight_markers_become_inline_code():
    stored = _stored("cloudsek_worm")
    article = _article("cloudsek_worm")
    assert "##" not in article.html
    # The text is markdown: its headings open with "##", the markers do not.
    assert "##" not in re.sub(r"^#+ ", "", article.text, flags=re.MULTILINE)
    assert "##" not in stored
    codes = [unescape(code) for code in re.findall(CODE, article.html, re.DOTALL)]
    for term in ("crypto-js", "preinstall", "AF_ALG", "package.json"):
        assert term in codes
    # The marker that crosses a <strong> keeps its text whole.
    text = re.sub(r"\s+", " ", lxml.html.fromstring(article.html).text_content())
    assert "crypto-js → crypto-javascri" in text
    # The script itself never reaches the content.
    for script in ("DOMContentLoaded", "rt-highlight", "innerHTML"):
        assert script not in article.html
        assert script not in article.text


def test_literal_hashes_without_the_highlight_script_are_kept():
    html = (
        '<html><body><div class="article-rt w-richtext">'
        "<p>The C2 key is ##abc## and the channel is #ops.</p></div>"
        "</body></html>"
    )
    assert _prepare(html) == html


def test_highlight_script_rewrites_only_rich_text_markers():
    html = (
        "<html><body>"
        '<p class="outside">keep ##raw## here</p>'
        '<div class="article-rt w-richtext"><p>run ##npm i## then '
        "##<strong>a.js##</strong></p>"
        '<div class="w-embed w-script"><script>'
        'document.querySelectorAll(".w-richtext").forEach(r => {'
        "r.innerHTML = r.innerHTML.replace(/##(.*?)##/g, "
        "'<span class=\"rt-highlight\">$1</span>');});"
        "</script></div></div></body></html>"
    )
    document = lxml.html.fromstring(_prepare(html))
    assert document.xpath("//script") == []
    assert document.xpath("//p[@class='outside']")[0].text == "keep ##raw## here"
    rich = document.xpath("//div[contains(@class, 'w-richtext')]")[0]
    assert [code.text_content() for code in rich.iter("code")] == ["npm i", "a.js"]
    assert "##" not in rich.text_content()


def test_hunting_queries_are_code_blocks_without_a_fence():
    blocks = _blocks(_stored("php2shell"))
    assert len(blocks) == 2
    assert all(block.startswith("// Description:") for block in blocks)
    assert not any(block.rstrip().endswith("`") for block in blocks)


WIZ_HEADINGS = (
    ("h1", "A few words on vulnerability response"),
    ("h3", "#1 – How much time do defenders have to respond to the vulnerability?"),
    (
        "h3",
        "#2 – How hard is it to know if a product is affected by the vulnerability?",
    ),
    (
        "h3",
        "#3 – How hard is it to determine whether an instance of the affected"
        " product is vulnerable?",
    ),
    (
        "h3",
        "#4 – How hard is it to figure out if a specific instance is actually exploitable?",
    ),
    ("h3", "#5 – How likely is a fix to break functionality?"),
    ("h3", "#6 – How hard is it to apply a fix?"),
    ("h3", "#7 – How effective is the available fix in the long-term?"),
    ("h3", "#8 – What is the direct monetary cost of applying a fix?"),
    ("h1", "Summary"),
)


def test_prose_body_headings_keep_their_tag():
    article = _article("wiz_vuln_pain")
    document = lxml.html.fromstring(article.html)
    headings = [
        (heading.tag, re.sub(r"\s+", " ", heading.text_content()).strip())
        for heading in document.iter("h1", "h2", "h3", "h4", "h5", "h6")
    ]
    for heading in WIZ_HEADINGS:
        assert heading in headings
    # No heading text is left as a bare paragraph between blocks.
    assert "</p>Summary" not in article.html
    # The whole body is kept: the main extractor reads it, not the fallback.
    assert "A few weeks ago I saw" in article.text
    assert "written by Wiz Research" in article.text


def test_prose_list_items_with_links_are_kept():
    article = _article("wiz_vuln_pain")
    document = lxml.html.fromstring(article.html)
    items = [
        item
        for item in document.iter("li")
        if "When manually replacing specific binaries" in item.text_content()
    ]
    assert len(items) == 1
    listing = items[0].getparent()
    assert listing.tag == "ul"
    texts = [item.text_content() for item in listing]
    assert any("hotpatching or micropatching" in text for text in texts)
    links = [link.get("href") for link in listing.iter("a")]
    assert "https://www.wiz.io/blog/cve-2023-34362" in links
    assert any("micropatching" in (link or "") for link in links)
    # The post's tag list is not the article's last paragraph.
    assert "#Research" not in article.text


def test_ioc_table_in_a_scroll_wrapper_is_kept_whole():
    # The readability fallback stored the table as <p> pairs and cut the
    # article at row 26: the last rows (wallets, pools) and the MITRE
    # section were lost without an error.
    article = _article("wiz_soco404")
    document = lxml.html.fromstring(article.html)
    tables = document.xpath("//table")
    assert len(tables) == 1
    rows = [
        [re.sub(r"\s+", " ", cell.text_content()).strip() for cell in row]
        for row in tables[0].iter("tr")
    ]
    assert rows[0] == ["Indicator", "Description"]
    assert len(rows) == 42 and all(len(row) == 2 for row in rows)
    assert [
        "11bd2c9f9e2397c9a16e0990e4ed2cf0679498fe0fd418a3dfdac60b5c160ee5",
        "SHA-256 of WinRing0.sys",
    ] in rows
    assert rows[-1][0].startswith("8BmVXbfs") and rows[-1][0].endswith("VadeyZ")
    assert rows[-1][1] == "Attacker\u2019s crypto wallet address"
    # The article goes on after the table.
    following = tables[0].xpath("following::h2")
    assert following and following[0].text_content().startswith("MITRE ATT&CK")
    assert "T1543.003" in article.text


def test_empty_heading_fillers_and_list_paragraphs_are_unwrapped():
    html = (
        "<html><body><article>"
        '<h2><div class=""></div><a id="part-1"></a>Part one</h2>'
        '<h3><a id="only-anchor"></a>Anchor alone</h3>'
        '<ul><li><p>see <a href="https://a.example/x">x</a>.</p></li>'
        "<li><p>one</p><p>two</p></li></ul>"
        '<div class="prose prose-figcaption:text-gray-dark md:prose-lg">'
        "<p>body</p></div>"
        '<div><span>Tags</span><a href="/blog/tag/apt">#APT</a></div>'
        '<p>CVE <a href="/tag/cve-1/">CVE-1</a> is discussed.</p>'
        "</article></body></html>"
    )
    document = lxml.html.fromstring(_prepare(html))
    assert lxml.html.tostring(document.xpath("//h2")[0], encoding="unicode") == (
        "<h2>Part one</h2>"
    )
    # A heading with an anchor alone keeps it: _drop_page_anchors unwraps it.
    assert document.xpath("//h3/a")
    items = document.xpath("//li")
    assert items[0].xpath("p") == [] and items[0].xpath("a")
    assert len(items[1].xpath("p")) == 2
    assert document.xpath("//div[@class='prose']")
    assert "#APT" not in document.text_content()
    assert document.xpath("//p/a[text()='CVE-1']")


@pytest.mark.parametrize(
    "name,lead,count,first,last",
    [
        (
            "groupib_patchwork",
            "Group-IB Threat Intelligence researchers uncovered two exposed",
            14,
            "Introduction",
            "Recommendations",
        ),
        (
            "groupib_predictions",
            "Group-IB CEO Dmitry Volkov",
            15,
            "Introduction",
            "Frequently asked questions",
        ),
    ],
)
def test_header_contact_panel_is_dropped_and_section_headings_kept(
    name, lead, count, first, last
):
    # The panel's "main-nav__report" block matched trafilatura's article
    # path first: its wild-text recovery stored the panel first and no
    # heading of the body.
    article = _article(name)
    assert article.html.startswith(f"<p>{lead}")
    for text in (article.text, article.html):
        assert "24/7 incident response" not in text
        assert "tel:" not in text
    lines = [line.strip() for line in article.text.splitlines() if line.strip()]
    assert "Report an incident" not in lines
    document = lxml.html.fromstring(article.html)
    headings = [
        re.sub(r"\s+", " ", heading.text_content()).strip()
        for heading in document.iter("h2")
    ]
    assert len(headings) >= count
    assert first in headings
    assert any(heading.startswith(last) for heading in headings)


def test_article_with_a_very_large_table_keeps_its_narrative_and_references():
    # Readability scored the 799-row tbody as the article and returned its
    # rows alone (no table, heading or paragraph); the closing "References"
    # h1 and its link list after the table were then lost too.
    article = _article("wiz_shai_hulud")
    assert article.html.startswith("<h2>Key takeaways</h2>")
    document = lxml.html.fromstring(article.html)
    assert not document.xpath("//tr[not(ancestor::table)]")
    tables = document.xpath("//table")
    assert [len(table.xpath(".//tr")) for table in tables] == [4, 799]
    headings = [
        re.sub(r"\s+", " ", heading.text_content()).strip()
        for heading in document.iter("h2")
    ]
    for heading in ("Key takeaways", "Malware Hashes", "References"):
        assert heading in headings
    html = article.html
    assert (
        html.find("zuper-stream")
        < html.find("<h2>References</h2>")
        < html.find("www.aikido.dev/blog/shai-hulud-strikes-again")
    )
    assert "wiz-research-iocs/blob/main/reports/shai-hulud-2-packages.csv" in html


def test_closing_references_after_the_article_list_are_restored():
    # The "References" h2 had been dropped with its link list.
    html = _article("cloudsek_worm").html
    assert html.find("<h2>References</h2>") < html.find("Traffic_Light_Protocol")
    assert html.find("Alerting on unexpected Tor/Arti") < html.find(
        "<h2>References</h2>"
    )


def test_hidden_continue_reading_post_is_not_taken_for_the_article():
    # The hidden block held the newest post (NemesIIS) whole, more paragraph
    # text than the article: _main_article took it and the report got the
    # other post's body, with a title match of 1.00.
    article = _article("darktrace_email")
    assert article.text.startswith("[Darktrace / EMAIL]")
    assert "multi-layered AI" in article.text
    for text in (article.text, article.html):
        assert "NemesIIS" not in text
        assert "CVE-2026-142748" not in text


def test_slider_of_product_banners_outside_the_article_does_not_crash():
    # The mega menu holds two sliders of three product banners each: the
    # first banner of a slider removed its siblings, then each sibling,
    # already out of the document, was removed again (AssertionError in
    # lxml's drop_tree).
    html = (FIXTURES / "darktrace_email.html").read_text(encoding="utf-8")
    document = lxml.html.fromstring(html)
    assert len(document.xpath("//a[contains(@class, 'mega-menu_product')]")) == 6
    assert _drop_outer_promotions(document, PAGES["darktrace_email"])
    assert not document.xpath("//a[contains(@class, 'mega-menu_product')]")
    assert "mega-menu_product" not in _prepare(html, PAGES["darktrace_email"])


def test_identical_status_lines_of_each_prediction_are_kept():
    # trafilatura's wild-text recovery collapsed the identical bold lines.
    article = _article("groupib_predictions")
    assert len(re.findall(r"Status: (?:Emerging|Already underway)", article.text)) == 11
