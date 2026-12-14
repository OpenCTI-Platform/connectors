"""Blocks a page hides are never the article, and never part of it."""

import lxml.html
import pytest
from connector.article import _drop_hidden_blocks, _prepare, extract_article

URL = "https://blog.example.com/blog/a-campaign"
ARTICLE = " ".join(
    f"The campaign used loader number {index} to reach the victims' hosts."
    for index in range(20)
)
OTHER_POST = " ".join(
    f"Another post of the blog says something unrelated, sentence {index}."
    for index in range(60)
)


def _page(hidden_attributes: str) -> str:
    return (
        "<html><body><header><a href='/'>Home</a></header>"
        "<div class='layout'><h1>A campaign</h1>"
        f"<div class='body'><p>{ARTICLE}</p><p>{ARTICLE}</p></div></div>"
        f"<section><div {hidden_attributes}><h2>Continue reading</h2>"
        f"<p>{OTHER_POST}</p><p>{OTHER_POST}</p></div></section>"
        "<footer><p>Copyright</p></footer></body></html>"
    )


@pytest.mark.parametrize(
    "attributes",
    [
        "hidden",
        "aria-hidden='true'",
        "style='display:none'",
        "style='color: red; display: none !important;'",
        "style='visibility:hidden'",
        "class='contiuned-blog-post-wrap hide'",
        "class='wrap hidden'",
        "class='wrap w-condition-invisible'",
        "class='wrap sr-only'",
    ],
)
def test_hidden_post_is_not_taken_for_the_article(attributes):
    article = extract_article(URL, _page(attributes))
    assert article is not None
    assert "loader number 3" in article.text
    assert "unrelated" not in article.text
    assert "unrelated" not in article.html


@pytest.mark.parametrize(
    "attributes",
    [
        "class='wrap hidden md:block'",
        "aria-hidden='false'",
        "style='display:block'",
        "class='hidden-xs'",
    ],
)
def test_shown_block_is_kept(attributes):
    document = lxml.html.fromstring(_page(attributes))
    assert _drop_hidden_blocks(document) == 0
    assert "unrelated" in document.text_content()


def test_hidden_block_holding_the_title_is_kept():
    # A page hidden until a script reveals it is still the article.
    html = (
        "<html><body><div style='display:none'><h1>A campaign</h1>"
        f"<p>{ARTICLE}</p></div></body></html>"
    )
    document = lxml.html.fromstring(html)
    assert _drop_hidden_blocks(document) == 0
    assert "loader number 3" in document.text_content()


def test_hidden_block_keeps_the_text_after_it():
    document = lxml.html.fromstring(
        "<html><body><p>Before <span hidden>secret</span> after.</p></body></html>"
    )
    assert _drop_hidden_blocks(document) == 1
    assert document.text_content() == "Before  after."


def test_page_without_hidden_block_loses_nothing():
    document = lxml.html.fromstring(_page("class='wrap'"))
    assert _drop_hidden_blocks(document) == 0
    assert "unrelated" in _prepare(_page("class='wrap'"), URL)
