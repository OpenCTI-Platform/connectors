import re
from unittest.mock import MagicMock

import pytest
from accenture_connector import ConnectorAccenture

HTML_TAG_PATTERN = re.compile(r"</?[a-z][^>]*>", re.IGNORECASE)


@pytest.fixture
def convert_description():
    """Return a function that gives the description of an imported report."""
    config = MagicMock()
    config.accenture_acti.tlp_level = "amber+strict"
    config.accenture_acti.threat_actor_as_intrusion_set = False
    connector = ConnectorAccenture(config=config, helper=MagicMock())

    def convert(html: str) -> str:
        report = {
            "type": "report",
            "id": "report--5f0d4a1c-3f0e-5d8e-9c57-6a4f7f0f3b11",
            "description": html,
            "object_refs": [],
        }
        connector._process_bundle({"objects": [report]})
        return report["description"]

    return convert


@pytest.mark.parametrize(
    "cell, expected",
    [
        pytest.param("<p>one</p><p>two</p>", "one two", id="paragraphs"),
        pytest.param("one<p>two</p>", "one two", id="text_then_paragraph"),
        pytest.param("<p>`one</p><p>two`</p>", r"\`one two\`", id="escaped_backticks"),
        pytest.param(
            "<p><code>&lt;br&gt;</code></p><p>two</p>", "`<br>` two", id="code_span"
        ),
    ],
)
def test_table_cell_has_no_literal_line_break(convert_description, cell, expected):
    description = convert_description(
        f"<table><tr><th>Name</th></tr><tr><td>{cell}</td></tr></table>"
    )

    assert description.strip().splitlines() == [
        "| Name |",
        "| --- |",
        f"| {expected} |",
    ]


@pytest.mark.parametrize(
    "html",
    [
        pytest.param("<ul><li>{table}</li></ul>", id="list"),
        pytest.param("<blockquote>{table}</blockquote>", id="quote"),
    ],
)
def test_nested_table_has_no_literal_line_break(convert_description, html):
    table = "<table><tr><td><p>one</p><p>two</p></td></tr></table>"

    description = convert_description(html.format(table=table))

    assert "| one two |" in description
    assert not HTML_TAG_PATTERN.search(description)


@pytest.mark.parametrize(
    "html",
    [
        pytest.param("<p>one<br>two<br/>three</p>", id="br"),
        pytest.param("<ul><li>one<br>two</li></ul>", id="br_in_list"),
        pytest.param("<pre>one<br>two</pre>", id="br_in_pre"),
        pytest.param("<pre><code>one\ntwo</code></pre>", id="pre"),
        pytest.param(
            "<table><tbody><tr><td>one<br>two</td><td><pre>three</pre></td></tr>"
            "</tbody></table>",
            id="br_and_pre_in_table",
        ),
        pytest.param(
            "<table><tr><td><table><tr><td>one</td></tr></table></td></tr></table>",
            id="nested_table",
        ),
    ],
)
def test_description_has_no_html_tag(convert_description, html):
    description = convert_description(html)

    assert "one" in description
    assert not HTML_TAG_PATTERN.search(description)


def test_code_block_keeps_the_html_that_it_quotes(convert_description):
    description = convert_description("<pre>&lt;p&gt;one&lt;br&gt;two&lt;/p&gt;</pre>")

    assert description.strip() == "<p>one<br>two</p>"
