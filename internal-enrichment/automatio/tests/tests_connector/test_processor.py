import base64
import re
import traceback

import pytest
import requests
from conftest import (
    API_KEY,
    SETTINGS_DICT,
    build_message,
    build_settings,
    bundled_marking,
    stored_marking,
)
from connector.enrichment_processors import PageProcessor
from connector.enrichment_processors.page_processor import (
    code_block,
    defanged,
    is_public_host,
    page_address,
)
from connector.markings import strictest_tlp
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from pycti import Note as PyctiNote
from tests_connector.fake_api import PNG, page, reply


def build_processor(connector=SETTINGS_DICT["connector"], **options) -> PageProcessor:
    settings = build_settings(
        {
            **SETTINGS_DICT,
            "connector": connector,
            "automatio": {**SETTINGS_DICT["automatio"], **options},
        }
    )
    processor = PageProcessor()
    processor.inject_dependencies(settings=settings)
    processor.post_init()
    return processor


@pytest.fixture
def processor() -> PageProcessor:
    return build_processor()


def enrich(processor, message) -> list[dict]:
    return [
        dict(obj.to_stix2_object()) if hasattr(obj, "to_stix2_object") else obj
        for obj in processor.process(message)
    ]


def one(objects, stix_type) -> dict:
    found = [obj for obj in objects if obj["type"] == stix_type]
    assert len(found) == 1
    return found[0]


# What is sent


@pytest.mark.parametrize(
    "entity_type, value, expected",
    [
        ("Url", "https://example.com/a?b=c#d", "https://example.com/a?b=c#d"),
        ("Url", "http://example.com:8080/", "http://example.com:8080/"),
        ("Url", "HTTPS://EXAMPLE.COM/", "HTTPS://EXAMPLE.COM/"),
        ("Url", "http://93.184.215.14/login", "http://93.184.215.14/login"),
        ("Url", "http://[2606:4700::1111]/", "http://[2606:4700::1111]/"),
        ("Url", "https://bücher.de/", "https://bücher.de/"),
        ("Url", "https://example.com/@user", "https://example.com/@user"),
        ("url", "https://example.com", "https://example.com"),
        ("Domain-Name", "example.com", "https://example.com/"),
        ("Hostname", "www.example.com", "https://www.example.com/"),
        ("Domain-Name", "a_b.example.com", "https://a_b.example.com/"),
        ("Domain-Name", "xn--bcher-kva.de", "https://xn--bcher-kva.de/"),
    ],
)
def test_page_address(entity_type, value, expected):
    assert page_address(entity_type, value) == expected


@pytest.mark.parametrize(
    "entity_type, value",
    [
        ("Url", "ftp://example.com/file"),
        ("Url", "javascript:alert(1)"),
        ("Url", "file:///etc/passwd"),
        ("Url", "example.com/path"),
        ("Url", "https://"),
        ("Url", ""),
        ("Url", "https://user:secret@example.com/"),
        ("Url", "https://user@example.com/"),
        ("Url", "https://example.com\\@10.0.0.1/"),
        ("Url", "https://example.com:port/"),
        ("Url", "https://[bad/"),
        ("Url", "https://example.com/a b"),
        ("Url", "https://example.com/\n"),
        ("Url", "http://localhost:8080/"),
        ("Url", "http://10.0.0.1/"),
        ("Url", "http://169.254.169.254/latest/meta-data/"),
        ("Url", "http://[::1]/"),
        ("Url", "http://[::ffff:10.0.0.1]/"),
        ("Url", "http://127.1/"),
        ("Url", "http://0x7f.0.0.0x1/"),
        ("Url", "http://2130706433/"),
        ("Url", "http://wiki.corp/"),
        ("Url", "http://nas.local./"),
        ("Url", "http://router.home.arpa/"),
        ("Domain-Name", "intranet"),
        ("Domain-Name", "*.example.com"),
        ("Domain-Name", "example..com"),
        ("Domain-Name", "example.com/path"),
        ("Domain-Name", "user@example.com"),
        ("Domain-Name", "example.com:8443"),
        ("Domain-Name", ""),
        ("Domain-Name", "a" * 64 + ".com"),
        ("Hostname", "db01.internal"),
        ("Hostname", "abcdefghij.onion"),
        ("Hostname", "192.168.1.1"),
    ],
)
def test_a_value_that_is_not_a_public_page_is_not_sent(
    processor, api, entity_type, value
):
    assert page_address(entity_type, value) is None
    if value:
        assert processor.process(build_message(value, entity_type)) == []
    assert api.calls == []


def test_a_name_that_is_too_long_is_refused():
    assert not is_public_host(".".join(["a" * 60] * 5) + ".com")


def test_only_the_address_is_sent(processor, api):
    processor.process(build_message("https://example.com/a", description="CANARY"))

    assert [body for _, _, body, _ in api.calls[:2]] == [
        {"url": "https://example.com/a"},
        {"url": "https://example.com/a", "device": "desktop", "fullPage": False},
    ]
    assert "CANARY" not in str(api.calls)


# What is added


def test_a_page_gives_a_note_and_a_screenshot(processor, api):
    message = build_message("https://example.com/a")
    objects = enrich(processor, message)

    assert [obj["type"] for obj in objects] == [
        "identity",
        "marking-definition",
        "note",
        "url",
    ]
    author, marking, note, observable = objects
    assert author["name"] == "Automatio"
    assert note["abstract"] == "Automatio: web page of `hxxps://example[.]com/a`"
    assert note["content"].startswith("**Type:** url\n")
    assert "```text\nExample Domain\n```" in note["content"]
    assert "```text\nSome text.\n```" in note["content"]
    assert note["object_refs"] == [message.stix_entity.id]
    assert note["created_by_ref"] == author["id"]
    assert note["object_marking_refs"] == [marking["id"]]
    assert note["id"] == PyctiNote.generate_id(
        created=None, content=note["content"], abstract=note["abstract"]
    )
    (picture,) = observable["x_opencti_files"]
    assert observable["id"] == message.stix_entity.id
    assert base64.b64decode(picture["data"]) == PNG
    assert picture["mime_type"] == "image/png"
    assert picture["no_trigger_import"] is True
    assert picture["name"].startswith("automatio-screenshot-2")
    assert picture["name"].endswith("Z.png")
    assert picture["object_marking_refs"] == [marking["id"]]


@pytest.mark.parametrize(
    "entity_type, stix_type",
    [("Domain-Name", "domain-name"), ("Hostname", "hostname")],
)
def test_a_name_is_read_over_https(processor, api, entity_type, stix_type):
    objects = enrich(processor, build_message("example.com", entity_type))

    assert api.calls[0][2] == {"url": "https://example.com/"}
    assert one(objects, stix_type)["x_opencti_files"]
    assert one(objects, "note")["abstract"] == "Automatio: web page of `example[.]com`"


def test_a_domain_name_and_a_hostname_with_one_value_have_two_notes(processor, api):
    ids = {
        one(enrich(processor, build_message("example.com", kind)), "note")["id"]
        for kind in ("Domain-Name", "Hostname")
    }

    assert len(ids) == 2


def test_the_observable_keeps_everything_it_had(processor, api):
    first = {"name": "first.png", "data": "Zmlyc3Q=", "mime_type": "image/png"}
    kept = {
        "x_opencti_score": 80,
        "x_opencti_labels": ["phishing"],
        "object_marking_refs": [bundled_marking("TLP:CLEAR")["id"]],
        "extensions": {"extension-definition--1": {"score": 80}},
    }
    message = build_message("https://example.com", x_opencti_files=[first], **kept)
    before = message.stix_entity.model_dump()

    observable = one(enrich(processor, message), "url")

    files = observable.pop("x_opencti_files")
    assert files[0] == first
    assert len(files) == 2
    assert observable == {k: v for k, v in before.items() if k != "x_opencti_files"}
    assert message.stix_entity.model_dump() == before


def test_the_same_page_gives_the_same_note(processor, api):
    message = build_message("https://example.com")
    first = one(enrich(processor, message), "note")
    again = one(enrich(processor, message), "note")
    api.read = page(content="Other text.")
    changed = one(enrich(processor, message), "note")

    assert first["id"] == again["id"] != changed["id"]


def test_the_connector_gives_no_verdict(processor, api):
    objects = enrich(processor, build_message("https://example.com"))

    assert "x_opencti_score" not in one(objects, "url")
    assert not {"indicator", "relationship"} & {obj["type"] for obj in objects}


def test_a_long_text_is_cut(api):
    api.read = page(content="x" * 150)
    note = one(
        enrich(
            build_processor(max_text_length=100), build_message("https://example.com")
        ),
        "note",
    )

    assert "\n" + "x" * 100 + "\n" in note["content"]
    assert "The first 100 of 150 characters are shown." in note["content"]


def test_a_page_without_title_or_text(processor, api):
    api.read = page(title=None, content=" \n")
    content = one(enrich(processor, build_message("https://example.com")), "note")[
        "content"
    ]

    assert "**Title:**\n\n(none)" in content
    assert content.endswith("(none)")


def test_without_screenshot(api):
    objects = enrich(
        build_processor(take_screenshot=False), build_message("https://example.com")
    )

    assert len(api.calls) == 1
    assert [obj["type"] for obj in objects] == [
        "identity",
        "marking-definition",
        "note",
    ]


# The page is untrusted


def test_the_text_cannot_leave_its_code_block(processor, api):
    text = "a\n```\n![x](https://tracker.test/p.png)\n`````\n<img src=x>"
    api.read = page(content=text)
    content = one(enrich(processor, build_message("https://example.com")), "note")[
        "content"
    ]

    assert f"``````text\n{text}\n``````" in content


def test_the_address_is_in_a_code_block(processor, api):
    message = build_message("https://example.com/```![x](https://tracker.test)")
    content = one(enrich(processor, message), "note")["content"]

    assert (
        "````text\nhttps://example.com/```![x](https://tracker.test)\n````" in content
    )


def test_code_block_has_at_least_three_backticks():
    assert code_block("text") == "```text\ntext\n```"


def test_the_title_is_one_line_in_a_code_block(processor, api):
    api.read = page(title="![a](https://tracker.test/p.png)\n```\u202eb" + "x" * 1000)
    content = one(enrich(processor, build_message("https://example.com")), "note")[
        "content"
    ]

    title = ("![a](https://tracker.test/p.png) ```b" + "x" * 1000)[:255]
    assert f"````text\n{title}\n````" in content


@pytest.mark.parametrize(
    "address, expected",
    [
        ("https://a.example.com/b.html", "hxxps://a[.]example[.]com/b[.]html"),
        ("HTTP://EXAMPLE.COM", "hxxp://EXAMPLE[.]COM"),
        ("https://a.b/?u=https://c.d", "hxxps://a[.]b/?u=hxxps://c[.]d"),
        ("https://a.b/![x](//c.d)", "hxxps://a[.]b/!%5Bx%5D(//c[.]d)"),
        ("example.com", "example[.]com"),
    ],
)
def test_the_address_in_the_abstract_is_not_a_link(address, expected):
    assert defanged(address) == expected


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com/*a*_b_![x](https://tracker.test/p.png)<img src=x>",
        "https://example.com/`[a](https://tracker.test)`",
        "https://example.com/" + "[a](//tracker.test)" * 30,
        "https://example.com/" + "`" * 300,
    ],
)
def test_the_abstract_holds_the_address_in_one_closed_code_span(processor, api, value):
    value = value.replace(" ", "/")
    note = one(enrich(processor, build_message(value)), "note")

    assert re.fullmatch(r"Automatio: web page of `[^`\s]+`", note["abstract"])
    assert len(note["abstract"]) <= 255


def test_invisible_characters_are_removed(processor, api):
    api.read = page(content="a\x00b\u202ec\td\ne")
    content = one(enrich(processor, build_message("https://example.com")), "note")[
        "content"
    ]

    assert "```text\nabc\td\ne\n```" in content


# Markings

PAP = "PAP:GREEN"


def names(objects, marked) -> set[str]:
    """What the markings of an object are, read from the definitions sent with it."""
    definitions = {
        obj["id"]: obj.get("x_opencti_definition") or obj["name"]
        for obj in objects
        if obj["type"] == "marking-definition"
    }
    return {definitions[marking] for marking in marked["object_marking_refs"]}


@pytest.mark.parametrize(
    "configured, source, expected",
    [
        ("clear", [], "clear"),
        ("clear", ["TLP:GREEN"], "green"),
        ("green", ["TLP:CLEAR"], "green"),
        ("clear", ["TLP:GREEN", "TLP:AMBER+STRICT"], "amber+strict"),
        ("amber", ["tlp:green"], "amber"),
        ("clear", ["TLP:RED", "green"], "red"),
    ],
)
def test_strictest_tlp(configured, source, expected):
    assert strictest_tlp(configured, source) == expected


@pytest.mark.parametrize(
    "stored, bundled",
    [("TLP:GREEN", None), (None, "TLP:GREEN"), ("TLP:CLEAR", "TLP:GREEN")],
)
def test_the_note_takes_the_stricter_tlp_of_both_sides(processor, api, stored, bundled):
    objects = enrich(
        processor,
        build_message(
            "https://example.com",
            stored=[stored_marking(stored)] if stored else None,
            bundled=[bundled_marking(bundled)] if bundled else None,
        ),
    )

    assert names(objects, one(objects, "note")) == {"TLP:GREEN"}


@pytest.mark.parametrize("level", ["TLP:GREEN", "TLP:AMBER", "TLP:RED"])
def test_no_screenshot_above_tlp_clear(api, level):
    settings = {**SETTINGS_DICT["connector"], "max_tlp": "red"}
    processor = build_processor(connector=settings)
    objects = enrich(
        processor, build_message("https://example.com", stored=[stored_marking(level)])
    )

    assert [url.rsplit("/", 1)[1] for url in api.urls] == ["web_read_url"]
    assert [obj["type"] for obj in objects] == [
        "identity",
        "marking-definition",
        "note",
    ]


def test_no_screenshot_when_the_configured_tlp_is_above_clear(api):
    objects = enrich(
        build_processor(tlp_level="green"), build_message("https://example.com")
    )

    assert len(api.calls) == 1
    assert names(objects, one(objects, "note")) == {"TLP:GREEN"}


@pytest.mark.parametrize("level", ["TLP:CLEAR", "TLP:WHITE"])
def test_a_screenshot_of_a_clear_observable(processor, api, level):
    message = build_message(
        "https://example.com",
        stored=[stored_marking(level)],
        bundled=[bundled_marking(level)],
    )

    assert one(enrich(processor, message), "url")["x_opencti_files"]


@pytest.mark.parametrize(
    "definition",
    [
        bundled_marking("TLP:AMBER"),
        {"x_opencti_definition_type": "TLP", "x_opencti_definition": "TLP:AMBER"},
        {"definition_type": "tlp", "definition": {"tlp": "amber"}},
        {"name": "TLP:AMBER"},
        {"definition_type": "TLP", "definition": "TLP:EX:CUSTOM"},
        {"definition_type": "statement", "definition": {"statement": "TLP:SECRET"}},
        {"definition_type": "TLP", "name": "SECRET"},
        {},
    ],
)
def test_a_restricted_bundle_is_not_sent(processor, api, definition):
    """The observable stored in OpenCTI is clear, the one of the bundle is not."""
    marking = {
        "type": "marking-definition",
        "id": "marking-definition--b1a5e4f0-7d55-4f5e-9a3b-0d8b5a8f7c11",
        **definition,
    }
    message = build_message(
        "https://example.com", stored=[stored_marking("TLP:CLEAR")], bundled=[marking]
    )

    with pytest.raises(UnsupportedEntityError):
        processor.process(message)

    assert api.calls == []


@pytest.mark.parametrize(
    "message",
    [
        build_message(
            "https://example.com",
            object_marking_refs=[bundled_marking("TLP:RED")["id"]],
        ),
        build_message(
            "https://example.com", object_marking_refs=[bundled_marking(PAP)["id"]]
        ),
        build_message(
            "https://example.com", stored=[stored_marking(PAP, standard_id=None)]
        ),
        build_message("https://example.com", stored=[stored_marking("TLP:EX:CUSTOM")]),
    ],
    ids=["known id", "unknown id", "no id", "custom TLP"],
)
def test_a_marking_that_is_only_an_id_is_not_guessed(processor, api, message):
    with pytest.raises(UnsupportedEntityError):
        processor.process(message)

    assert api.calls == []


@pytest.mark.parametrize("in_bundle", [True, False])
def test_the_other_markings_are_kept(processor, api, in_bundle):
    marking = stored_marking(PAP)
    # What pycti puts in the bundle for a marking that is not a TLP.
    bundled = {
        **bundled_marking(PAP),
        "definition_type": "pap",
        "definition": {"pap": "pap:green"},
    }
    objects = enrich(
        processor,
        build_message(
            "https://example.com",
            stored=[marking],
            bundled=[bundled] if in_bundle else None,
        ),
    )

    note = one(objects, "note")
    (picture,) = one(objects, "url")["x_opencti_files"]
    assert names(objects, note) == {"TLP:CLEAR", PAP}
    assert picture["object_marking_refs"] == note["object_marking_refs"]
    # The definition is the stored one, so that OpenCTI keeps it as it is.
    (definition,) = [obj for obj in objects if obj["id"] == marking["standard_id"]]
    assert definition["x_opencti_definition_type"] == "PAP"
    assert definition["x_opencti_definition"] == PAP
    assert definition["x_opencti_order"] == marking["x_opencti_order"]
    assert definition["x_opencti_color"] == marking["x_opencti_color"]


def test_a_marking_that_only_the_bundle_has_is_kept(processor, api):
    marking = bundled_marking(PAP)
    objects = enrich(processor, build_message("https://example.com", bundled=[marking]))

    assert marking["id"] in one(objects, "note")["object_marking_refs"]
    # The bundle that is sent holds it already.
    assert marking["id"] not in [obj["id"] for obj in objects]


# Failures


def test_a_site_that_does_not_exist_adds_nothing(processor, api):
    api.read = api.picture = reply(400, {"code": "site_not_found"})

    assert processor.process(build_message("https://no-such-site.com")) == []


def test_the_text_is_kept_when_the_screenshot_fails(processor, api):
    api.picture = reply(500, {})
    objects = enrich(processor, build_message("https://example.com"))

    assert [obj["type"] for obj in objects] == [
        "identity",
        "marking-definition",
        "note",
    ]


@pytest.mark.parametrize("status", [400, 500])
def test_the_screenshot_is_kept_when_the_text_fails(processor, api, status):
    api.read = reply(status, {})
    objects = enrich(processor, build_message("https://example.com"))

    assert [obj["type"] for obj in objects] == [
        "identity",
        "marking-definition",
        "url",
    ]


@pytest.mark.parametrize("status", [401, 402, 403, 429])
def test_a_refused_key_or_account_stops_after_one_call(processor, api, status):
    api.read = reply(status, {"error": "CANARY"})

    with pytest.raises(DataRetrievalError) as raised:
        processor.process(build_message("https://example.com"))

    assert len(api.calls) == 1
    printed = "".join(traceback.format_exception(raised.value))
    assert str(status) in str(raised.value)
    assert "CANARY" not in printed
    assert API_KEY not in printed


@pytest.mark.parametrize(
    "read, picture",
    [
        (500, 500),
        (400, 500),
        (500, 400),
    ],
)
def test_a_failure_puts_the_work_in_error(processor, api, read, picture):
    api.read, api.picture = reply(read, {}), reply(picture, {})

    with pytest.raises(DataRetrievalError, match="HTTP 500"):
        processor.process(build_message("https://example.com"))


def test_a_network_failure_puts_the_work_in_error(processor, api):
    api.read = api.picture = requests.ConnectionError("CANARY")

    with pytest.raises(DataRetrievalError, match="ConnectionError") as raised:
        processor.process(build_message("https://example.com"))

    assert "CANARY" not in "".join(traceback.format_exception(raised.value))
