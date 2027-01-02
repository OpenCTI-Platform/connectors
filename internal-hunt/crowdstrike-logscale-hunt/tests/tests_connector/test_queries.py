import re

import pytest
from connector import queries


def pattern_of(kind, values):
    query = queries.values_filter(kind, ["field"], values)
    text, flags = re.fullmatch(r"field = /(.*)/(i?)", query, re.S).groups()
    return re.compile(text, re.I if flags else 0)


@pytest.mark.parametrize(
    "kind, value, found, ignored",
    [
        ("ipv4", "10.0.0.1", ["10.0.0.1"], ["10.0.0.10", "110.0.0.1", "10x0.0.1"]),
        (
            "ipv6",
            "2001:DB8::1",
            [
                "2001:db8::1",
                "2001:db8:0:0:0:0:0:1",
                "2001:0db8:0000:0000:0000:0000:0000:0001",
            ],
            ["2001:db8::11"],
        ),
        ("domain", "Evil.com", ["evil.COM", "evil.com."], ["www.evil.com", "evilxcom"]),
        ("url", "http://a.com", ["http://a.com", "http://a.com/"], ["http://a.com/b"]),
        ("url", "http://a.com/B?c=*", ["http://a.com/B?c=*"], ["http://a.com/b?c=*"]),
        ("sha256", "AB", ["ab"], ["abc"]),
    ],
)
def test_a_value_matches_itself_only(kind, value, found, ignored):
    pattern = pattern_of(kind, [value, "other"])
    for text in found:
        assert pattern.match(text), text
        assert queries.normalize(kind, text) == queries.normalize(kind, value)
    for text in ignored:
        assert not pattern.match(text), text


def test_values_summary():
    query = queries.values_summary(
        "md5", ["a", "b.c"], ["aa", "bb"], ["host", "h.name"], 100
    )
    assert query.splitlines() == [
        "a = /^(?:aa|bb)$/i or b.c = /^(?:aa|bb)$/i",
        '| regex("^(?<_opencti_value0>aa|bb)$", field=a, flags=i, strict=false)',
        '| regex("^(?<_opencti_value1>aa|bb)$", field=b.c, flags=i, strict=false)',
        "| _opencti_host := coalesce([host, h.name])",
        '| default(value="", field=[_opencti_value0, _opencti_value1, _opencti_host], replaceEmpty=true)',
        "| groupBy([_opencti_value0, _opencti_value1, _opencti_host], limit=100, "
        "function=[count(as=_opencti_events), min(@timestamp, as=_opencti_first), "
        "max(@timestamp, as=_opencti_last)])",
    ]


def test_a_value_cannot_leave_its_regular_expression():
    query = queries.values_summary("url", ["f"], ['x/i | drop("a")'], ["h"], 1)
    first, second = query.splitlines()[:2]
    assert first == r'f = /^(?:x\/i \| drop\("a"\))$/'
    assert r"x\/i \| drop\(\"a\"\)" in second
    assert not queries.is_searchable("a\nb")
