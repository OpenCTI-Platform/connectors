"""Tests of the CPE parsing and of the version helpers."""

import pytest
from conftest import build_cve, build_match
from nvd_client import Cpe
from nvd_client.cpe import clean_version, version_key


@pytest.mark.parametrize(
    "value, name, version",
    [
        (
            "cpe:2.3:a:microsoft:sharepoint_server:2019:*:*:*:*:*:*:*",
            "cpe:2.3:a:microsoft:sharepoint_server:2019:*:*:*:*:*:*:*",
            "2019",
        ),
        (
            "cpe:2.3:a:apache:http_server",
            "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            None,
        ),
        (
            "cpe:2.3:a:v:p:1.0\\:2:*:*:*:*:*:*:*",
            "cpe:2.3:a:v:p:1.0\\:2:*:*:*:*:*:*:*",
            "1.0:2",
        ),
        (
            "cpe:/a:Apache:http_server:2.4.49",
            "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            "2.4.49",
        ),
        ("cpe:/a:v:c%2b%2b::sp1", "cpe:2.3:a:v:c\\+\\+:*:sp1:*:*:*:*:*:*", None),
        ("cpe:2.3:o:v:p:-:*:*:*:*:*:*:*", "cpe:2.3:o:v:p:-:*:*:*:*:*:*:*", None),
        # The edition of a 2.2 URI can pack the attributes that only exist in 2.3
        (
            "cpe:/a:v:p:1.0::~~enterprise~windows~x64~",
            "cpe:2.3:a:v:p:1.0:*:*:*:enterprise:windows:x64:*",
            "1.0",
        ),
        (
            "cpe:/a:v:p:1.0:sp1:~pro~~~~:fr",
            "cpe:2.3:a:v:p:1.0:sp1:pro:fr:*:*:*:*",
            "1.0",
        ),
    ],
)
def test_parse(value, name, version):
    cpe = Cpe.parse(value)
    assert cpe.name == name
    assert cpe.version == version


@pytest.mark.parametrize(
    "value",
    ["", "sharepoint", "cpe:2.3:a:microsoft", "cpe:2.3:a:microsoft:*:1", "cpe:/z:a:b"],
)
def test_parse_should_refuse_an_invalid_cpe(value):
    with pytest.raises(ValueError):
        Cpe.parse(value)


@pytest.mark.parametrize(
    "version, expected",
    [("2.4.49", "2.4.49:*"), ("2013 SP1", "2013:sp1"), ("1.0+b", "1.0\\+b:*")],
)
def test_with_version(version, expected):
    cpe = Cpe.parse("cpe:2.3:a:v:p").with_version(version)
    assert cpe.name == f"cpe:2.3:a:v:p:{expected}:*:*:*:*:*:*"


@pytest.mark.parametrize(
    "version, expected",
    [("v1.2", "1.2"), (" 1.2 ", "1.2"), ("vista", "vista"), ("*", None), ("N/A", None)],
)
def test_clean_version(version, expected):
    assert clean_version(version) == expected


def test_version_key_should_order_versions():
    ordered = ["1.0-rc1", "1.0", "1.0a", "1.0.1", "1.0.9", "1.0.10", "1.1"]
    assert sorted(reversed(ordered), key=version_key) == ordered


@pytest.mark.parametrize(
    "cpe, bounds, text, covered",
    [
        ("v:p:1.5", {}, "1.5", True),
        ("v:p:1.6", {}, "1.6", False),
        ("v:p:*", {}, "all versions (no version given by NVD)", True),
        ("v:p:-", {}, "unspecified version", False),
        (  # SharePoint Server Subscription Edition
            "v:p:-:*:*:*:subscription",
            {},
            "unspecified version (edition: subscription)",
            False,
        ),
        (
            "v:p:*:*:*:*:subscription",
            {"versionEndExcluding": "16.0"},
            "< 16.0 (edition: subscription)",
            True,
        ),
        (
            "v:p:*",
            {"versionStartIncluding": "1.0", "versionEndExcluding": "1.5"},
            ">= 1.0, < 1.5",
            False,
        ),
        (
            "v:p:*",
            {"versionStartExcluding": "1.4", "versionEndIncluding": "1.5"},
            "> 1.4, <= 1.5",
            True,
        ),
    ],
)
def test_cpe_match(cpe, bounds, text, covered):
    cve = build_cve("CVE-2024-0001", build_match(cpe, **bounds))
    match = cve.configurations[0].nodes[0].cpe_match[0]
    assert match.affected_versions == text
    assert match.covers("1.5") is covered
