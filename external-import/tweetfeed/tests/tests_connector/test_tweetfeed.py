from datetime import datetime
from unittest.mock import MagicMock

import pytest
import requests
import stix2
from pycti import Indicator
from tweetfeed import TweetFeed

# ---------------------------------------------------------------------------
# _generate_path
# ---------------------------------------------------------------------------


def test_generate_path_returns_today_csv_for_current_date():
    today = datetime.now().strftime("%Y%m%d")
    url = TweetFeed._generate_path(today)
    assert (
        url
        == "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv"
    )


def test_generate_path_returns_correct_url_for_past_date():
    url = TweetFeed._generate_path("20260609")
    assert (
        url
        == "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2026/202606/20260609.csv"
    )


def test_generate_path_returns_correct_url_across_months():
    url = TweetFeed._generate_path("20260501")
    assert (
        url
        == "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2026/202605/20260501.csv"
    )


def test_generate_path_returns_correct_url_across_years():
    url = TweetFeed._generate_path("20251231")
    assert (
        url
        == "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2025/202512/20251231.csv"
    )


# ---------------------------------------------------------------------------
# _validate_ipv4
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip",
    [
        "1.2.3.4",
        "0.0.0.0",
        "255.255.255.255",
        "192.168.1.100",
        "10.0.0.1",
    ],
)
def test_validate_ipv4_accepts_valid_addresses(ip):
    assert TweetFeed._validate_ipv4(ip)


@pytest.mark.parametrize(
    "ip",
    [
        "256.0.0.1",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.4/24",
        "not-an-ip",
        "",
        "1.2.3.",
    ],
)
def test_validate_ipv4_rejects_invalid_addresses(ip):
    assert not TweetFeed._validate_ipv4(ip)


# ---------------------------------------------------------------------------
# _validate_domain
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain",
    [
        "example.com",
        "sub.example.com",
        "xn--nxasmq6b.com",
        "my-domain.co.uk",
    ],
)
def test_validate_domain_accepts_valid_domains(domain):
    assert TweetFeed._validate_domain(domain)


@pytest.mark.parametrize(
    "domain",
    [
        "-invalid.com",
        "no-tld",
        "http://example.com",
        "",
        "example",
    ],
)
def test_validate_domain_rejects_invalid_domains(domain):
    assert not TweetFeed._validate_domain(domain)


# ---------------------------------------------------------------------------
# _validate_urls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://example.com/path",
        "https://example.com/path?q=1&r=2",
        "https://example.org?q=a'b",
        "https://example.org#a'b",
        "https://us'er:pa'ss@example.org/path",
        "https://us'er@example.org?q=a'b",
    ],
)
def test_validate_urls_accepts_valid_urls(url):
    assert TweetFeed._validate_urls(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com",
        "example.com",
        "http://",
        "",
        "https://exa'mple.org",
        "https://exa'mple.org/path",
        "https://example.o'rg?q=a",
        "https://user@exa'mple.org/path",
        "https://exa'mple.org?q=@example.com",
        "https://exa'mple.org/@example.com",
        "ftp://us'er@example.com",
    ],
)
def test_validate_urls_rejects_invalid_urls(url):
    assert not TweetFeed._validate_urls(url)


# ---------------------------------------------------------------------------
# _validate_sha256
# ---------------------------------------------------------------------------


def test_validate_sha256_accepts_valid_hash():
    valid = "a" * 64
    assert TweetFeed._validate_sha256(valid)


def test_validate_sha256_accepts_mixed_case():
    valid = "A" * 32 + "f" * 32
    assert TweetFeed._validate_sha256(valid)


@pytest.mark.parametrize(
    "h",
    [
        "a" * 63,
        "a" * 65,
        "g" * 64,
        "",
    ],
)
def test_validate_sha256_rejects_invalid_hash(h):
    assert not TweetFeed._validate_sha256(h)


# ---------------------------------------------------------------------------
# _validate_md5
# ---------------------------------------------------------------------------


def test_validate_md5_accepts_valid_hash():
    valid = "b" * 32
    assert TweetFeed._validate_md5(valid)


@pytest.mark.parametrize(
    "h",
    [
        "b" * 31,
        "b" * 33,
        "z" * 32,
        "",
    ],
)
def test_validate_md5_rejects_invalid_hash(h):
    assert not TweetFeed._validate_md5(h)


# ---------------------------------------------------------------------------
# download_ioc_file
# ---------------------------------------------------------------------------


@pytest.fixture
def tweetfeed_instance():
    """Instantiate TweetFeed without calling __init__ to avoid heavy dependencies."""
    instance = TweetFeed.__new__(TweetFeed)
    instance.session = requests.Session()
    return instance


def test_download_ioc_file_returns_content_on_200(tweetfeed_instance, requests_mock):
    url = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv"
    expected = b"2026-06-10,user,ip,1.2.3.4,#phishing,https://x.com/1"
    requests_mock.get(url, content=expected, status_code=200)

    result = tweetfeed_instance.download_ioc_file(url)

    assert result == expected


def test_download_ioc_file_returns_empty_bytes_on_404(
    tweetfeed_instance, requests_mock
):
    url = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/2026/202601/20260101.csv"
    requests_mock.get(url, status_code=404)

    result = tweetfeed_instance.download_ioc_file(url)

    assert result == b""


def test_download_ioc_file_returns_empty_bytes_on_network_error(
    tweetfeed_instance, requests_mock
):
    url = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv"
    requests_mock.get(url, exc=requests.exceptions.ConnectionError)

    result = tweetfeed_instance.download_ioc_file(url)

    assert result == b""


# ---------------------------------------------------------------------------
# indicator pattern escaping & validation
# ---------------------------------------------------------------------------

SHA256 = "a" * 64
MD5 = "b" * 32


@pytest.fixture
def indicator_connector():
    """TweetFeed creating indicators only, against a mocked OpenCTI API."""
    instance = TweetFeed.__new__(TweetFeed)
    instance.helper = MagicMock()
    instance.helper.api.indicator.create.return_value = {"id": "indicator-id"}
    instance.create_indicators = True
    instance.create_observables = False
    instance.update = False
    instance.score = 50
    instance.tlp_marking_id = "marking-id"
    instance.organization = {"id": "organization-id"}
    instance.data = {"Date": "2026-06-10T00:00:00.000Z"}
    return instance


def _assert_valid_stix_indicator(kwargs, expected_pattern):
    assert kwargs["pattern"] == expected_pattern
    assert kwargs["stix_id"] == Indicator.generate_id(expected_pattern)
    stix2.Indicator(
        id=kwargs["stix_id"],
        pattern=kwargs["pattern"],
        pattern_type=kwargs["pattern_type"],
    )


@pytest.mark.parametrize("tags", [[""], ["phishing"]])
@pytest.mark.parametrize(
    "ioc_type, value, expected_pattern",
    [
        ("domain", "example.com", "[domain-name:value = 'example.com']"),
        ("ip", "1.2.3.4", "[ipv4-addr:value = '1.2.3.4']"),
        ("url", "https://example.com/a", "[url:value = 'https://example.com/a']"),
        ("sha256", SHA256, f"[file:hashes.'sha-256' = '{SHA256}']"),
        ("md5", MD5, f"[file:hashes.'md5' = '{MD5}']"),
        (
            "url",
            "https://example.org/a'b\\c",
            r"[url:value = 'https://example.org/a\'b\\c']",
        ),
    ],
)
def test_create_indicators_i_builds_valid_stix_pattern(
    indicator_connector, ioc_type, value, expected_pattern, tags
):
    ioc = {"type": ioc_type, "value": value, "tags": tags}

    indicator = indicator_connector.create_indicators_i(ioc, {"id": "ref-id"}, tags)

    assert indicator == {"id": "indicator-id"}
    kwargs = indicator_connector.helper.api.indicator.create.call_args.kwargs
    assert kwargs["name"] == value
    assert kwargs["objectLabel"] == (tags if tags[0] else None)
    _assert_valid_stix_indicator(kwargs, expected_pattern)


def test_parse_ioc_csv_imports_urls_with_quotes_and_backslashes(indicator_connector):
    ioc_csv = "\n".join(
        [
            "2026-06-10 00:00:00,user,url,https://example.org/a'b,#phishing,https://x.com/1",
            "2026-06-10 00:00:01,user,url,https://example.org/a\\b,,https://x.com/2",
            f"2026-06-10 00:00:02,user,sha256,{SHA256},#phishing,https://x.com/3",
            f"2026-06-10 00:00:03,user,md5,{MD5},,https://x.com/4",
        ]
    ).encode()

    indicator_connector.parse_ioc_csv(ioc_csv)

    calls = indicator_connector.helper.api.indicator.create.call_args_list
    expected_patterns = [
        r"[url:value = 'https://example.org/a\'b']",
        r"[url:value = 'https://example.org/a\\b']",
        f"[file:hashes.'sha-256' = '{SHA256}']",
        f"[file:hashes.'md5' = '{MD5}']",
    ]
    assert len(calls) == len(expected_patterns)
    for call, expected_pattern in zip(calls, expected_patterns):
        _assert_valid_stix_indicator(call.kwargs, expected_pattern)


def test_parse_ioc_csv_imports_urls_with_quotes_in_query_or_userinfo(
    indicator_connector,
):
    ioc_csv = "\n".join(
        [
            "2026-06-10 00:00:00,user,url,https://example.org?q=a'b,#phishing,https://x.com/1",
            "2026-06-10 00:00:01,user,url,https://us'er@example.org/a,,https://x.com/2",
            "2026-06-10 00:00:02,user,url,https://exa'mple.org/a,,https://x.com/3",
        ]
    ).encode()

    indicator_connector.parse_ioc_csv(ioc_csv)

    calls = indicator_connector.helper.api.indicator.create.call_args_list
    expected_patterns = [
        r"[url:value = 'https://example.org?q=a\'b']",
        r"[url:value = 'https://us\'er@example.org/a']",
    ]
    assert len(calls) == len(expected_patterns)
    for call, expected_pattern in zip(calls, expected_patterns):
        _assert_valid_stix_indicator(call.kwargs, expected_pattern)


def test_parse_ioc_csv_keeps_importing_after_multiline_and_short_rows(
    indicator_connector,
):
    ioc_csv = "\r\n".join(
        [
            '2026-06-10 00:00:00,"evil\nuser",ip,1.2.3.4,#phishing,https://x.com/1',
            '2026-06-10 00:00:01,user,url,"https://example.org/a\nb",,https://x.com/2',
            "2026-06-10 00:00:02,user,ip",
            "",
            " 2026-06-10 00:00:03,user,domain,example.com,#phishing #scam,https://x.com/3 ",
        ]
    ).encode()

    indicator_connector.parse_ioc_csv(ioc_csv)

    api = indicator_connector.helper.api
    expected_patterns = [
        "[ipv4-addr:value = '1.2.3.4']",
        "[domain-name:value = 'example.com']",
    ]
    calls = api.indicator.create.call_args_list
    assert len(calls) == len(expected_patterns)
    for call, expected_pattern in zip(calls, expected_patterns):
        _assert_valid_stix_indicator(call.kwargs, expected_pattern)
    assert [c.kwargs["url"] for c in api.external_reference.create.call_args_list] == [
        "https://x.com/1",
        "https://x.com/3",
    ]
    warning = indicator_connector.helper.connector_logger.warning
    warning.assert_called_once()
    assert warning.call_args.kwargs["meta"]["fields"] == 3


def test_parse_ioc_csv_keeps_tag_parsing(indicator_connector):
    indicator_connector.process_line = MagicMock()
    ioc_csv = (
        b"2026-06-10 00:00:00,user,ip,1.2.3.4,#phishing #scam,https://x.com/1\n"
        b"2026-06-10 00:00:01,user,ip,5.6.7.8,,https://x.com/2\n"
    )

    indicator_connector.parse_ioc_csv(ioc_csv)

    rows = [call.args[0] for call in indicator_connector.process_line.call_args_list]
    assert [row[4] for row in rows] == [["phishing", "scam"], [""]]


@pytest.mark.parametrize(
    "ioc_type, algorithm, digest",
    [("md5", "md5", MD5), ("sha256", "sha-256", SHA256)],
)
def test_invalid_hash_indicator_logs_warning_and_continues(
    indicator_connector, ioc_type, algorithm, digest
):
    for value in ("a'b\\c", digest):
        indicator_connector.process_line(
            ["2026-06-10", "user", ioc_type, value, [""], "https://x.com/1"]
        )

    warning = indicator_connector.helper.connector_logger.warning
    warning.assert_called_once()
    assert warning.call_args.kwargs["meta"]["pattern"] == (
        rf"[file:hashes.'{algorithm}' = 'a\'b\\c']"
    )
    create = indicator_connector.helper.api.indicator.create
    create.assert_called_once()
    _assert_valid_stix_indicator(
        create.call_args.kwargs, f"[file:hashes.'{algorithm}' = '{digest}']"
    )


def test_parse_ioc_csv_handles_csv_error_gracefully(indicator_connector):
    import csv as csv_module

    ioc_csv = (
        b"2026-06-10 00:00:00,user,ip,1.2.3.4,#phishing,https://x.com/1\n"
        b'2026-06-10 00:00:01,user,ip,"' + b"x" * 64 + b",#phishing,https://x.com/2\n"
    )
    old_limit = csv_module.field_size_limit(32)
    try:
        indicator_connector.parse_ioc_csv(ioc_csv)
    finally:
        csv_module.field_size_limit(old_limit)

    assert indicator_connector.helper.api.indicator.create.call_count == 1
    indicator_connector.helper.connector_logger.warning.assert_called_once()
