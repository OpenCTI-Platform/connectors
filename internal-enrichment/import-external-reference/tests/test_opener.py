import urllib.error

import pytest
from url_policy import build_checked_opener

# Addresses the `fake_internet` fixture gives to allowed.test and other-allowed.test.
ALLOWED_IP = "93.184.215.14"
OTHER_ALLOWED_IP = "93.184.215.15"


def test_opener_connects_to_the_checked_address_and_keeps_the_host_header(
    fake_internet, local_server
):
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")

    with build_checked_opener().open("http://allowed.test/report.pdf") as response:
        body = response.read()

    assert body == b"%PDF-allowed"
    assert fake_internet.connections == [(ALLOWED_IP, 80)]
    assert local_server.requests == [("allowed.test", "/report.pdf")]


def test_opener_follows_a_redirect_to_an_allowed_url(fake_internet, local_server):
    local_server.routes["/start"] = (
        302,
        {"Location": "http://other-allowed.test/report.pdf"},
        b"",
    )
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-redirected")

    with build_checked_opener().open("http://allowed.test/start") as response:
        body = response.read()

    assert body == b"%PDF-redirected"
    assert fake_internet.connections == [(ALLOWED_IP, 80), (OTHER_ALLOWED_IP, 80)]


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("file:///etc/hosts", id="file"),
        pytest.param("ftp://allowed.test/x", id="ftp"),
        pytest.param("data:text/plain,hello", id="data"),
    ],
)
def test_opener_has_no_handler_for_non_http_schemes(fake_internet, url):
    with pytest.raises(urllib.error.URLError, match="unknown url type"):
        build_checked_opener().open(url)

    assert fake_internet.connections == []


# ─── Through an upstream proxy (HTTP_PROXY, HTTPS_PROXY, NO_PROXY) ─────────────


def test_opener_sends_http_through_the_configured_proxy(
    monkeypatch, upstream_proxy, local_server
):
    """The proxy sits on 127.0.0.1 and is used as configured."""
    monkeypatch.setenv("http_proxy", upstream_proxy.url)

    with build_checked_opener().open("http://allowed.test/report.pdf") as response:
        body = response.read()

    assert body == b"via upstream proxy: http://allowed.test/report.pdf"
    assert upstream_proxy.requests == [("GET", "http://allowed.test/report.pdf", None)]
    assert local_server.requests == []


def test_opener_sends_the_proxy_credentials(monkeypatch, upstream_proxy):
    host_port = upstream_proxy.url.removeprefix("http://")
    monkeypatch.setenv("http_proxy", f"http://user:pass@{host_port}")

    build_checked_opener().open("http://allowed.test/report.pdf").close()

    assert upstream_proxy.requests[0][2] == "Basic dXNlcjpwYXNz"


def test_opener_lets_the_proxy_resolve_names_unknown_locally(
    monkeypatch, upstream_proxy
):
    monkeypatch.setenv("http_proxy", upstream_proxy.url)

    with build_checked_opener().open("http://only-proxy-knows.test/x") as response:
        body = response.read()

    assert body == b"via upstream proxy: http://only-proxy-knows.test/x"


def test_opener_tunnels_https_through_the_proxy(monkeypatch, upstream_proxy):
    monkeypatch.setenv("https_proxy", upstream_proxy.url)
    upstream_proxy.refuse_connect = True

    with pytest.raises(urllib.error.URLError, match="403"):
        build_checked_opener().open("https://allowed.test/report.pdf")

    assert upstream_proxy.requests == [("CONNECT", "allowed.test:443", None)]


def test_opener_connects_directly_to_no_proxy_hosts(
    monkeypatch, fake_internet, upstream_proxy, local_server
):
    monkeypatch.setenv("http_proxy", upstream_proxy.url)
    monkeypatch.setenv("no_proxy", "allowed.test")
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")

    build_checked_opener().open("http://allowed.test/report.pdf").close()

    assert fake_internet.connections == [(ALLOWED_IP, 80)]
    assert upstream_proxy.requests == []


def test_opener_honours_the_no_proxy_entry_of_the_given_mapping(
    monkeypatch, fake_internet, upstream_proxy, local_server
):
    """NO_PROXY comes from the mapping, not from the live environment."""
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")
    proxies = {"http": upstream_proxy.url, "no": "allowed.test"}

    build_checked_opener(proxies=proxies).open("http://allowed.test/report.pdf").close()

    assert fake_internet.connections == [(ALLOWED_IP, 80)]
    assert upstream_proxy.requests == []


def test_opener_ignores_proxies_it_does_not_support(
    monkeypatch, fake_internet, local_server
):
    monkeypatch.setenv("http_proxy", "gopher://proxy.test:70")
    monkeypatch.setenv("ftp_proxy", "http://proxy.test:3128")
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")

    build_checked_opener().open("http://allowed.test/report.pdf").close()
    with pytest.raises(urllib.error.URLError, match="unknown url type"):
        build_checked_opener().open("ftp://allowed.test/x")

    assert fake_internet.connections == [(ALLOWED_IP, 80)]


# ─── https:// proxies ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "variables",
    [
        pytest.param(["http_proxy"], id="http_proxy"),
        # urllib then opens the request again as https, to the same proxy.
        pytest.param(["http_proxy", "https_proxy"], id="http_proxy-and-https_proxy"),
    ],
)
def test_opener_sends_http_urls_over_tls_to_an_https_proxy(
    monkeypatch, tls_upstream_proxy, proxy_tls, variables
):
    for variable in variables:
        monkeypatch.setenv(variable, tls_upstream_proxy.url)

    opener = build_checked_opener(proxy_tls.client_context)
    with opener.open("http://allowed.test/report.pdf") as response:
        body = response.read()

    assert body == b"via upstream proxy: http://allowed.test/report.pdf"
    assert tls_upstream_proxy.requests == [
        ("GET", "http://allowed.test/report.pdf", None)
    ]


# ─── SOCKS proxies ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "scheme, sent_host, version",
    [
        pytest.param("socks4", ALLOWED_IP, 4, id="socks4"),
        pytest.param("socks4a", "allowed.test", 4, id="socks4a"),
        pytest.param("socks5", ALLOWED_IP, 5, id="socks5"),
        pytest.param("socks5h", "allowed.test", 5, id="socks5h"),
    ],
)
def test_opener_downloads_through_a_socks_proxy(
    monkeypatch, socks_proxy, local_server, scheme, sent_host, version
):
    monkeypatch.setenv("http_proxy", socks_proxy.url(scheme))
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")

    with build_checked_opener().open("http://allowed.test/report.pdf") as response:
        body = response.read()

    assert body == b"%PDF-allowed"
    assert socks_proxy.requests == [(version, sent_host, 80, None)]
    assert local_server.requests == [("allowed.test", "/report.pdf")]


def test_opener_tunnels_https_through_a_socks_proxy(monkeypatch, socks_proxy):
    """The SOCKS fixture tunnels to a plain HTTP server, so TLS then fails."""
    monkeypatch.setenv("https_proxy", socks_proxy.url("socks5h"))

    with pytest.raises(urllib.error.URLError):
        build_checked_opener().open("https://allowed.test/report.pdf")

    assert socks_proxy.requests == [(5, "allowed.test", 443, None)]


def test_opener_sends_socks_credentials(monkeypatch, socks_proxy, local_server):
    socks_proxy.credentials = ("user", "pass")
    monkeypatch.setenv("http_proxy", socks_proxy.url("socks5h", "user:pass@"))

    with pytest.raises(urllib.error.HTTPError):
        build_checked_opener().open("http://allowed.test/missing")

    assert socks_proxy.requests == [(5, "allowed.test", 80, "user")]


def test_opener_connects_directly_to_no_proxy_hosts_despite_a_socks_proxy(
    monkeypatch, fake_internet, socks_proxy, local_server
):
    monkeypatch.setenv("http_proxy", socks_proxy.url("socks5h"))
    monkeypatch.setenv("no_proxy", "allowed.test")
    local_server.routes["/report.pdf"] = (200, {}, b"%PDF-allowed")

    build_checked_opener().open("http://allowed.test/report.pdf").close()

    assert fake_internet.connections[0] == (ALLOWED_IP, 80)
    assert socks_proxy.requests == []


def test_opener_reports_a_socks_refusal_as_a_url_error(monkeypatch, socks_proxy):
    socks_proxy.refuse = True
    monkeypatch.setenv("http_proxy", socks_proxy.url("socks5h"))

    with pytest.raises(urllib.error.URLError, match="refused"):
        build_checked_opener().open("http://allowed.test/report.pdf")


def test_opener_raises_http_error_on_error_status(fake_internet, local_server):
    with pytest.raises(urllib.error.HTTPError) as error:
        build_checked_opener().open("http://allowed.test/missing")

    assert error.value.code == 404
