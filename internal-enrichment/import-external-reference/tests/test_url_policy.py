import socket
import time

import pytest
from url_policy import (
    DestinationError,
    ProxyError,
    check_proxied_destination,
    check_url,
    create_checked_connection,
    is_allowed_ip,
    open_socks_tunnel,
    proxy_url_for,
    resolve_allowed,
    usable_proxies,
)

# ─── is_allowed_ip ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "address",
    ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"],
)
def test_is_allowed_ip_accepts_allowed_addresses(address):
    assert is_allowed_ip(address) is True


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("127.0.0.1", id="ipv4-local"),
        pytest.param("10.0.0.5", id="rfc1918-10"),
        pytest.param("172.16.0.1", id="rfc1918-172"),
        pytest.param("192.168.1.1", id="rfc1918-192"),
        pytest.param("100.64.0.1", id="cgnat"),
        pytest.param("0.0.0.0", id="ipv4-unspecified"),
        pytest.param("255.255.255.255", id="ipv4-broadcast"),
        pytest.param("224.0.0.1", id="ipv4-multicast"),
        pytest.param("::1", id="ipv6-local"),
        pytest.param("::", id="ipv6-unspecified"),
        pytest.param("fc00::1", id="ipv6-unique-local"),
        pytest.param("fe80::1", id="ipv6-link-local"),
        pytest.param("ff02::1", id="ipv6-multicast"),
    ],
)
def test_is_allowed_ip_rejects_disallowed_addresses(address):
    assert is_allowed_ip(address) is False


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("::ffff:127.0.0.1", id="mapped-local"),
        pytest.param("::ffff:10.0.0.5", id="mapped-restricted"),
    ],
)
def test_is_allowed_ip_rejects_ipv4_mapped_disallowed_addresses(address):
    assert is_allowed_ip(address) is False


def test_is_allowed_ip_accepts_ipv4_mapped_allowed_address():
    assert is_allowed_ip("::ffff:8.8.8.8") is True


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("2002:7f00:1::", id="6to4-local"),
        pytest.param("::127.0.0.1", id="ipv4-compatible-local"),
        pytest.param("::7f00:1", id="ipv4-compatible-local-hex"),
        pytest.param("::10.0.0.5", id="ipv4-compatible-restricted"),
        pytest.param("::ffff:0:127.0.0.1", id="ipv4-translated-local"),
        pytest.param("::ffff:0:10.0.0.5", id="ipv4-translated-restricted"),
    ],
)
def test_is_allowed_ip_rejects_ipv6_embeddings_of_disallowed_ipv4(address):
    assert is_allowed_ip(address) is False


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("::8.8.8.8", id="ipv4-compatible"),
        pytest.param("::ffff:0:8.8.8.8", id="ipv4-translated"),
    ],
)
def test_is_allowed_ip_accepts_ipv6_embeddings_of_allowed_ipv4(address):
    assert is_allowed_ip(address) is True


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("2130706433", id="decimal-local"),
        pytest.param("0x7f000001", id="hex-local"),
        pytest.param("0x7f.0.0.1", id="dotted-hex-local"),
        pytest.param("0177.0.0.1", id="dotted-octal-local"),
        pytest.param("127.1", id="short-form-local"),
    ],
)
def test_is_allowed_ip_rejects_numeric_forms_of_disallowed_ipv4(address):
    assert is_allowed_ip(address) is False


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("134744072", id="decimal-8.8.8.8"),
        pytest.param("0x08080808", id="hex-8.8.8.8"),
    ],
)
def test_is_allowed_ip_parses_numeric_forms_instead_of_rejecting_them(address):
    assert is_allowed_ip(address) is True


@pytest.mark.parametrize("value", ["", "localhost", "example.com", "not an ip"])
def test_is_allowed_ip_returns_false_for_non_ip_strings(value):
    assert is_allowed_ip(value) is False


# ─── resolve_allowed ────────────────────────────────────────────────────────────


def _fake_getaddrinfo(*addresses):
    """Build a getaddrinfo stand-in that resolves any host to `addresses`."""

    def fake(host, port, *args, **kwargs):
        results = []
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sockaddr = (address, port, 0, 0) if ":" in address else (address, port)
            results.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return results

    return fake


def _failing_getaddrinfo(*args, **kwargs):
    raise AssertionError("IP literals must not go through DNS resolution")


def test_resolve_allowed_returns_allowed_ip_literal(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    assert resolve_allowed("8.8.8.8", 443) == ["8.8.8.8"]


def test_resolve_allowed_normalizes_numeric_ipv4_forms(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    assert resolve_allowed("134744072", 80) == ["8.8.8.8"]


@pytest.mark.parametrize(
    "host",
    [
        pytest.param("127.0.0.1", id="local"),
        pytest.param("2130706433", id="decimal-local"),
        pytest.param("0x7f.0.0.1", id="dotted-hex-local"),
        pytest.param("[::1]", id="bracketed-ipv6-local"),
        pytest.param("::ffff:127.0.0.1", id="mapped-local"),
        pytest.param("::127.0.0.1", id="ipv4-compatible-local"),
    ],
)
def test_resolve_allowed_rejects_disallowed_ip_literals_without_dns(monkeypatch, host):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    with pytest.raises(DestinationError):
        resolve_allowed(host, 80)


def test_resolve_allowed_rejects_localhost():
    with pytest.raises(DestinationError):
        resolve_allowed("localhost", 80)


def test_resolve_allowed_rejects_hostname_resolving_to_restricted_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("10.0.0.5"))

    with pytest.raises(DestinationError, match="10.0.0.5"):
        resolve_allowed("elasticsearch", 9200)


def test_resolve_allowed_rejects_hostname_when_any_resolved_address_is_not_allowed(
    monkeypatch,
):
    monkeypatch.setattr(
        socket, "getaddrinfo", _fake_getaddrinfo("93.184.215.14", "127.0.0.1")
    )

    with pytest.raises(DestinationError, match="127.0.0.1"):
        resolve_allowed("multi.example", 80)


def test_resolve_allowed_returns_every_allowed_address_once_in_resolver_order(
    monkeypatch,
):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo(
            "93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "93.184.215.14"
        ),
    )

    assert resolve_allowed("example.com", 443) == [
        "93.184.215.14",
        "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
    ]


def test_resolve_allowed_rejects_hostname_with_no_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo())

    with pytest.raises(DestinationError):
        resolve_allowed("empty.example", 80)


def test_resolve_allowed_lets_dns_failures_propagate(monkeypatch):
    def raise_gaierror(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", raise_gaierror)

    with pytest.raises(socket.gaierror):
        resolve_allowed("does-not-exist.invalid", 80)


# ─── check_url (no DNS lookup) ─────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "http://allowed.test/report",
        "https://ALLOWED.test:8443/x?y=1",
        "HTTP://8.8.8.8/",
        # Names are left to whoever connects: the egress proxy resolves them.
        "http://restricted.test:8080/",
        "http://only-proxy-knows.test/",
    ],
)
def test_check_url_target_accepts_http_urls_without_dns(monkeypatch, url):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    check_url(url)


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("http://127.0.0.1:8080/status", id="local"),
        pytest.param("http://[::1]/", id="ipv6-local"),
        pytest.param("http://2130706433/", id="decimal-local"),
        pytest.param("http://127.0.0.1./", id="local-trailing-dot"),
        pytest.param("ftp://allowed.test/x", id="ftp-scheme"),
        pytest.param("file:///etc/passwd", id="file-scheme"),
        pytest.param("http:///no-host", id="no-host"),
        pytest.param("http://allowed.test:99999/", id="invalid-port"),
    ],
)
def test_check_url_target_rejects_refused_urls_without_dns(monkeypatch, url):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    with pytest.raises(DestinationError):
        check_url(url)


# ─── Upstream proxies (HTTP_PROXY, HTTPS_PROXY, NO_PROXY) ──────────────────────


def test_usable_proxies_keeps_http_and_https_entries_and_no_proxy():
    proxies = {
        "http": "http://proxy.corp:3128",
        "https": "proxy.corp:3128",
        "ftp": "http://proxy.corp:3128",
        "all": "http://proxy.corp:3128",
        "no": "localhost,.corp",
    }

    assert usable_proxies(proxies) == {
        "http": "http://proxy.corp:3128",
        "https": "proxy.corp:3128",
        "no": "localhost,.corp",
    }


def test_usable_proxies_keeps_https_and_socks_proxies():
    proxies = {"http": "socks5h://proxy.corp:1080", "https": "https://proxy.corp:3129"}

    assert usable_proxies(proxies) == proxies


@pytest.mark.parametrize("scheme", ["socks4", "socks4a", "socks5", "socks5h"])
def test_usable_proxies_keeps_every_socks_version(scheme):
    proxies = {"http": f"{scheme}://proxy.corp:1080"}

    assert usable_proxies(proxies) == proxies


def test_usable_proxies_drops_a_malformed_proxy_url():
    """An unterminated IPv6 bracket is unusable, not a startup crash."""
    assert usable_proxies({"http": "http://[::1:3128"}) == {}


def test_open_socks_tunnel_refuses_a_proxy_url_without_a_host():
    """create_connection((None, port)) would silently reach the loopback."""
    with pytest.raises(ProxyError, match="no host"):
        open_socks_tunnel("socks5://:1080", ("allowed.test", 80), 1)


def test_resolve_allowed_reports_an_invalid_name_as_a_lookup_failure():
    with pytest.raises(socket.gaierror):
        resolve_allowed("a" * 64 + ".test", 80)


def test_usable_proxies_drops_proxy_schemes_it_cannot_speak():
    proxies = {"http": "ftp://proxy.corp:21", "https": "gopher://proxy.corp:70"}

    assert usable_proxies(proxies) == {}


def test_proxy_url_for_returns_the_proxy_of_the_scheme():
    proxies = {"http": "http://proxy.corp:3128", "https": "http://proxy.corp:3129"}

    assert proxy_url_for("https", "example.com", proxies) == "http://proxy.corp:3129"


def test_proxy_url_for_returns_none_without_a_proxy_for_the_scheme():
    assert proxy_url_for("https", "example.com", {"http": "http://p:3128"}) is None


@pytest.mark.parametrize(
    "host", ["intranet.corp", "wiki.intranet.corp", "allowed.test"]
)
def test_proxy_url_for_honours_no_proxy(host):
    proxies = {"http": "http://proxy.corp:3128", "no": "intranet.corp, allowed.test"}

    assert proxy_url_for("http", host, proxies) is None


def test_check_proxied_destination_accepts_a_allowed_hostname(fake_internet):
    check_proxied_destination("allowed.test", 443)


def test_check_proxied_destination_accepts_a_allowed_ip_literal(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    check_proxied_destination("8.8.8.8", 443)


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "2130706433", "[::1]", "::ffff:127.0.0.1"]
)
def test_check_proxied_destination_rejects_disallowed_ip_literals_without_dns(
    monkeypatch, host
):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    with pytest.raises(DestinationError):
        check_proxied_destination(host, 80)


@pytest.mark.parametrize("host", ["127.0.0.1.", "0x7f.1.", "127.0.0.1.."])
def test_ip_literals_with_trailing_dots_are_still_ip_literals(monkeypatch, host):
    """A trailing dot does not turn an IP into a name: browsers and proxies
    such as Squid drop it and connect to the address."""
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    assert is_allowed_ip(host) is False
    with pytest.raises(DestinationError):
        check_proxied_destination(host, 80)
    with pytest.raises(DestinationError):
        resolve_allowed(host, 80)


def test_allowed_ip_literal_with_a_trailing_dot_resolves_to_itself(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _failing_getaddrinfo)

    assert resolve_allowed("8.8.8.8.", 443) == ["8.8.8.8"]


def test_check_proxied_destination_rejects_a_hostname_resolving_to_a_restricted_address(
    fake_internet,
):
    with pytest.raises(DestinationError, match="10.0.0.5"):
        check_proxied_destination("restricted.test", 80)


def test_check_proxied_destination_lets_the_proxy_resolve_names_unknown_locally(
    fake_internet,
):
    check_proxied_destination("only-proxy-knows.test", 443)

    assert fake_internet.lookups == ["only-proxy-knows.test"]


# ─── SOCKS tunnels ─────────────────────────────────────────────────────────────


def _get_through(sock, host: str) -> bytes:
    """Send a GET for /ok through an open tunnel and return the whole answer."""
    with sock:
        sock.sendall(
            f"GET /ok HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        )
        answer = b""
        while chunk := sock.recv(65536):
            answer += chunk
    return answer


@pytest.mark.parametrize(
    "scheme, sent_host, version",
    [
        # socks4 and socks5 resolve here: the proxy gets the address that was
        # checked, so the connection goes to the checked address.
        pytest.param("socks4", "93.184.215.14", 4, id="socks4"),
        pytest.param("socks5", "93.184.215.14", 5, id="socks5"),
        # socks4a and socks5h let the proxy resolve the name.
        pytest.param("socks4a", "allowed.test", 4, id="socks4a"),
        pytest.param("socks5h", "allowed.test", 5, id="socks5h"),
    ],
)
def test_open_socks_tunnel_reaches_a_allowed_host(
    socks_proxy, local_server, scheme, sent_host, version
):
    local_server.routes["/ok"] = (200, {}, b"through socks")

    sock = open_socks_tunnel(socks_proxy.url(scheme), ("allowed.test", 80), 5)

    assert _get_through(sock, "allowed.test").endswith(b"through socks")
    assert socks_proxy.requests == [(version, sent_host, 80, None)]


def test_open_socks_tunnel_sends_ipv6_destinations_to_socks5(socks_proxy):
    open_socks_tunnel(socks_proxy.url("socks5"), ("2606:4700::1", 443), 5).close()

    assert socks_proxy.requests == [(5, "2606:4700::1", 443, None)]


def test_open_socks_tunnel_cannot_send_ipv6_destinations_to_socks4(socks_proxy):
    with pytest.raises(OSError, match="IPv4"):
        open_socks_tunnel(socks_proxy.url("socks4"), ("2606:4700::1", 443), 5)

    assert socks_proxy.requests == []


@pytest.mark.parametrize("scheme", ["socks4", "socks4a", "socks5", "socks5h"])
@pytest.mark.parametrize("host", ["restricted.test", "10.0.0.5"])
def test_open_socks_tunnel_refuses_restricted_destinations_before_the_proxy(
    socks_proxy, scheme, host
):
    with pytest.raises(DestinationError):
        open_socks_tunnel(socks_proxy.url(scheme), (host, 80), 5)

    assert socks_proxy.requests == []


@pytest.mark.parametrize("scheme, version", [("socks4a", 4), ("socks5h", 5)])
def test_open_socks_tunnel_lets_the_proxy_resolve_names_unknown_locally(
    socks_proxy, scheme, version
):
    open_socks_tunnel(
        socks_proxy.url(scheme), ("only-proxy-knows.test", 443), 5
    ).close()

    assert socks_proxy.requests == [(version, "only-proxy-knows.test", 443, None)]


def test_open_socks_tunnel_sends_socks5_credentials(socks_proxy):
    socks_proxy.credentials = ("user", "p@ss")
    url = socks_proxy.url("socks5h", userinfo="user:p%40ss@")

    open_socks_tunnel(url, ("allowed.test", 443), 5).close()

    assert socks_proxy.requests == [(5, "allowed.test", 443, "user")]


def test_open_socks_tunnel_fails_when_socks5_credentials_are_wrong(socks_proxy):
    socks_proxy.credentials = ("user", "secret")
    url = socks_proxy.url("socks5h", userinfo="user:wrong@")

    with pytest.raises(OSError, match="credentials"):
        open_socks_tunnel(url, ("allowed.test", 443), 5)

    assert socks_proxy.requests == []


def test_open_socks_tunnel_sends_the_socks4_user_id(socks_proxy):
    open_socks_tunnel(
        socks_proxy.url("socks4a", userinfo="user@"), ("allowed.test", 80), 5
    ).close()

    assert socks_proxy.requests == [(4, "allowed.test", 80, "user")]


def test_open_socks_tunnel_tries_each_checked_address(socks_proxy, local_server):
    """socks5:// resolves here: when the proxy cannot reach the first checked
    address, the next one is tried, as on a direct connection."""
    local_server.routes["/ok"] = (200, {}, b"through socks")
    socks_proxy.refused_hosts = {"2606:4700::10"}

    sock = open_socks_tunnel(socks_proxy.url("socks5"), ("dual-stack.test", 80), 5)

    assert _get_through(sock, "dual-stack.test").endswith(b"through socks")
    assert socks_proxy.requests == [
        (5, "2606:4700::10", 80, None),
        (5, "93.184.215.14", 80, None),
    ]


@pytest.mark.parametrize("scheme", ["socks4a", "socks5h"])
def test_open_socks_tunnel_fails_when_the_proxy_refuses(socks_proxy, scheme):
    socks_proxy.refuse = True

    with pytest.raises(OSError, match="refused"):
        open_socks_tunnel(socks_proxy.url(scheme), ("allowed.test", 443), 5)


def test_destination_error_is_a_value_error():
    assert issubclass(DestinationError, ValueError)


# ─── create_checked_connection (connection time budget) ─────────────────────────

_DUAL_STACK = [
    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::10", 80, 0, 0)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 80)),
]


class _FakeSocket:
    def __init__(self):
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)


@pytest.fixture
def dual_stack_host(monkeypatch):
    """Make `dual-stack.test` resolve to an IPv6 and an IPv4 allowed address."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _DUAL_STACK)


@pytest.fixture
def clock(monkeypatch):
    """A monotonic clock that only moves when a test advances `clock[0]`."""
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


def test_create_allowed_connection_shares_one_timeout_across_the_addresses(
    monkeypatch, dual_stack_host, clock
):
    attempts = []

    def unresponsive(address, timeout=None, source_address=None):
        attempts.append((address[0], timeout))
        clock[0] += timeout
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket, "create_connection", unresponsive)

    with pytest.raises(TimeoutError):
        create_checked_connection(("dual-stack.test", 80), 30)

    assert [ip for ip, _ in attempts] == ["2606:4700::10", "93.184.215.14"]
    assert [timeout for _, timeout in attempts] == [pytest.approx(15)] * 2
    assert clock[0] - 1000.0 == pytest.approx(30)


def test_create_allowed_connection_reaches_the_second_address_when_the_first_is_unresponsive(
    monkeypatch, dual_stack_host, clock
):
    connected = _FakeSocket()

    def create_connection(address, timeout=None, source_address=None):
        if address[0] == "2606:4700::10":
            clock[0] += timeout
            raise TimeoutError("timed out")
        return connected

    monkeypatch.setattr(socket, "create_connection", create_connection)

    assert create_checked_connection(("dual-stack.test", 80), 30) is connected


def test_create_allowed_connection_gives_the_time_left_by_a_fast_failure_to_the_next_address(
    monkeypatch, dual_stack_host, clock
):
    timeouts = []

    def create_connection(address, timeout=None, source_address=None):
        timeouts.append(timeout)
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", create_connection)

    with pytest.raises(ConnectionRefusedError):
        create_checked_connection(("dual-stack.test", 80), 30)

    assert timeouts == [pytest.approx(15), pytest.approx(30)]


def test_create_allowed_connection_gives_the_connected_socket_the_full_timeout(
    monkeypatch, dual_stack_host, clock
):
    connected = _FakeSocket()
    monkeypatch.setattr(socket, "create_connection", lambda *args, **kwargs: connected)

    sock = create_checked_connection(("dual-stack.test", 80), 30)

    assert sock.timeouts == [30]


def test_create_allowed_connection_leaves_a_missing_timeout_alone(
    monkeypatch, dual_stack_host, clock
):
    timeouts = []
    connected = _FakeSocket()

    def create_connection(address, timeout=None, source_address=None):
        timeouts.append(timeout)
        return connected

    monkeypatch.setattr(socket, "create_connection", create_connection)

    sock = create_checked_connection(("dual-stack.test", 80), None)

    assert timeouts == [None]
    assert sock.timeouts == []
