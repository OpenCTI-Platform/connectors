import asyncio
import socket
import threading
import warnings

import pytest
from fetch_proxy import LocalFetchProxy

# Addresses the `fake_internet` fixture gives to allowed.test and proxy.test.
ALLOWED_IP = "93.184.215.14"
REFUSING_ALLOWED_IP = "93.184.215.99"


def _talk_to_proxy(
    *messages: bytes, upstream_proxies=None, upstream_ssl_context=None
) -> bytes:
    """Start a proxy, send `messages` one after the other, return all it answered.

    After each message but the last, read the proxy's reply head before going on,
    the way a client waits for "200 Connection Established" before using a tunnel.
    `upstream_proxies` is passed to the proxy, as a getproxies() mapping, and
    `upstream_ssl_context` too, to trust an https:// upstream proxy.
    """

    return asyncio.run(
        _talk_to_proxy_async(
            *messages,
            upstream_proxies=upstream_proxies,
            upstream_ssl_context=upstream_ssl_context,
        )
    )


async def _talk_to_proxy_async(
    *messages: bytes, upstream_proxies=None, upstream_ssl_context=None
) -> bytes:
    """`_talk_to_proxy`, inside a running event loop."""
    proxy = LocalFetchProxy(
        upstream_proxies=upstream_proxies,
        upstream_ssl_context=upstream_ssl_context,
    )
    await proxy.start()
    try:
        host, port = proxy.url.removeprefix("http://").split(":")
        reader, writer = await asyncio.open_connection(host, int(port))
        answer = b""
        for message in messages[:-1]:
            writer.write(message)
            await writer.drain()
            answer += await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        writer.write(messages[-1])
        await writer.drain()
        answer += await asyncio.wait_for(reader.read(), 5)
        writer.close()
        return answer
    finally:
        await proxy.close()


def _status_line(answer: bytes) -> bytes:
    return answer.split(b"\r\n", 1)[0]


# ─── Plain HTTP (absolute-form requests) ───────────────────────────────────────


def test_proxy_forwards_plain_http_to_a_allowed_host(fake_internet, local_server):
    local_server.routes["/ok?lang=en"] = (200, {}, b"allowed page")

    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok?lang=en HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
    )

    assert b" 200 " in _status_line(answer)
    assert answer.endswith(b"allowed page")
    assert local_server.requests == [("allowed.test", "/ok?lang=en")]
    assert fake_internet.connections == [(ALLOWED_IP, 80)]


def test_proxy_drops_proxy_headers_and_asks_upstream_to_close(
    fake_internet, local_server
):
    local_server.routes["/ok"] = (200, {}, b"allowed page")

    _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\n"
        b"Host: allowed.test\r\n"
        b"Proxy-Connection: keep-alive\r\n"
        b"Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
        b"Connection: keep-alive\r\n"
        b"Keep-Alive: timeout=5\r\n"
        b"Accept: text/html\r\n\r\n"
    )

    headers = {
        name.lower(): value for name, value in local_server.request_headers[0].items()
    }
    assert "proxy-connection" not in headers
    assert "proxy-authorization" not in headers
    assert "keep-alive" not in headers
    assert headers["connection"] == "close"
    assert headers["accept"] == "text/html"


def test_proxy_refuses_plain_http_to_a_local_address(local_server):
    port = local_server.server_address[1]
    local_server.routes["/page"] = (200, {}, b"data")

    answer = _talk_to_proxy(
        f"GET http://127.0.0.1:{port}/page HTTP/1.1\r\nHost: x\r\n\r\n".encode()
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert local_server.requests == []


def test_proxy_refuses_plain_http_to_a_restricted_hostname(fake_internet):
    answer = _talk_to_proxy(
        b"GET http://restricted.test:8080/status HTTP/1.1\r\nHost: x\r\n\r\n"
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert fake_internet.connections == []


def test_proxy_refuses_absolute_targets_with_other_schemes(fake_internet):
    answer = _talk_to_proxy(b"GET ftp://allowed.test/x HTTP/1.1\r\nHost: x\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert fake_internet.connections == []


def test_proxy_forwards_the_body_of_a_plain_http_request(fake_internet, local_server):
    local_server.routes["/form"] = (200, {}, b"posted")

    answer = _talk_to_proxy(
        b"POST http://allowed.test/form HTTP/1.1\r\n"
        b"Host: allowed.test\r\n"
        b"Content-Length: 11\r\n\r\n"
        b"hello=world"
    )

    assert answer.endswith(b"posted")
    assert local_server.request_bodies == [b"hello=world"]


def test_proxy_does_not_cut_a_response_when_the_client_sends_more_bytes(
    fake_internet, local_server
):
    local_server.routes["/big"] = (200, {}, b"y" * 200_000)

    answer = _talk_to_proxy(
        b"GET http://allowed.test/big HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
        b"GET http://allowed.test/next HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
    )

    assert answer.endswith(b"y" * 200_000)


@pytest.mark.parametrize(
    "content_length",
    [
        pytest.param(b"Content-Length: abc\r\n", id="not-a-number"),
        pytest.param(b"Content-Length: 1\r\nContent-Length: 2\r\n", id="conflicting"),
    ],
)
def test_proxy_rejects_an_invalid_content_length(fake_internet, content_length):
    """The proxy must know where the request body ends to forward nothing more."""
    answer = _talk_to_proxy(
        b"POST http://allowed.test/form HTTP/1.1\r\nHost: allowed.test\r\n"
        + content_length
        + b"\r\n"
    )

    assert _status_line(answer) == b"HTTP/1.1 400 Bad Request"
    assert fake_internet.connections == []


# ─── CONNECT tunnels (https, wss) ──────────────────────────────────────────────


def test_proxy_tunnels_connect_to_a_allowed_host(fake_internet, local_server):
    local_server.routes["/ok"] = (200, {}, b"through the tunnel")

    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
    )

    assert answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    assert answer.endswith(b"through the tunnel")
    assert fake_internet.connections == [(ALLOWED_IP, 443)]


def test_proxy_refuses_connect_to_a_local_address(local_server):
    port = local_server.server_address[1]

    answer = _talk_to_proxy(
        f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert local_server.requests == []


def test_proxy_refuses_connect_to_a_bracketed_ipv6_local():
    answer = _talk_to_proxy(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"


def test_proxy_refuses_connect_to_a_restricted_hostname(fake_internet):
    answer = _talk_to_proxy(
        b"CONNECT restricted.test:443 HTTP/1.1\r\nHost: restricted.test:443\r\n\r\n"
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert fake_internet.connections == []


# ─── Malformed requests and upstream failures ─────────────────────────────────


def test_proxy_rejects_origin_form_requests(fake_internet):
    answer = _talk_to_proxy(b"GET /ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 400 Bad Request"
    assert fake_internet.connections == []


def test_proxy_rejects_a_malformed_request_line(fake_internet):
    answer = _talk_to_proxy(b"nonsense\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 400 Bad Request"


def test_proxy_rejects_connect_without_a_port(fake_internet):
    answer = _talk_to_proxy(b"CONNECT allowed.test HTTP/1.1\r\nHost: x\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 400 Bad Request"
    assert fake_internet.connections == []


@pytest.mark.parametrize(
    "request_head",
    [
        pytest.param(
            b"GET http://[::1/x HTTP/1.1\r\nHost: x\r\n\r\n", id="absolute-form"
        ),
        pytest.param(b"CONNECT [::1:443 HTTP/1.1\r\nHost: x\r\n\r\n", id="connect"),
    ],
)
def test_proxy_rejects_a_malformed_ipv6_target(fake_internet, request_head):
    answer = _talk_to_proxy(request_head)

    assert _status_line(answer) == b"HTTP/1.1 400 Bad Request"
    assert fake_internet.connections == []


def test_proxy_closes_the_upstream_when_the_client_is_gone(fake_internet):
    """
    Test that a tunnel already opened upstream is closed explicitly when
    answering the client fails, not left to `StreamWriter.__del__`, which closes
    it only with an "unclosed <StreamWriter>" ResourceWarning.
    """

    class GoneClientWriter:
        def write(self, data):
            pass

        async def drain(self):
            raise ConnectionResetError("client went away")

    async def open_tunnel_for_a_gone_client():
        proxy = LocalFetchProxy()
        with pytest.raises(ConnectionResetError):
            await proxy._open_upstream(
                b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: x\r\n\r\n",
                GoneClientWriter(),
            )
        await asyncio.sleep(0)  # let the transport finish closing its socket
        # Checked while the loop still runs: closing the loop would close it anyway.
        return [sock.fileno() for sock in fake_internet.sockets]

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        upstream_filenos = asyncio.run(open_tunnel_for_a_gone_client())

    assert fake_internet.connections == [(ALLOWED_IP, 443)]
    assert upstream_filenos == [-1]
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_proxy_answers_bad_gateway_when_dns_fails(monkeypatch):
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host == "nxdomain.test":
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)

    answer = _talk_to_proxy(b"GET http://nxdomain.test/ HTTP/1.1\r\nHost: x\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"


def test_proxy_answers_bad_gateway_for_an_invalid_hostname():
    """An IDNA-invalid name fails the lookup: a 502, not an unhandled error."""
    answer = _talk_to_proxy(
        b"GET http://" + b"a" * 64 + b".test/ HTTP/1.1\r\nHost: x\r\n\r\n"
    )

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"


def test_proxy_answers_bad_gateway_when_the_upstream_refuses(fake_internet):
    answer = _talk_to_proxy(b"GET http://proxy.test/ HTTP/1.1\r\nHost: x\r\n\r\n")

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"
    assert fake_internet.connections == [(REFUSING_ALLOWED_IP, 80)]


# ─── Chained to an upstream proxy (HTTP_PROXY, HTTPS_PROXY, NO_PROXY) ──────────


def test_proxy_forwards_plain_http_to_the_upstream_proxy_in_absolute_form(
    upstream_proxy, local_server
):
    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\n"
        b"Host: allowed.test\r\n"
        b"Proxy-Connection: keep-alive\r\n\r\n",
        upstream_proxies={"http": upstream_proxy.url},
    )

    assert b" 200 " in _status_line(answer)
    assert answer.endswith(b"via upstream proxy: http://allowed.test/ok")
    assert upstream_proxy.requests == [("GET", "http://allowed.test/ok", None)]
    assert local_server.requests == []


def test_proxy_sends_its_own_upstream_credentials_not_the_client_ones(
    upstream_proxy,
):
    host_port = upstream_proxy.url.removeprefix("http://")

    _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\n"
        b"Host: allowed.test\r\n"
        b"Proxy-Authorization: Basic Y2xpZW50OnNlY3JldA==\r\n\r\n",
        upstream_proxies={"http": f"http://user:pass@{host_port}"},
    )

    assert upstream_proxy.requests[0][2] == "Basic dXNlcjpwYXNz"


def test_proxy_tunnels_connect_through_the_upstream_proxy(upstream_proxy):
    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
        upstream_proxies={"https": upstream_proxy.url},
    )

    assert answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    assert answer.endswith(b"via upstream proxy: /ok")
    assert upstream_proxy.requests == [
        ("CONNECT", "allowed.test:443", None),
        ("GET", "/ok", None),
    ]


def test_proxy_answers_bad_gateway_when_the_upstream_proxy_refuses_connect(
    upstream_proxy,
):
    upstream_proxy.refuse_connect = True

    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        upstream_proxies={"https": upstream_proxy.url},
    )

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"


@pytest.mark.parametrize(
    "request_head",
    [
        pytest.param(
            b"CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: x\r\n\r\n", id="connect-restricted"
        ),
        pytest.param(
            b"CONNECT restricted.test:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            id="connect-restricted-hostname",
        ),
    ],
)
def test_proxy_refuses_restricted_destinations_before_the_upstream_proxy(
    upstream_proxy, request_head
):
    answer = _talk_to_proxy(
        request_head,
        upstream_proxies={"http": upstream_proxy.url, "https": upstream_proxy.url},
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert upstream_proxy.requests == []


def test_proxy_lets_the_upstream_proxy_resolve_names_unknown_locally(upstream_proxy):
    answer = _talk_to_proxy(
        b"GET http://only-proxy-knows.test/x HTTP/1.1\r\nHost: x\r\n\r\n",
        upstream_proxies={"http": upstream_proxy.url},
    )

    assert answer.endswith(b"via upstream proxy: http://only-proxy-knows.test/x")


def test_proxy_connects_directly_to_no_proxy_hosts(
    fake_internet, upstream_proxy, local_server
):
    local_server.routes["/ok"] = (200, {}, b"direct")

    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
        upstream_proxies={"http": upstream_proxy.url, "no": "allowed.test"},
    )

    assert answer.endswith(b"direct")
    assert fake_internet.connections == [(ALLOWED_IP, 80)]
    assert upstream_proxy.requests == []


def test_proxy_answers_bad_gateway_when_the_upstream_proxy_is_unreachable(
    fake_internet,
):
    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: x\r\n\r\n",
        upstream_proxies={"http": "http://proxy.test:3128"},
    )

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"
    assert fake_internet.connections == [("proxy.test", 3128)]


def test_proxy_ignores_upstream_proxies_it_does_not_support(
    fake_internet, local_server
):
    local_server.routes["/ok"] = (200, {}, b"direct")

    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
        upstream_proxies={"http": "gopher://proxy.test:70"},
    )

    assert answer.endswith(b"direct")
    assert fake_internet.connections == [(ALLOWED_IP, 80)]


# ─── Chained to an https:// upstream proxy (TLS to the proxy) ──────────────────


def test_proxy_forwards_plain_http_over_tls_to_an_https_upstream_proxy(
    tls_upstream_proxy, proxy_tls
):
    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
        upstream_proxies={"http": tls_upstream_proxy.url},
        upstream_ssl_context=proxy_tls.client_context,
    )

    assert answer.endswith(b"via upstream proxy: http://allowed.test/ok")
    assert tls_upstream_proxy.requests == [("GET", "http://allowed.test/ok", None)]


def test_proxy_tunnels_connect_over_tls_to_an_https_upstream_proxy(
    tls_upstream_proxy, proxy_tls
):
    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
        upstream_proxies={"https": tls_upstream_proxy.url},
        upstream_ssl_context=proxy_tls.client_context,
    )

    assert answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    assert answer.endswith(b"via upstream proxy: /ok")
    assert tls_upstream_proxy.requests == [
        ("CONNECT", "allowed.test:443", None),
        ("GET", "/ok", None),
    ]


def test_proxy_answers_bad_gateway_when_the_https_upstream_proxy_is_not_trusted(
    tls_upstream_proxy,
):
    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
        upstream_proxies={"http": tls_upstream_proxy.url},
    )

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"
    assert tls_upstream_proxy.requests == []


def test_proxy_refuses_restricted_destinations_before_an_https_upstream_proxy(
    tls_upstream_proxy, proxy_tls
):
    answer = _talk_to_proxy(
        b"CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        upstream_proxies={"https": tls_upstream_proxy.url},
        upstream_ssl_context=proxy_tls.client_context,
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert tls_upstream_proxy.requests == []


# ─── Chained to a SOCKS upstream proxy ─────────────────────────────────────────


@pytest.mark.parametrize(
    "scheme, sent_host, version",
    [
        pytest.param("socks4", ALLOWED_IP, 4, id="socks4"),
        pytest.param("socks4a", "allowed.test", 4, id="socks4a"),
        pytest.param("socks5", ALLOWED_IP, 5, id="socks5"),
        pytest.param("socks5h", "allowed.test", 5, id="socks5h"),
    ],
)
def test_proxy_forwards_plain_http_through_a_socks_proxy(
    socks_proxy, local_server, scheme, sent_host, version
):
    local_server.routes["/ok"] = (200, {}, b"through socks")

    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\n"
        b"Host: allowed.test\r\n"
        b"Proxy-Connection: keep-alive\r\n\r\n",
        upstream_proxies={"http": socks_proxy.url(scheme)},
    )

    assert answer.endswith(b"through socks")
    assert socks_proxy.requests == [(version, sent_host, 80, None)]
    assert local_server.requests == [("allowed.test", "/ok")]
    assert "Proxy-Connection" not in local_server.request_headers[0]


def test_proxy_tunnels_connect_through_a_socks_proxy(socks_proxy, local_server):
    local_server.routes["/ok"] = (200, {}, b"through the socks tunnel")

    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        b"GET /ok HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n",
        upstream_proxies={"https": socks_proxy.url("socks5h")},
    )

    assert answer.startswith(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    assert answer.endswith(b"through the socks tunnel")
    assert socks_proxy.requests == [(5, "allowed.test", 443, None)]


@pytest.mark.parametrize("scheme", ["socks4", "socks5h"])
@pytest.mark.parametrize(
    "request_head",
    [
        pytest.param(b"CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: x\r\n\r\n", id="ip"),
        pytest.param(
            b"CONNECT restricted.test:443 HTTP/1.1\r\nHost: x\r\n\r\n", id="name"
        ),
    ],
)
def test_proxy_refuses_restricted_destinations_before_a_socks_proxy(
    socks_proxy, scheme, request_head
):
    answer = _talk_to_proxy(
        request_head, upstream_proxies={"https": socks_proxy.url(scheme)}
    )

    assert _status_line(answer) == b"HTTP/1.1 403 Forbidden"
    assert socks_proxy.requests == []


def test_proxy_answers_bad_gateway_when_the_socks_proxy_refuses(socks_proxy):
    socks_proxy.refuse = True

    answer = _talk_to_proxy(
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        upstream_proxies={"https": socks_proxy.url("socks5h")},
    )

    assert _status_line(answer) == b"HTTP/1.1 502 Bad Gateway"


def test_proxy_connects_directly_to_no_proxy_hosts_despite_a_socks_proxy(
    fake_internet, socks_proxy, local_server
):
    local_server.routes["/ok"] = (200, {}, b"direct")

    answer = _talk_to_proxy(
        b"GET http://allowed.test/ok HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
        upstream_proxies={"http": socks_proxy.url("socks5h"), "no": "allowed.test"},
    )

    assert answer.endswith(b"direct")
    assert socks_proxy.requests == []


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("http://user:secret@proxy.test:abc", id="bad-port"),
        pytest.param("https://user:secret@:3128", id="no-host"),
    ],
)
def test_proxy_warns_once_about_an_invalid_upstream_proxy_url(url):
    """The browser then goes direct, still through the destination guard, but
    the operator expected a proxy: say so, without the credentials."""
    warnings_logged = []
    logger = type(
        "Logger",
        (),
        {"warning": lambda self, m, meta=None: warnings_logged.append((m, meta))},
    )

    LocalFetchProxy(logger=logger(), upstream_proxies={"http": url})

    assert len(warnings_logged) == 1
    assert warnings_logged[0][1] == {"scheme": "http"}
    assert "secret" not in str(warnings_logged[0])


# ─── Threads ──────────────────────────────────────────────────────────────────


# ─── Connections opened at once to one host ────────────────────────────────────


class _SlowConnector:
    """Stands in for `create_checked_connection`.

    A call to a host in `slow_hosts` waits until `release` is set, then fails
    like a refused connection (the proxy answers 502); any other host fails at
    once. `active` counts the calls waiting now per host, `peak` the most that
    waited together.
    """

    def __init__(self, slow_hosts):
        self.slow_hosts = slow_hosts
        self.release = threading.Event()
        self.active = {}
        self.peak = {}
        self._lock = threading.Lock()

    def __call__(self, address, timeout):
        host = address[0]
        with self._lock:
            self.active[host] = self.active.get(host, 0) + 1
            self.peak[host] = max(self.peak.get(host, 0), self.active[host])
        try:
            if host in self.slow_hosts:
                self.release.wait(10)
            raise ConnectionRefusedError("refused by the test connector")
        finally:
            with self._lock:
                self.active[host] -= 1


async def _send_connect(proxy, host):
    """Send a CONNECT for `host` to `proxy` and return the client streams,
    without waiting for the answer."""
    proxy_host, proxy_port = proxy.url.removeprefix("http://").split(":")
    reader, writer = await asyncio.open_connection(proxy_host, int(proxy_port))
    writer.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
    await writer.drain()
    return reader, writer


async def _wait_until(condition, timeout=5):
    async with asyncio.timeout(timeout):
        while not condition():
            await asyncio.sleep(0.01)


def _status_code(answer: bytes) -> bytes:
    return _status_line(answer).split(b" ")[1]


# ─── Lifecycle ─────────────────────────────────────────────────────────────────


def test_proxy_listens_on_local_only_until_closed():
    async def run():
        proxy = LocalFetchProxy()
        url = await proxy.start()
        host, port = url.removeprefix("http://").split(":")
        await proxy.close()
        try:
            _, writer = await asyncio.open_connection(host, int(port))
        except OSError:
            return url, False
        writer.close()
        return url, True

    url, still_listening = asyncio.run(run())

    assert url.startswith("http://127.0.0.1:")
    assert still_listening is False
