"""Validate the destinations the connector connects to.

A destination is judged on its IP addresses, never on its hostname. Callers
resolve the host with `resolve_allowed` and connect to one of the addresses it
returned. `build_checked_opener` does this for urllib.
"""

import functools
import http.client
import ipaddress
import socket
import time
import urllib.parse
import urllib.request
from collections.abc import Mapping

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# IPv6 prefixes that embed an IPv4 address: RFC 6052 (NAT64).
_NAT64_WELL_KNOWN_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")
# RFC 4291 (IPv4-compatible) and RFC 2765 (IPv4-translated).
_IPV4_COMPATIBLE_PREFIX = ipaddress.IPv6Network("::/96")
_IPV4_TRANSLATED_PREFIX = ipaddress.IPv6Network("::ffff:0:0:0/96")

SOCKS_SCHEMES = frozenset({"socks4", "socks4a", "socks5", "socks5h"})
_PROXY_SCHEMES = frozenset({"http", "https"}) | SOCKS_SCHEMES
_DEFAULT_SOCKS_PORT = 1080


class DestinationError(ValueError):
    """Raised when a destination is refused."""


class ProxyError(OSError):
    """Raised when an upstream proxy cannot open a tunnel or refuses to."""


class _DestinationRefusedByProxy(ProxyError):
    """The SOCKS proxy answered, but could not or would not reach the destination."""


def _parse_ip(value: str) -> IPAddress | None:
    """Parse an IP literal, or return None when `value` is not one.

    Besides standard notation, accept the IPv4 forms that browsers and libc
    resolvers also accept: decimal (3221225985), hex (0xc0000201), octal
    (0300.0.2.1) and short (192.0.513). IPv6 literals may keep their URL brackets.
    Trailing dots are ignored, as browsers and proxies do:
    "192.0.2.1." is 192.0.2.1, not a name to look up.
    """
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate = candidate.rstrip(".")
    if not candidate or any(char.isspace() for char in candidate):
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(candidate))
    except (OSError, ValueError):
        return None


def _embedded_ipv4(address: IPAddress) -> IPAddress:
    """Return the IPv4 address an IPv6 address carries, or the address itself.

    Covers IPv4-mapped (::ffff:a.b.c.d), 6to4 (2002::/16), NAT64 (64:ff9b::/96),
    IPv4-compatible (::a.b.c.d) and IPv4-translated (::ffff:0:a.b.c.d, RFC 2765).
    """
    if isinstance(address, ipaddress.IPv4Address):
        return address
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if any(
        address in prefix
        for prefix in (
            _NAT64_WELL_KNOWN_PREFIX,
            _IPV4_COMPATIBLE_PREFIX,
            _IPV4_TRANSLATED_PREFIX,
        )
    ):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return address


def is_allowed_ip(address: str | IPAddress) -> bool:
    """Tell whether `address` is an allowed destination.

    Only globally routable unicast addresses are allowed. A string that is not
    an IP literal, such as a hostname, is not allowed either.
    """
    if isinstance(address, str):
        parsed = _parse_ip(address)
        if parsed is None:
            return False
        address = parsed
    address = _embedded_ipv4(address)
    return address.is_global and not address.is_multicast


def resolve_allowed(host: str, port: int) -> list[str]:
    """Resolve `host` and return its addresses, in resolver order, without duplicates.

    An IP literal is used as is, without a DNS lookup. Raise DestinationError
    when the host resolves to no address or to any address that is not allowed. DNS errors
    (socket.gaierror) propagate unchanged.
    """
    literal = _parse_ip(host)
    if literal is not None:
        addresses = [literal]
    else:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except UnicodeError as error:  # an IDNA-invalid name is a lookup failure
            raise socket.gaierror(str(error)) from error
        addresses = [ipaddress.ip_address(sockaddr[0]) for *_, sockaddr in infos]
    addresses = list(dict.fromkeys(addresses))

    if not addresses:
        raise DestinationError(f"Destination {host!r} resolved to no address")
    refused = [address for address in addresses if not is_allowed_ip(address)]
    if refused:
        raise DestinationError(
            f"Destination {host!r} refused: "
            + ", ".join(str(address) for address in refused)
        )
    return [str(address) for address in addresses]


def check_url(url: str) -> None:
    """Raise DestinationError unless `url` can be checked further on.

    The URL must be http(s), name a host and a valid port, and its host, when it
    is an IP literal, must be allowed. A name is not looked up here: the code
    that connects resolves it and checks the addresses (create_checked_connection,
    open_socks_tunnel or check_proxied_destination).
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise DestinationError(f"URL {url!r} refused: only http and https are allowed")
    if not parts.hostname:
        raise DestinationError(f"URL {url!r} refused: it names no host")
    try:
        parts.port
    except ValueError as error:
        raise DestinationError(f"URL {url!r} refused: {error}") from error
    literal = _parse_ip(parts.hostname)
    if literal is not None and not is_allowed_ip(literal):
        raise DestinationError(
            f"URL {url!r} refused: destination {literal} is not allowed"
        )


def usable_proxies(proxies: Mapping[str, str]) -> dict[str, str]:
    """Keep the upstream proxies the connector supports, from a getproxies() mapping.

    Only the "http" and "https" entries are kept, when their proxy is an HTTP,
    HTTPS or SOCKS (4, 4a, 5, 5h) proxy ("host:port" counts as HTTP), plus the
    "no" entry (NO_PROXY).
    """
    usable = {}
    for scheme in ("http", "https"):
        url = proxies.get(scheme)
        if url and proxy_scheme(url) in _PROXY_SCHEMES:
            usable[scheme] = url
    if proxies.get("no"):
        usable["no"] = proxies["no"]
    return usable


def proxy_url_for(scheme: str, host: str, proxies: Mapping[str, str]) -> str | None:
    """Return the upstream proxy URL for scheme://host, or None to connect directly.

    NO_PROXY (the "no" entry of `proxies`) is honoured the way urllib does.
    """
    proxy = proxies.get(scheme)
    # proxy_bypass_environment exists at runtime but is missing from typeshed.
    bypass = urllib.request.proxy_bypass_environment  # type: ignore
    if not proxy or bypass(host, proxies):
        return None
    return proxy


def check_proxied_destination(host: str, port: int) -> None:
    """Check a destination that an upstream proxy will resolve and connect to.

    The proxy does its own DNS lookup, so the address cannot be fixed
    beforehand. Check an IP literal, and a name that resolves here. A name that
    does not resolve here is left to the proxy.
    """
    try:
        resolve_allowed(host, port)
    except socket.gaierror:
        return


def proxy_scheme(url: str) -> str:
    """Return the scheme of a proxy URL; "host:port" is an HTTP proxy, as in urllib."""
    try:
        return urllib.parse.urlsplit(_with_scheme(url)).scheme.lower()
    except ValueError:  # e.g. an unterminated IPv6 bracket: not a usable proxy
        return ""


def _with_scheme(url: str) -> str:
    """Give a schemeless proxy setting ("host:port") the http scheme urllib assumes."""
    return url if "://" in url else f"http://{url}"


def open_socks_tunnel(proxy_url: str, address, timeout) -> socket.socket:
    """Open a TCP tunnel to `address`, a (host, port) pair, through a SOCKS proxy.

    socks4:// and socks5:// resolve the host here: the proxy gets an address
    `resolve_allowed` checked. socks4a:// and
    socks5h:// let the proxy resolve it, after `check_proxied_destination`.
    The proxy itself, set by the operator, is trusted. Raise ProxyError when
    the proxy fails or refuses.
    """
    host, port = address
    parts = urllib.parse.urlsplit(proxy_url)
    scheme = parts.scheme.lower()
    if not parts.hostname:  # create_connection((None, port)) would reach loopback
        raise ProxyError("the SOCKS proxy URL names no host")
    try:
        proxy_port = parts.port or _DEFAULT_SOCKS_PORT
    except ValueError as error:
        raise ProxyError(f"invalid SOCKS proxy port: {error}") from error
    if scheme in ("socks4", "socks5"):
        destinations = resolve_allowed(host, port)
    else:
        check_proxied_destination(host, port)
        literal = _parse_ip(host)
        destinations = [str(literal) if literal is not None else host]
    if scheme.startswith("socks4"):
        destinations = [d for d in destinations if ":" not in d]
        if not destinations:
            raise ProxyError(f"SOCKS4 only reaches IPv4 addresses, not {host!r}")
    username = parts.username and urllib.parse.unquote(parts.username)
    password = urllib.parse.unquote(parts.password or "")

    # As create_checked_connection does, try each checked address in turn when
    # the proxy cannot reach one.
    for destination in destinations:
        sock = socket.create_connection((parts.hostname, proxy_port), timeout)
        try:
            if scheme.startswith("socks5"):
                _socks5_handshake(sock, destination, port, username, password)
            else:
                _socks4_handshake(sock, destination, port, username)
        except _DestinationRefusedByProxy as error:
            sock.close()
            last_error = error
            continue
        except BaseException:
            sock.close()
            raise
        return sock
    raise last_error


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProxyError("the SOCKS proxy closed the connection")
        data += chunk
    return data


def _encode_name(name: str) -> bytes:
    try:
        encoded = name.encode("idna")
    except UnicodeError as error:
        raise ProxyError(f"cannot send {name!r} to the SOCKS proxy") from error
    if not encoded or len(encoded) > 255:
        raise ProxyError(f"cannot send {name!r} to the SOCKS proxy")
    return encoded


def _socks5_handshake(sock, destination: str, port: int, username, password):
    """RFC 1928 CONNECT, with RFC 1929 username/password when `username` is set."""
    methods = b"\x00\x02" if username else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5:
        raise ProxyError("the proxy does not speak SOCKS5")
    if method == 2 and username:
        user, secret = username.encode(), password.encode()
        if len(user) > 255 or len(secret) > 255:
            raise ProxyError("SOCKS5 credentials are too long")
        sock.sendall(
            b"\x01" + bytes([len(user)]) + user + bytes([len(secret)]) + secret
        )
        if _recv_exact(sock, 2)[1] != 0:
            raise ProxyError("the SOCKS5 proxy rejected the credentials")
    elif method != 0:
        raise ProxyError("the SOCKS5 proxy accepts none of the offered credentials")

    literal = _parse_ip(destination)
    if isinstance(literal, ipaddress.IPv4Address):
        target = b"\x01" + literal.packed
    elif isinstance(literal, ipaddress.IPv6Address):
        target = b"\x04" + literal.packed
    else:
        name = _encode_name(destination)
        target = b"\x03" + bytes([len(name)]) + name
    sock.sendall(b"\x05\x01\x00" + target + port.to_bytes(2, "big"))
    _, reply, _, address_type = _recv_exact(sock, 4)
    if reply != 0:
        raise _DestinationRefusedByProxy(
            f"the SOCKS5 proxy refused the connection to {destination}:{port} "
            f"(reply {reply})"
        )
    bound_sizes = {1: 4, 4: 16}
    if address_type == 3:
        bound_size = _recv_exact(sock, 1)[0]
    elif address_type in bound_sizes:
        bound_size = bound_sizes[address_type]
    else:
        raise ProxyError(f"unexpected SOCKS5 address type {address_type}")
    _recv_exact(sock, bound_size + 2)


def _socks4_handshake(sock, destination: str, port: int, username):
    """SOCKS4 CONNECT, or SOCKS4a when `destination` is a name."""
    literal = _parse_ip(destination)
    user = (username or "").encode() + b"\0"
    request = b"\x04\x01" + port.to_bytes(2, "big")
    if literal is not None:
        request += literal.packed + user
    else:
        request += b"\x00\x00\x00\x01" + user + _encode_name(destination) + b"\0"
    sock.sendall(request)
    status = _recv_exact(sock, 8)[1]
    if status != 0x5A:
        raise _DestinationRefusedByProxy(
            f"the SOCKS4 proxy refused the connection to {destination}:{port} "
            f"(status {status})"
        )


def create_checked_connection(address, timeout, source_address=None):
    """Open a TCP connection to `address`, to an address `resolve_allowed` checked.

    A numeric `timeout` is one budget for the whole call, shared between the
    addresses: each gets an equal share of the time left. The connected socket
    keeps `timeout` as its own. Any other `timeout` (None, the socket default) is
    handed to each attempt unchanged.
    """
    host, port = address
    addresses = resolve_allowed(host, port)
    budgeted = isinstance(timeout, (int, float))
    deadline = time.monotonic() + timeout if budgeted else None
    last_error = None
    for index, ip in enumerate(addresses):
        attempt_timeout = timeout
        if budgeted:
            remaining = deadline - time.monotonic()
            if index and remaining <= 0:
                break
            attempt_timeout = max(remaining, 0) / (len(addresses) - index)
        try:
            sock = socket.create_connection((ip, port), attempt_timeout, source_address)
        except OSError as error:
            last_error = error
            continue
        if budgeted:
            sock.settimeout(timeout)
        return sock
    raise last_error


class _CheckedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # http.client opens its socket through this attribute. Swapping it moves
        # only the TCP target: the Host header still names the original host.
        self._create_connection = create_checked_connection


class _CheckedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # As above. TLS is set up after connecting, with server_hostname=self.host,
        # so SNI and the certificate check still use the original hostname.
        self._create_connection = create_checked_connection


# Set on a request that _CheckedProxyHandler handed to an upstream proxy.
_THROUGH_CHECKED_PROXY = "_through_checked_proxy"


def _proxied_destination(req: urllib.request.Request) -> tuple[str, int]:
    """Return the (host, port) an upstream proxy will connect to for `req`.

    The proxy is handed the full URL and parses it itself, and its reading can
    differ from `Request.host`, which urllib decodes. Read the host from the
    full URL, and refuse the URL when the two readings differ or the authority
    holds a backslash, which some parsers take for a slash.
    """
    full_url_parts = urllib.parse.urlsplit(req.full_url)
    host_parts = urllib.parse.urlsplit(f"//{req.host}")
    if "\\" in full_url_parts.netloc or full_url_parts.hostname != host_parts.hostname:
        raise DestinationError(f"URL {req.full_url!r} refused: its host is ambiguous")
    try:
        port = full_url_parts.port or (443 if req.type == "https" else 80)
    except ValueError as error:
        raise DestinationError(f"{req.full_url!r}: {error}") from error
    return full_url_parts.hostname or "", port


class _CheckedProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that checks the destination of each request it proxies.

    The proxy resolves and connects on its own, so the destination gets
    `check_proxied_destination`. The proxy itself is used as set by the
    operator.
    """

    def __init__(self, proxies, no: str = ""):
        super().__init__(proxies)
        self._no = no

    def proxy_open(self, req, proxy, type):
        if req.has_proxy():
            # urllib hands an http:// URL to an https:// proxy by opening the
            # request again as https: it was checked on the first pass.
            return None
        hostname, port = _proxied_destination(req)
        if proxy_url_for(type, req.host or "", {type: proxy, "no": self._no}) is None:
            return None  # NO_PROXY: goes direct
        check_proxied_destination(hostname, port)
        setattr(req, _THROUGH_CHECKED_PROXY, True)
        return super().proxy_open(req, proxy, type)


def _through_socks(connection_class, proxy_url: str):
    """Wrap `connection_class` so that it connects through the SOCKS proxy."""

    def connection(host, **kwargs):
        conn = connection_class(host, **kwargs)
        # As in _CheckedHTTPConnection: only the TCP path changes, the Host
        # header, SNI and certificate check still use the original host.
        conn._create_connection = functools.partial(_open_socks_socket, proxy_url)
        return conn

    return connection


def _open_socks_socket(proxy_url, address, timeout, source_address=None):
    return open_socks_tunnel(proxy_url, address, timeout)


def _connection_class(req, socks_proxies, proxied_class, direct_class):
    """Pick how to connect for `req`: through the HTTP proxy that
    _CheckedProxyHandler chose, through a SOCKS proxy, or directly."""
    if getattr(req, _THROUGH_CHECKED_PROXY, False):
        return proxied_class
    # `req.host` keeps the port, which NO_PROXY entries may name.
    socks_url = proxy_url_for(req.type, req.host or "", socks_proxies)
    if socks_url:
        return _through_socks(proxied_class, socks_url)
    return direct_class


class _CheckedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, socks_proxies=None):
        super().__init__()
        self._socks_proxies = socks_proxies or {}

    def http_open(self, req):
        connection = _connection_class(
            req,
            self._socks_proxies,
            http.client.HTTPConnection,
            _CheckedHTTPConnection,
        )
        return self.do_open(connection, req)


class _CheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ssl_context=None, socks_proxies=None):
        super().__init__(context=ssl_context)
        self._ssl_context = ssl_context
        self._socks_proxies = socks_proxies or {}

    def https_open(self, req):
        connection = _connection_class(
            req,
            self._socks_proxies,
            http.client.HTTPSConnection,
            _CheckedHTTPSConnection,
        )
        return self.do_open(connection, req, context=self._ssl_context)


class _CheckedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() not in ("http", "https"):
            fp.close()
            raise DestinationError(
                f"Redirect to {newurl!r} refused: only http and https are allowed"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_checked_opener(
    ssl_context=None, proxies: Mapping[str, str] | None = None
) -> urllib.request.OpenerDirector:
    """Build a urllib opener that checks each http(s) destination.

    `proxies` defaults to the HTTP_PROXY, HTTPS_PROXY and NO_PROXY environment
    variables, filtered by `usable_proxies`. A request that goes direct, or to
    a NO_PROXY host, connects to an address `resolve_allowed` checked. A request
    handed to an HTTP(S) proxy gets `check_proxied_destination` first; one sent
    through a SOCKS proxy is checked by `open_socks_tunnel`. HTTP(S) proxies
    behave as in urllib: an https URL goes through a CONNECT sent without TLS,
    even to an https:// proxy. Each redirect is checked again and may only lead
    to http or https.
    The opener has no FTP, file or data handler: any other scheme fails with
    "unknown url type".
    """
    if proxies is None:
        proxies = usable_proxies(urllib.request.getproxies_environment())
    http_proxies, socks_proxies = {}, {}
    for scheme in ("http", "https"):
        url = proxies.get(scheme)
        if url and proxy_scheme(url) in SOCKS_SCHEMES:
            socks_proxies[scheme] = url
        elif url:
            http_proxies[scheme] = url
    if proxies.get("no"):
        socks_proxies["no"] = proxies["no"]
    opener = urllib.request.OpenerDirector()
    for handler in (
        _CheckedProxyHandler(http_proxies, proxies.get("no", "")),
        urllib.request.UnknownHandler(),
        _CheckedHTTPHandler(socks_proxies),
        _CheckedHTTPSHandler(ssl_context, socks_proxies),
        urllib.request.HTTPDefaultErrorHandler(),
        _CheckedRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener
