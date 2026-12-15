"""Local HTTP proxy used by the browser to fetch pages.

Chromium sends every request through this proxy, the hops of an HTTP redirect
included, which `page.route` does not see. The proxy opens each upstream
connection with `create_checked_connection`.

HTTPS and WebSocket traffic arrives as CONNECT tunnels: TLS stays between
Chromium and the site. Plain HTTP arrives as absolute-form requests, which are
forwarded in origin form, one request per connection.

When HTTP_PROXY / HTTPS_PROXY name an upstream proxy (and NO_PROXY does not
exclude the host), the request goes through it instead:
- an http:// or https:// (TLS to the proxy) proxy gets CONNECT for tunnels and
  absolute form for plain HTTP. It resolves the name itself, so the
  destination gets `check_proxied_destination` first;
- a SOCKS proxy gets a tunnel from `open_socks_tunnel`, which checks the
  destination, then the request goes on as on a direct connection.
"""

import asyncio
import base64
import contextlib
import functools
import socket
import ssl
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

from url_policy import (
    SOCKS_SCHEMES,
    DestinationError,
    check_proxied_destination,
    create_checked_connection,
    open_socks_tunnel,
    proxy_scheme,
    proxy_url_for,
    usable_proxies,
)

_MAX_HEAD_SIZE = 64 * 1024
_CHUNK_SIZE = 64 * 1024
# Headers meant for this proxy or for the client-to-proxy connection only.
_DROPPED_HEADERS = frozenset(
    {"proxy-connection", "proxy-authorization", "connection", "keep-alive"}
)
_REASONS = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway"}
# Threads for DNS lookups, connections and SOCKS handshakes, kept apart from the
# default executor.
_MAX_THREADS = 32
# Connection attempts to one host that may run at once.
_MAX_CONNECTS_PER_HOST = 8


class _HostSlot:
    """The attempts to one host: a semaphore and how many requests use it."""

    def __init__(self):
        self.semaphore = asyncio.Semaphore(_MAX_CONNECTS_PER_HOST)
        self.users = 0


class _Reject(Exception):
    """Answer the client with `status` and close the connection."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


class LocalFetchProxy:
    """HTTP proxy listening on 127.0.0.1, used by the browser."""

    def __init__(
        self,
        logger=None,
        connect_timeout: float = 30,
        upstream_proxies=None,
        upstream_ssl_context=None,
    ):
        """`upstream_proxies` is a getproxies()-style mapping (HTTP_PROXY,
        HTTPS_PROXY, NO_PROXY), filtered by `usable_proxies`; without a proxy,
        the proxy connects directly. `upstream_ssl_context` checks https://
        upstream proxies; it defaults to the system's trusted certificates."""
        self._logger = logger
        self._connect_timeout = connect_timeout
        self._upstream_ssl_context = upstream_ssl_context
        self._proxies = usable_proxies(upstream_proxies or {})
        self._upstreams = {}
        for scheme in ("http", "https"):
            if scheme in self._proxies:
                upstream = _parse_upstream(self._proxies[scheme])
                if upstream is not None:
                    self._upstreams[scheme] = upstream
                else:
                    # Never log the URL: it may hold credentials.
                    self._warn(
                        "Ignoring an upstream proxy: its URL has no host or an "
                        "invalid port, so the browser goes direct.",
                        meta={"scheme": scheme},
                    )
        self._server = None
        self._client_tasks = set()
        self._executor = None
        self._host_slots = {}

    @property
    def url(self) -> str:
        host, port = self._server.sockets[0].getsockname()[:2]
        return f"http://{host}:{port}"

    async def start(self) -> str:
        """Start listening on a free local port and return the proxy URL."""
        self._server = await asyncio.start_server(
            self._handle_client, "127.0.0.1", 0, limit=_MAX_HEAD_SIZE
        )
        return self.url

    async def close(self) -> None:
        """Stop listening and drop every open connection."""
        if self._server is None:
            return
        self._server.close()
        for task in list(self._client_tasks):
            task.cancel()
        await asyncio.gather(*self._client_tasks, return_exceptions=True)
        await self._server.wait_closed()
        self._server = None
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    async def _in_thread(self, function, *args):
        """Run the blocking `function` in one of the proxy's own threads."""
        if self._executor is None:
            self._executor = ThreadPoolExecutor(
                _MAX_THREADS, thread_name_prefix="fetch-proxy"
            )
        return await asyncio.get_running_loop().run_in_executor(
            self._executor, functools.partial(function, *args)
        )

    @contextlib.asynccontextmanager
    async def _connecting(self, host: str):
        """Let at most `_MAX_CONNECTS_PER_HOST` connection attempts to `host` run
        at once; the others wait their turn, without holding a proxy thread.

        Each attempt holds a thread until it connects or times out. Open tunnels
        do not count: the slot is released as soon as the connection is up. The
        limit is per name, as written in the request.
        """
        key = host.lower().rstrip(".")
        slot = self._host_slots.setdefault(key, _HostSlot())
        slot.users += 1
        try:
            async with slot.semaphore:
                yield
        finally:
            slot.users -= 1
            if not slot.users:
                del self._host_slots[key]

    async def _handle_client(self, client_reader, client_writer):
        task = asyncio.current_task()
        self._client_tasks.add(task)
        upstream_writer = None
        try:
            try:
                head = await client_reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                return
            try:
                upstream_reader, upstream_writer, body_length = (
                    await self._open_upstream(head, client_writer)
                )
            except _Reject as reject:
                if reject.status == 403:
                    self._warn(
                        "Request refused by the fetch proxy",
                        meta={"reason": str(reject)},
                    )
                await _reply(client_writer, reject.status)
                return
            await _relay(
                client_reader,
                client_writer,
                upstream_reader,
                upstream_writer,
                body_length,
            )
        except (ConnectionError, OSError):
            pass
        finally:
            for writer in (client_writer, upstream_writer):
                if writer is not None:
                    writer.close()
            self._client_tasks.discard(task)

    async def _open_upstream(self, head: bytes, client_writer):
        """Connect to the destination `head` asks for, after validating it.

        For CONNECT, answer the client once the tunnel is up. For plain HTTP,
        send the rewritten request head upstream. Return the upstream streams
        and, for plain HTTP, the length of the request body still to forward
        (None for a tunnel, or a chunked body). Raise _Reject on refusal; if
        anything fails once connected, close the upstream connection first.
        """
        request_line, *header_lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = request_line.split(" ")
        except ValueError:
            raise _Reject(400, f"malformed request line {request_line!r}") from None

        is_connect = method.upper() == "CONNECT"
        body_length = None
        if is_connect:
            scheme, (host, port) = "https", _parse_authority(target)
        else:
            scheme, (host, port, origin_target) = "http", _parse_http_target(target)
            body_length = _request_body_length(header_lines)

        upstream = self._upstream_for(scheme, host, port)
        # Set when the request goes to an HTTP(S) proxy; a SOCKS tunnel carries
        # the request as a direct connection would.
        http_upstream = None
        async with self._connecting(host):
            if upstream is None:
                reader, writer = await self._open(
                    functools.partial(
                        create_checked_connection, (host, port), self._connect_timeout
                    ),
                    f"cannot reach {target}",
                )
            elif upstream.socks_url:
                reader, writer = await self._open(
                    functools.partial(
                        open_socks_tunnel,
                        upstream.socks_url,
                        (host, port),
                        self._connect_timeout,
                    ),
                    f"cannot reach {target} through the SOCKS proxy",
                )
            else:
                http_upstream = upstream
                await self._check_proxied(host, port, target)
                reader, writer = await self._connect_to_upstream(upstream, target)
        try:
            if is_connect:
                if http_upstream is not None:
                    await _open_tunnel(
                        reader, writer, target, http_upstream, self._connect_timeout
                    )
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
            else:
                writer.write(
                    _request_head(
                        method,
                        origin_target if http_upstream is None else target,
                        version,
                        header_lines,
                        [] if http_upstream is None else http_upstream.authorization,
                    )
                )
                await writer.drain()
        except BaseException:
            writer.close()
            raise
        return reader, writer, body_length

    def _upstream_for(self, scheme: str, host: str, port: int):
        """Return the upstream proxy for scheme://host:port, or None to go direct."""
        # NO_PROXY entries may name a port: match on "host:port", IPv6 in brackets.
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if proxy_url_for(scheme, authority, self._proxies) is None:
            return None
        return self._upstreams.get(scheme)

    async def _check_proxied(self, host: str, port: int, target: str) -> None:
        try:
            await self._in_thread(check_proxied_destination, host, port)
        except DestinationError as error:
            raise _Reject(403, f"{target}: {error}") from error

    async def _connect_to_upstream(self, upstream: "_Upstream", target: str):
        """Connect to an HTTP(S) upstream proxy, as set by the operator."""
        tls = {}
        if upstream.tls:
            if self._upstream_ssl_context is None:
                self._upstream_ssl_context = ssl.create_default_context()
            tls = {"ssl": self._upstream_ssl_context, "server_hostname": upstream.host}
        return await self._open(
            functools.partial(
                socket.create_connection,
                (upstream.host, upstream.port),
                self._connect_timeout,
            ),
            f"cannot reach upstream proxy {upstream.host}:{upstream.port} for {target}",
            **tls,
        )

    async def _open(self, open_socket, failure: str, **tls):
        """Run the blocking `open_socket` in a proxy thread and wrap its socket in
        streams, with TLS when `tls` gives the ssl arguments. Raise _Reject:
        403 for a refused destination, 502 for a network or TLS failure."""
        try:
            sock = await self._in_thread(open_socket)
        except DestinationError as error:
            raise _Reject(403, f"{failure}: {error}") from error
        except OSError as error:
            raise _Reject(502, f"{failure}: {error}") from error
        try:
            return await asyncio.open_connection(sock=sock, limit=_CHUNK_SIZE, **tls)
        except OSError as error:
            sock.close()
            raise _Reject(502, f"{failure}: {error}") from error

    def _warn(self, message: str, meta: dict | None = None) -> None:
        if self._logger is not None:
            self._logger.warning(message, meta=meta)


def _parse_authority(target: str) -> tuple[str, int]:
    """Split a CONNECT target "host:port" ("[v6]:port" for IPv6)."""
    try:
        parts = urllib.parse.urlsplit(f"//{target}")
        port = parts.port
    except ValueError as error:
        raise _Reject(400, f"CONNECT target {target!r}: {error}") from error
    if not parts.hostname or port is None:
        raise _Reject(400, f"CONNECT target {target!r} needs a host and a port")
    return parts.hostname, port


def _parse_http_target(target: str) -> tuple[str, int, str]:
    """Split an absolute-form http target into host, port and origin-form target."""
    try:
        parts = urllib.parse.urlsplit(target)
        port = parts.port or 80
    except ValueError as error:
        raise _Reject(400, f"target {target!r}: {error}") from error
    if not parts.scheme or not parts.netloc:
        raise _Reject(400, f"not an absolute-form target: {target!r}")
    if parts.scheme.lower() != "http":
        raise _Reject(403, f"{target}: only http is forwarded")
    if not parts.hostname:
        raise _Reject(400, f"no host in {target!r}")
    path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    return parts.hostname, port, path


def _request_body_length(header_lines: list[str]) -> int | None:
    """Return the length of a plain HTTP request body: 0 without one, None when
    it is chunked (its end is then not tracked). Raise _Reject(400) on an
    invalid or conflicting Content-Length."""
    lengths = set()
    for line in header_lines:
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if name == "transfer-encoding":
            return None
        if name == "content-length":
            lengths.add(value.strip())
    if not lengths:
        return 0
    length, *others = lengths
    if others or not length.isdigit():
        raise _Reject(400, f"invalid Content-Length {sorted(lengths)!r}")
    return int(length)


def _request_head(
    method: str,
    request_target: str,
    version: str,
    header_lines: list[str],
    extra_lines: list[str],
) -> bytes:
    """Build the request head to send on: the client's headers without the proxy
    and connection ones, then `extra_lines`, then "Connection: close"."""
    headers = [
        line
        for line in header_lines
        if line and line.split(":", 1)[0].strip().lower() not in _DROPPED_HEADERS
    ]
    head = f"{method} {request_target} {version}\r\n"
    head += "".join(f"{line}\r\n" for line in [*headers, *extra_lines])
    head += "Connection: close\r\n\r\n"
    return head.encode("latin-1")


class _Upstream(NamedTuple):
    host: str
    port: int
    # Header lines to authenticate to the upstream proxy, if it needs it.
    authorization: list[str]
    # True for an https:// proxy, reached over TLS.
    tls: bool = False
    # The proxy URL, for a SOCKS proxy; the fields above are then unused.
    socks_url: str | None = None


def _parse_upstream(url: str) -> _Upstream | None:
    """Parse a proxy URL: "http(s)://[user:password@]host[:port]", or a SOCKS
    URL left to `open_socks_tunnel`."""
    scheme = proxy_scheme(url)
    if scheme in SOCKS_SCHEMES:
        return _Upstream("", 0, [], socks_url=url)
    parts = urllib.parse.urlsplit(url if "://" in url else f"http://{url}")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    authorization = []
    if parts.username is not None:
        credentials = "{}:{}".format(
            urllib.parse.unquote(parts.username),
            urllib.parse.unquote(parts.password or ""),
        )
        token = base64.b64encode(credentials.encode()).decode("ascii")
        authorization.append(f"Proxy-Authorization: Basic {token}")
    return _Upstream(parts.hostname, port, authorization, tls=scheme == "https")


async def _open_tunnel(
    reader, writer, target: str, upstream: _Upstream, timeout: float
) -> None:
    """Ask the upstream proxy for a CONNECT tunnel to `target`; raise _Reject(502)
    unless it answers 2xx within `timeout` seconds."""
    head = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
    head += "".join(f"{line}\r\n" for line in upstream.authorization) + "\r\n"
    writer.write(head.encode("latin-1"))
    await writer.drain()
    try:
        answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
        raise _Reject(502, f"upstream proxy dropped CONNECT {target}") from error
    except asyncio.TimeoutError as error:
        raise _Reject(502, f"upstream proxy timed out on CONNECT {target}") from error
    status_line = answer.split(b"\r\n", 1)[0]
    status = status_line.split(b" ", 2)[1:2]
    if not status or not status[0].startswith(b"2"):
        raise _Reject(502, f"upstream proxy refused CONNECT {target}: {status_line!r}")


async def _reply(writer, status: int) -> None:
    writer.write(
        f"HTTP/1.1 {status} {_REASONS[status]}\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")
    )
    await writer.drain()


async def _pipe(reader, writer) -> None:
    try:
        while chunk := await reader.read(_CHUNK_SIZE):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass


async def _send_one_request_body(client_reader, upstream_writer, length: int):
    """Forward `length` body bytes, then return at the client's EOF.

    One request per connection: any later bytes on the connection are read and
    dropped, so that they do not cut a response that is still streaming.
    """
    try:
        while length:
            chunk = await client_reader.read(min(length, _CHUNK_SIZE))
            if not chunk:
                return
            upstream_writer.write(chunk)
            await upstream_writer.drain()
            length -= len(chunk)
        while await client_reader.read(_CHUNK_SIZE):
            pass
    except OSError:
        pass


async def _relay(
    client_reader,
    client_writer,
    upstream_reader,
    upstream_writer,
    body_length: int | None = None,
):
    """Copy bytes both ways until either side closes its connection.

    For a plain HTTP request, `body_length` bytes only go upstream, see
    `_send_one_request_body`; tunnels and chunked bodies are copied as is.
    """
    if body_length is None:
        to_upstream = asyncio.create_task(_pipe(client_reader, upstream_writer))
    else:
        to_upstream = asyncio.create_task(
            _send_one_request_body(client_reader, upstream_writer, body_length)
        )
    to_client = asyncio.create_task(_pipe(upstream_reader, client_writer))
    try:
        await asyncio.wait(
            {to_upstream, to_client}, return_when=asyncio.FIRST_COMPLETED
        )
    finally:
        for pipe in (to_upstream, to_client):
            pipe.cancel()
        await asyncio.gather(to_upstream, to_client, return_exceptions=True)
