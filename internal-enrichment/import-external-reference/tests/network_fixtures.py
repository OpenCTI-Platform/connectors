import datetime
import ipaddress
import os
import select
import socket
import socketserver
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

_FAKE_DNS = {
    "allowed.test": "93.184.215.14",
    "other-allowed.test": "93.184.215.15",
    "restricted.test": "10.0.0.5",
    "proxy.test": "93.184.215.99",
    # Not resolvable here: only an upstream proxy could resolve it.
    "only-proxy-knows.test": None,
    # Two allowed addresses, IPv6 first.
    "dual-stack.test": ("2606:4700::10", "93.184.215.14"),
}
_ROUTED_TO_LOCAL_SERVER = ("93.184.215.14", "93.184.215.15")
# Kept before any test patches socket.create_connection.
_real_create_connection = socket.create_connection


@pytest.fixture(autouse=True)
def no_proxy_environment(monkeypatch):
    """Start every test without HTTP_PROXY, HTTPS_PROXY, NO_PROXY and the like,
    whatever the machine running the tests has set."""
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)


#: Route value that makes `local_server` close the connection without answering.
DROP = object()


class _RecordingHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.server.request_bodies.append(self.rfile.read(length))
        self.do_GET()

    def _next_response(self):
        route = self.server.routes.get(self.path, (404, {}, b""))
        if not isinstance(route, list):
            return route
        with self.server.route_lock:
            hits = self.server.route_hits.get(self.path, 0)
            self.server.route_hits[self.path] = hits + 1
        return route[min(hits, len(route) - 1)]

    def do_GET(self):
        self.server.requests.append((self.headers.get("Host"), self.path))
        self.server.request_headers.append(dict(self.headers))
        response = self._next_response()
        time.sleep(self.server.delays.get(self.path, 0))
        if response is DROP:
            # Close the connection without answering.
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        status, headers, body = response
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


@pytest.fixture
def local_server():
    """Serve canned responses on 127.0.0.1 and record each request.

    Tests fill `local_server.routes[path] = (status, headers, body)`. A route
    may also be a list of such responses, served in order (the last one
    repeats), and any response may be `DROP`, which closes the connection
    without answering. `local_server.delays[path] = seconds` makes the server
    wait that long before answering `path`. Tests read
    `local_server.requests`, a list of (Host header, path),
    `local_server.request_headers`, the headers of each request, and
    `local_server.request_bodies`, the body of each POST.
    """
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.routes = {}
    server.delays = {}
    server.route_hits = {}
    server.route_lock = threading.Lock()
    server.requests = []
    server.request_headers = []
    server.request_bodies = []
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def fake_internet(monkeypatch, local_server):
    """Resolve a few fake hostnames and route the allowed ones to `local_server`.

    DNS: allowed.test → 93.184.215.14, other-allowed.test → 93.184.215.15,
    restricted.test → 10.0.0.5, proxy.test → 93.184.215.99, dual-stack.test →
    2606:4700::10 then 93.184.215.14, and only-proxy-knows.test does not
    resolve. Connections to the first two
    addresses reach `local_server` unless `redirects` maps the address to another
    (host, port), connections to an address in `passthrough` go through
    unchanged, any other address is refused.
    Each lookup of these names lands in `lookups`, each outgoing TCP connection
    in `connections` as (address, port), and each socket that reached
    `local_server` in `sockets`.
    """
    network = SimpleNamespace(
        lookups=[], connections=[], sockets=[], passthrough=set(), redirects={}
    )
    real_getaddrinfo = socket.getaddrinfo
    real_create_connection = socket.create_connection

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host not in _FAKE_DNS:
            return real_getaddrinfo(host, port, *args, **kwargs)
        network.lookups.append(host)
        if _FAKE_DNS[host] is None:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        addresses = _FAKE_DNS[host]
        if isinstance(addresses, str):
            addresses = (addresses,)
        return [
            (
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port, 0, 0))
                if ":" in address
                else (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            )
            for address in addresses
        ]

    def fake_create_connection(address, timeout=None, source_address=None, **kwargs):
        network.connections.append(address)
        if address[0] in network.redirects:
            return real_create_connection(network.redirects[address[0]], timeout)
        if address[0] in _ROUTED_TO_LOCAL_SERVER:
            sock = real_create_connection(local_server.server_address, timeout)
            network.sockets.append(sock)
            return sock
        if tuple(address) in network.passthrough:
            return real_create_connection(address, timeout)
        raise ConnectionRefusedError(f"fake internet refuses {address}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    return network


class _UpstreamProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.requests.append(
            ("GET", self.path, self.headers.get("Proxy-Authorization"))
        )
        status, headers, body = self.server.routes.get(
            self.path, (200, {}, f"via upstream proxy: {self.path}".encode())
        )
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_CONNECT(self):
        self.server.requests.append(
            ("CONNECT", self.path, self.headers.get("Proxy-Authorization"))
        )
        if self.server.refuse_connect:
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.close_connection = True
            return
        # Accept the tunnel, then answer the request sent through it ourselves.
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.close_connection = False

    def log_message(self, format, *args):
        pass


def _serve_upstream_proxy(fake_internet, scheme, ssl_context=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamProxyHandler)
    if ssl_context is not None:
        # The handshake then happens in the handler thread, on the first read.
        server.socket = ssl_context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    server.routes = {}
    server.requests = []
    server.refuse_connect = False
    server.url = "{}://{}:{}".format(scheme, *server.server_address)
    fake_internet.passthrough.add(server.server_address)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return server


@pytest.fixture
def upstream_proxy(fake_internet):
    """Run a forward proxy on 127.0.0.1, the way a corporate proxy would sit.

    It records each request as (method, target, Proxy-Authorization) in
    `upstream_proxy.requests`. Absolute-form GETs get `routes[target]`, or a
    200 naming the target. CONNECT is accepted, then the request sent through
    the tunnel is answered the same way, unless `refuse_connect` is set.
    `upstream_proxy.url` is the proxy URL; `fake_internet` lets it be reached.
    """
    server = _serve_upstream_proxy(fake_internet, "http")
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def proxy_tls(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1 and localhost.

    `proxy_tls.server_context` serves it; `proxy_tls.client_context` trusts it,
    and so does any default context once SSL_CERT_FILE is `proxy_tls.cert_file`.
    """
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test proxy")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("proxy-tls")
    cert_file = directory / "cert.pem"
    key_file = directory / "key.pem"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_file, key_file)
    return SimpleNamespace(
        cert_file=str(cert_file),
        server_context=server_context,
        client_context=ssl.create_default_context(cafile=str(cert_file)),
    )


@pytest.fixture
def tls_upstream_proxy(fake_internet, proxy_tls):
    """Like `upstream_proxy`, but reached over TLS: an https:// proxy URL.

    Clients must trust `proxy_tls`.
    """
    server = _serve_upstream_proxy(fake_internet, "https", proxy_tls.server_context)
    yield server
    server.shutdown()
    server.server_close()


def _recv_exact(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("SOCKS client went away")
        data += chunk
    return data


def _recv_until_nul(sock) -> bytes:
    data = b""
    while (byte := _recv_exact(sock, 1)) != b"\0":
        data += byte
    return data


class _SocksHandler(socketserver.BaseRequestHandler):
    """Minimal SOCKS 4, 4a and 5 server that tunnels every request to the
    server's `target_address`, whatever destination the client asked for."""

    def handle(self):
        sock = self.request
        sock.settimeout(5)
        try:
            version = _recv_exact(sock, 1)[0]
            if version == 5:
                granted = self._socks5(sock)
            elif version == 4:
                granted = self._socks4(sock)
            else:
                return
        except (ConnectionError, OSError):
            return
        if granted:
            _relay_sockets(sock, _real_create_connection(self.server.target_address))

    def _socks5(self, sock) -> bool:
        methods = _recv_exact(sock, _recv_exact(sock, 1)[0])
        username = None
        if self.server.credentials is not None:
            if 2 not in methods:
                sock.sendall(b"\x05\xff")
                return False
            sock.sendall(b"\x05\x02")
            _recv_exact(sock, 1)
            username = _recv_exact(sock, _recv_exact(sock, 1)[0]).decode()
            password = _recv_exact(sock, _recv_exact(sock, 1)[0]).decode()
            if (username, password) != self.server.credentials:
                sock.sendall(b"\x01\x01")
                return False
            sock.sendall(b"\x01\x00")
        else:
            sock.sendall(b"\x05\x00")
        _, command, _, address_type = _recv_exact(sock, 4)
        if address_type == 1:
            host = str(ipaddress.IPv4Address(_recv_exact(sock, 4)))
        elif address_type == 4:
            host = str(ipaddress.IPv6Address(_recv_exact(sock, 16)))
        else:
            host = _recv_exact(sock, _recv_exact(sock, 1)[0]).decode()
        port = int.from_bytes(_recv_exact(sock, 2), "big")
        self.server.requests.append((5, host, port, username))
        refused = self.server.refuse or host in self.server.refused_hosts
        status = b"\x02" if refused or command != 1 else b"\x00"
        sock.sendall(b"\x05" + status + b"\x00\x01" + bytes(6))
        return status == b"\x00"

    def _socks4(self, sock) -> bool:
        command = _recv_exact(sock, 1)[0]
        port = int.from_bytes(_recv_exact(sock, 2), "big")
        address = _recv_exact(sock, 4)
        username = _recv_until_nul(sock).decode() or None
        if address[:3] == bytes(3) and address[3]:  # SOCKS 4a: the name follows
            host = _recv_until_nul(sock).decode()
        else:
            host = str(ipaddress.IPv4Address(address))
        self.server.requests.append((4, host, port, username))
        granted = (
            not self.server.refuse
            and host not in self.server.refused_hosts
            and command == 1
        )
        sock.sendall(b"\x00" + (b"\x5a" if granted else b"\x5b") + bytes(6))
        return granted


def _relay_sockets(client, upstream):
    with client, upstream:
        sockets = [client, upstream]
        while True:
            readable, _, _ = select.select(sockets, [], [], 5)
            if not readable:
                return
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                (upstream if sock is client else client).sendall(data)


class _ThreadingSocksServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@pytest.fixture
def socks_proxy(fake_internet, local_server):
    """Run a SOCKS 4/4a/5 proxy on 127.0.0.1 that tunnels to `local_server`.

    Each request lands in `socks_proxy.requests` as (SOCKS version, host as
    sent, port, username). Set `refuse` to make it refuse every request,
    `refused_hosts` to refuse only those hosts, or `credentials` to a
    (username, password) pair it then requires (SOCKS 5).
    `socks_proxy.url(scheme)` gives its URL with that scheme.
    """
    server = _ThreadingSocksServer(("127.0.0.1", 0), _SocksHandler)
    server.target_address = local_server.server_address
    server.requests = []
    server.refuse = False
    server.refused_hosts = set()
    server.credentials = None
    host, port = server.server_address
    server.url = lambda scheme, userinfo="": f"{scheme}://{userinfo}{host}:{port}"
    fake_internet.passthrough.add(server.server_address)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
