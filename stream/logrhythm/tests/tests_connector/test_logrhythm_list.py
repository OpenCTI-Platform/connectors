import base64
import datetime
import http.server
import ipaddress
import json
import ssl
import threading
from unittest.mock import MagicMock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from logrhythm import LogrhythmList

TOKEN = (
    "header."
    + base64.b64encode(json.dumps({"uid": 1}).encode()).decode().rstrip("=")
    + ".signature"
)
PAYLOAD = {
    "name": "1.2.3.4",
    "extensions": {"ext": {"main_observable_type": "IPv4-Addr"}},
}


def _lr_list(url: str, ssl_verify: bool) -> LogrhythmList:
    return LogrhythmList(url, TOKEN, "Primary Site", "opencti", ssl_verify)


class _Handler(http.server.BaseHTTPRequestHandler):
    redirect_to = None

    def _reply(self):
        self.server.received.append(self.headers.get("Authorization"))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.redirect_to:
            self.send_response(307)
            self.send_header("Location", self.redirect_to + self.path)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps([{"guid": "list-guid"}]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = _reply

    def log_message(self, *args):
        pass


def _self_signed_context(tmp_path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context


def _serve(handler, context=None):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    server.received = []
    scheme = "http"
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"{scheme}://127.0.0.1:{server.server_port}/lr-admin-api"


@pytest.fixture
def self_signed_server(tmp_path):
    server, url = _serve(_Handler, _self_signed_context(tmp_path))
    yield server, url
    server.shutdown()


@pytest.fixture
def redirecting_server(self_signed_server):
    _, target_url = self_signed_server

    class RedirectHandler(_Handler):
        redirect_to = target_url.removesuffix("/lr-admin-api")

    server, url = _serve(RedirectHandler)
    yield server, url
    server.shutdown()


@pytest.mark.parametrize(
    "lookup,list_creation_count", [("[]", 1), ('[{"guid": "list-guid"}]', 0)]
)
@pytest.mark.parametrize("ssl_verify", [True, False])
@pytest.mark.parametrize("operation", ["create", "delete"])
def test_every_request_uses_the_ssl_verify_setting(
    monkeypatch, operation, ssl_verify, lookup, list_creation_count
):
    response = MagicMock(status_code=200, text=lookup)
    response.json.return_value = [{"guid": "list-guid"}]
    calls = []
    for method in ("get", "post", "delete"):
        mock = MagicMock(return_value=response)
        monkeypatch.setattr(f"requests.{method}", mock)
        calls.append(mock)

    getattr(_lr_list("https://lr.example.com", ssl_verify), operation)("id", PAYLOAD)

    list_creations = [
        call for call in calls[1].call_args_list if call.args[0].endswith("/lists/")
    ]
    assert len(list_creations) == list_creation_count
    made = [call for mock in calls for call in mock.call_args_list]
    assert made
    assert all(call.kwargs["verify"] is ssl_verify for call in made)


@pytest.mark.parametrize("operation", ["create", "delete"])
def test_self_signed_certificate_is_refused_when_ssl_verify_is_enabled(
    self_signed_server, operation
):
    server, url = self_signed_server

    with pytest.raises(requests.exceptions.SSLError, match="LOGRHYTHM_SSL_VERIFY"):
        getattr(_lr_list(url, ssl_verify=True), operation)("id", PAYLOAD)
    assert server.received == []


@pytest.mark.parametrize("operation", ["create", "delete"])
def test_self_signed_certificate_is_accepted_when_ssl_verify_is_disabled(
    self_signed_server, operation
):
    server, url = self_signed_server

    getattr(_lr_list(url, ssl_verify=False), operation)("id", PAYLOAD)

    assert server.received
    assert set(server.received) == {f"Bearer {TOKEN}"}


def test_redirect_to_self_signed_certificate_is_refused(
    redirecting_server, self_signed_server
):
    _, url = redirecting_server
    target, _ = self_signed_server

    with pytest.raises(requests.exceptions.SSLError):
        _lr_list(url, ssl_verify=True).create("id", PAYLOAD)
    assert target.received == []
