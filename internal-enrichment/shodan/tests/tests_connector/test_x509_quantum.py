"""Tests for the quantum-readiness labels of `ShodanConnector._generate_stix_x509`."""

from types import SimpleNamespace

import pytest
from connector import ShodanConnector

_AUTHOR_ID = "identity--f0d2ba5a-4d1f-5a7f-8ba6-1a4b1a5b6c7d"
_OBSERVABLE_ID = "ipv4-addr--0c3a1b6e-5ec2-5a19-9b17-2d5ee3d1c0f1"


def _connector(*, quantum_vulnerability_labels: bool) -> ShodanConnector:
    conn = object.__new__(ShodanConnector)
    conn.shodan_identity = SimpleNamespace(id=_AUTHOR_ID)
    conn.stix_objects = []
    conn.stix_entity = {"id": _OBSERVABLE_ID}
    conn.quantum_vulnerability_labels = quantum_vulnerability_labels
    return conn


def _host(sig_alg: str, pubkey_type: str, bits: int) -> dict:
    return {
        "data": [
            {
                "ssl": {
                    "cert": {
                        "sig_alg": sig_alg,
                        "issued": "20250101000000Z",
                        "expires": "20260101000000Z",
                        "version": 2,
                        "serial": 1234567890,
                        "issuer": {"CN": "Example CA"},
                        "subject": {"CN": "example.com"},
                        "pubkey": {"type": pubkey_type, "bits": bits},
                        "fingerprint": {
                            "sha256": "73b8ed5becf1ba6493d2e2215a42dfdc7877e91e311ff5e59fb43d094871e699",
                            "sha1": "c3f3a3b5e5ae0d3b1a3e5b6e9c1f0e4a7d2b6c8e",
                        },
                    }
                }
            }
        ]
    }


def _certificate(conn):
    (certificate,) = [
        obj for obj in conn.stix_objects if obj["type"] == "x509-certificate"
    ]
    return certificate


def test_no_label_when_the_option_is_off():
    conn = _connector(quantum_vulnerability_labels=False)

    conn._generate_stix_x509(_host("sha256WithRSAEncryption", "rsa", 2048))

    assert "x_opencti_labels" not in _certificate(conn)


@pytest.mark.parametrize(
    ("sig_alg", "pubkey_type", "bits"),
    [
        ("sha256WithRSAEncryption", "rsa", 2048),
        ("ecdsa-with-SHA256", "ec", 256),
        ("ED25519", "ed25519", 256),
        ("dsa_with_SHA256", "dsa", 2048),
    ],
)
def test_classical_certificate_is_labelled(sig_alg, pubkey_type, bits):
    conn = _connector(quantum_vulnerability_labels=True)

    conn._generate_stix_x509(_host(sig_alg, pubkey_type, bits))

    certificate = _certificate(conn)
    assert certificate["x_opencti_labels"] == ["quantum-vulnerable"]
    assert certificate["x_opencti_created_by_ref"] == _AUTHOR_ID


def test_post_quantum_certificate_is_not_labelled():
    conn = _connector(quantum_vulnerability_labels=True)

    conn._generate_stix_x509(_host("ML-DSA-65", "ML-DSA-65", 1952))

    assert "x_opencti_labels" not in _certificate(conn)
