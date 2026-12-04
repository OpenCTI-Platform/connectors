"""Test the normaliser of certificate algorithm names."""

import pytest
from connector.quantum import (
    POST_QUANTUM_FAMILIES,
    QUANTUM_VULNERABLE_FAMILIES,
    KeyAlgorithmFamily,
    is_quantum_vulnerable,
    normalize_key_algorithm,
)


@pytest.mark.parametrize(
    "name,expected",
    [
        # Censys
        ("SHA256-RSA", KeyAlgorithmFamily.RSA),
        ("RSA", KeyAlgorithmFamily.RSA),
        ("ECDSA", KeyAlgorithmFamily.ECDSA),
        ("ECDSA-SHA384", KeyAlgorithmFamily.ECDSA),
        ("Ed25519", KeyAlgorithmFamily.EDDSA),
        ("DSA", KeyAlgorithmFamily.DSA),
        # Shodan / OpenSSL
        ("sha256WithRSAEncryption", KeyAlgorithmFamily.RSA),
        ("rsaEncryption", KeyAlgorithmFamily.RSA),
        ("rsassaPss", KeyAlgorithmFamily.RSA),
        ("ecdsa-with-SHA256", KeyAlgorithmFamily.ECDSA),
        ("ec", KeyAlgorithmFamily.ECDSA),
        ("id-ecPublicKey", KeyAlgorithmFamily.ECDSA),
        ("dsa_with_SHA256", KeyAlgorithmFamily.DSA),
        ("dh", KeyAlgorithmFamily.DH),
        ("dhpublicnumber", KeyAlgorithmFamily.DH),
        ("DiffieHellman", KeyAlgorithmFamily.DH),
        ("ED448", KeyAlgorithmFamily.EDDSA),
        ("EdDSA", KeyAlgorithmFamily.EDDSA),
        ("X25519", KeyAlgorithmFamily.ECDH),
        ("X448", KeyAlgorithmFamily.ECDH),
        ("ECDH", KeyAlgorithmFamily.ECDH),
        # Post-quantum, names and composites
        ("ML-DSA-65", KeyAlgorithmFamily.ML_DSA),
        ("id-ml-dsa-87", KeyAlgorithmFamily.ML_DSA),
        ("Dilithium3", KeyAlgorithmFamily.ML_DSA),
        ("MLDSA65-ECDSA-P256-SHA512", KeyAlgorithmFamily.ML_DSA),
        ("SLH-DSA-SHA2-128s", KeyAlgorithmFamily.SLH_DSA),
        ("SPHINCS+", KeyAlgorithmFamily.SLH_DSA),
        ("ML-KEM-768", KeyAlgorithmFamily.ML_KEM),
        ("X25519MLKEM768", KeyAlgorithmFamily.ML_KEM),
        ("Kyber768", KeyAlgorithmFamily.ML_KEM),
        ("FN-DSA-512", KeyAlgorithmFamily.FN_DSA),
        ("Falcon-1024", KeyAlgorithmFamily.FN_DSA),
        # OIDs
        ("1.2.840.113549.1.1.11", KeyAlgorithmFamily.RSA),
        ("1.2.840.10045.2.1", KeyAlgorithmFamily.ECDSA),
        ("1.2.840.10045.4.3.2", KeyAlgorithmFamily.ECDSA),
        ("1.2.840.10040.4.1", KeyAlgorithmFamily.DSA),
        ("1.2.840.10046.2.1", KeyAlgorithmFamily.DH),
        ("1.3.132.1.12", KeyAlgorithmFamily.ECDH),
        ("1.3.101.110", KeyAlgorithmFamily.ECDH),
        ("1.3.101.112", KeyAlgorithmFamily.EDDSA),
        ("1.3.101.113", KeyAlgorithmFamily.EDDSA),
        ("2.16.840.1.101.3.4.3.2", KeyAlgorithmFamily.DSA),
        ("2.16.840.1.101.3.4.3.10", KeyAlgorithmFamily.ECDSA),
        ("2.16.840.1.101.3.4.3.14", KeyAlgorithmFamily.RSA),
        ("2.16.840.1.101.3.4.3.18", KeyAlgorithmFamily.ML_DSA),
        ("2.16.840.1.101.3.4.3.20", KeyAlgorithmFamily.SLH_DSA),
        ("2.16.840.1.101.3.4.3.31", KeyAlgorithmFamily.SLH_DSA),
        ("2.16.840.1.101.3.4.4.2", KeyAlgorithmFamily.ML_KEM),
        (" 1.2.840.113549.1.1.1 ", KeyAlgorithmFamily.RSA),
        # SM2 and GOST R 34.10, names and OIDs
        ("SM2-with-SM3", KeyAlgorithmFamily.SM2),
        ("SM2", KeyAlgorithmFamily.SM2),
        ("GOST R 34.10-2012", KeyAlgorithmFamily.GOST),
        ("id-tc26-gost3410-12-256", KeyAlgorithmFamily.GOST),
        ("id-GostR3411-94-with-GostR3410-2001", KeyAlgorithmFamily.GOST),
        ("1.2.156.10197.1.301", KeyAlgorithmFamily.SM2),
        ("1.2.156.10197.1.301.1", KeyAlgorithmFamily.SM2),
        ("1.2.156.10197.1.501", KeyAlgorithmFamily.SM2),
        ("1.2.643.7.1.1.1.1", KeyAlgorithmFamily.GOST),
        ("1.2.643.7.1.1.3.2", KeyAlgorithmFamily.GOST),
        ("1.2.643.2.2.3", KeyAlgorithmFamily.GOST),
        ("1.2.643.2.2.19", KeyAlgorithmFamily.GOST),
    ],
)
def test_normalize_key_algorithm_maps_every_source_name(name, expected):
    """Every naming of the same algorithm gives the same family."""
    assert normalize_key_algorithm(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        None,
        "",
        "   ",
        "unknown",
        "1.2.3.4",
        "1.3.101.1120",
        "SHA256",
        # SM3 / SM4 and GOST R 34.11 digests are not public-key algorithms
        "SM3",
        "1.2.156.10197.1.401",
        "1.2.156.10197.1.104",
        "GOST R 34.11-2012",
        "1.2.643.7.1.1.2.2",
        "1.2.643.2.2.9",
    ],
)
def test_normalize_key_algorithm_returns_none_for_unknown(name):
    """An empty, unknown or hash-only name has no family."""
    assert normalize_key_algorithm(name) is None


def test_families_partition():
    """Every family is either quantum-vulnerable or post-quantum, never both."""
    assert not QUANTUM_VULNERABLE_FAMILIES & POST_QUANTUM_FAMILIES
    assert QUANTUM_VULNERABLE_FAMILIES | POST_QUANTUM_FAMILIES == set(
        KeyAlgorithmFamily
    )


@pytest.mark.parametrize(
    "signature,public_key,expected",
    [
        ("SHA256-RSA", "RSA", True),
        ("ML-DSA-65", "RSA", True),
        ("SHA256-RSA", "ML-DSA-65", True),
        ("ML-DSA-65", "ML-DSA-65", False),
        ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", False),
        (None, None, False),
        ("unknown", None, False),
        (None, "ec", True),
        ("SM2-with-SM3", "SM2", True),
        ("GOST R 34.10-2012", "1.2.643.7.1.1.1.1", True),
    ],
)
def test_is_quantum_vulnerable(signature, public_key, expected):
    """A classical signature or key makes the certificate vulnerable."""
    assert is_quantum_vulnerable(signature, public_key) is expected
