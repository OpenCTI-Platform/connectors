"""Tell quantum-vulnerable certificates apart from post-quantum ones.

Each source names the algorithms of a certificate its own way: Censys writes
``SHA256-RSA`` and ``ECDSA``, Shodan ``sha256WithRSAEncryption`` and ``ec``,
other sources an OID such as ``1.2.840.10045.2.1``. ``normalize_key_algorithm``
maps all of them to one ``KeyAlgorithmFamily``, and ``is_quantum_vulnerable``
tells whether a certificate relies on a classical public-key algorithm.

A certificate is quantum-vulnerable when its public key or its signature uses a
classical public-key algorithm (RSA, ECDSA, ECDH, EdDSA, DSA, DH, and the
elliptic-curve SM2 and GOST R 34.10 schemes): a cryptographically relevant
quantum computer breaks all of them with Shor's algorithm. A composite (hybrid)
algorithm that holds a post-quantum component (ML-DSA, SLH-DSA, ML-KEM,
FN-DSA) counts as post-quantum.

Examples:
    >>> normalize_key_algorithm("sha256WithRSAEncryption")
    <KeyAlgorithmFamily.RSA: 'RSA'>
    >>> is_quantum_vulnerable("ML-DSA-65", "ML-DSA-65")
    False
"""

import re
from enum import StrEnum


class KeyAlgorithmFamily(StrEnum):
    """Public-key algorithm family of a certificate key or signature."""

    RSA = "RSA"
    ECDSA = "ECDSA"
    ECDH = "ECDH"
    EDDSA = "EdDSA"
    DSA = "DSA"
    DH = "DH"
    SM2 = "SM2"
    GOST = "GOST"
    ML_DSA = "ML-DSA"
    SLH_DSA = "SLH-DSA"
    ML_KEM = "ML-KEM"
    FN_DSA = "FN-DSA"


QUANTUM_VULNERABLE_FAMILIES = frozenset(
    {
        KeyAlgorithmFamily.RSA,
        KeyAlgorithmFamily.ECDSA,
        KeyAlgorithmFamily.ECDH,
        KeyAlgorithmFamily.EDDSA,
        KeyAlgorithmFamily.DSA,
        KeyAlgorithmFamily.DH,
        KeyAlgorithmFamily.SM2,
        KeyAlgorithmFamily.GOST,
    }
)
POST_QUANTUM_FAMILIES = frozenset(
    {
        KeyAlgorithmFamily.ML_DSA,
        KeyAlgorithmFamily.SLH_DSA,
        KeyAlgorithmFamily.ML_KEM,
        KeyAlgorithmFamily.FN_DSA,
    }
)

# OIDs, most specific first: an entry ending with "." is an arc prefix, any
# other entry is matched whole.
_OID_PREFIXES: tuple[tuple[str, KeyAlgorithmFamily], ...] = (
    # NIST post-quantum signatures: id-ml-dsa-44..87 (.17-.19), id-slh-dsa-* (.20-.31)
    ("2.16.840.1.101.3.4.3.17", KeyAlgorithmFamily.ML_DSA),
    ("2.16.840.1.101.3.4.3.18", KeyAlgorithmFamily.ML_DSA),
    ("2.16.840.1.101.3.4.3.19", KeyAlgorithmFamily.ML_DSA),
    *(
        (f"2.16.840.1.101.3.4.3.{arc}", KeyAlgorithmFamily.SLH_DSA)
        for arc in range(20, 32)
    ),
    # NIST post-quantum KEM: id-alg-ml-kem-512..1024
    ("2.16.840.1.101.3.4.4.", KeyAlgorithmFamily.ML_KEM),
    # NIST sigAlgs: ECDSA with SHA-3 (.9-.12), RSA with SHA-3 (.13-.16),
    # DSA with SHA-2 / SHA-3 (.1-.8)
    *(
        (f"2.16.840.1.101.3.4.3.{arc}", KeyAlgorithmFamily.ECDSA)
        for arc in range(9, 13)
    ),
    *((f"2.16.840.1.101.3.4.3.{arc}", KeyAlgorithmFamily.RSA) for arc in range(13, 17)),
    ("2.16.840.1.101.3.4.3.", KeyAlgorithmFamily.DSA),
    ("1.2.840.113549.1.1.", KeyAlgorithmFamily.RSA),
    ("1.2.840.10045.", KeyAlgorithmFamily.ECDSA),
    ("1.3.132.1.12", KeyAlgorithmFamily.ECDH),
    ("1.2.840.10040.4.", KeyAlgorithmFamily.DSA),
    ("1.2.840.10046.2.1", KeyAlgorithmFamily.DH),
    ("1.3.101.110", KeyAlgorithmFamily.ECDH),
    ("1.3.101.111", KeyAlgorithmFamily.ECDH),
    ("1.3.101.112", KeyAlgorithmFamily.EDDSA),
    ("1.3.101.113", KeyAlgorithmFamily.EDDSA),
    # SM2 (GB/T 32918): the key (.301 and its arcs) and the SM2-with-hash
    # signatures (.501-.507); the other arcs of 1.2.156.10197.1. are hashes
    # and ciphers (SM3, SM4), never matched.
    ("1.2.156.10197.1.301", KeyAlgorithmFamily.SM2),
    ("1.2.156.10197.1.301.", KeyAlgorithmFamily.SM2),
    *((f"1.2.156.10197.1.{arc}", KeyAlgorithmFamily.SM2) for arc in range(501, 508)),
    # GOST R 34.10-2012: keys (.1.), signatures (.3.), key agreement (.6.);
    # .2. holds the GOST R 34.11 digests, never matched.
    ("1.2.643.7.1.1.1.", KeyAlgorithmFamily.GOST),
    ("1.2.643.7.1.1.3.", KeyAlgorithmFamily.GOST),
    ("1.2.643.7.1.1.6.", KeyAlgorithmFamily.GOST),
    # GOST R 34.10-2001 / -94 (CryptoPro): signatures (.3, .4), keys (.19, .20),
    # key agreement (.98, .99); the digest arcs (.9, .10, ...) are never matched.
    *(
        (f"1.2.643.2.2.{arc}", KeyAlgorithmFamily.GOST)
        for arc in (3, 4, 19, 20, 98, 99)
    ),
)

# Substrings of the name lower-cased with every non-alphanumeric character
# removed, checked in order: post-quantum first (a composite such as
# "MLDSA65-ECDSA-P256" is post-quantum), then the classical families from the
# most specific to the least ("ecdsa" before "dsa", "eddsa" before "dsa").
_NAME_MARKERS: tuple[tuple[str, KeyAlgorithmFamily], ...] = (
    ("mldsa", KeyAlgorithmFamily.ML_DSA),
    ("dilithium", KeyAlgorithmFamily.ML_DSA),
    ("slhdsa", KeyAlgorithmFamily.SLH_DSA),
    ("sphincs", KeyAlgorithmFamily.SLH_DSA),
    ("mlkem", KeyAlgorithmFamily.ML_KEM),
    ("kyber", KeyAlgorithmFamily.ML_KEM),
    ("fndsa", KeyAlgorithmFamily.FN_DSA),
    ("falcon", KeyAlgorithmFamily.FN_DSA),
    ("sm2", KeyAlgorithmFamily.SM2),
    ("gostr3410", KeyAlgorithmFamily.GOST),
    ("gost3410", KeyAlgorithmFamily.GOST),
    ("ed25519", KeyAlgorithmFamily.EDDSA),
    ("ed448", KeyAlgorithmFamily.EDDSA),
    ("eddsa", KeyAlgorithmFamily.EDDSA),
    ("x25519", KeyAlgorithmFamily.ECDH),
    ("x448", KeyAlgorithmFamily.ECDH),
    ("ecdh", KeyAlgorithmFamily.ECDH),
    ("ecdsa", KeyAlgorithmFamily.ECDSA),
    ("ecpublickey", KeyAlgorithmFamily.ECDSA),
    ("rsa", KeyAlgorithmFamily.RSA),
    ("dsa", KeyAlgorithmFamily.DSA),
    ("diffiehellman", KeyAlgorithmFamily.DH),
    ("dhpublicnumber", KeyAlgorithmFamily.DH),
)

# Whole names (after the same clean-up) too short to be matched as substrings.
_EXACT_NAMES: dict[str, KeyAlgorithmFamily] = {
    "ec": KeyAlgorithmFamily.ECDSA,
    "dh": KeyAlgorithmFamily.DH,
}

_OID_PATTERN = re.compile(r"^\d+(\.\d+)+$")
_NON_ALPHANUMERIC = re.compile(r"[^a-z0-9]")


def normalize_key_algorithm(name: str | None) -> KeyAlgorithmFamily | None:
    """Map an algorithm name or OID, as any source writes it, to its family.

    Args:
        name: The signature or public-key algorithm of a certificate, e.g.
            ``SHA256-RSA``, ``sha256WithRSAEncryption``, ``ec``, ``Ed25519``,
            ``id-ml-dsa-65`` or ``1.2.840.10045.2.1``.

    Returns:
        The algorithm family, or ``None`` when the name is empty or unknown.
    """
    if not name:
        return None
    raw = name.strip()
    if _OID_PATTERN.match(raw):
        for prefix, family in _OID_PREFIXES:
            if raw == prefix or (prefix.endswith(".") and raw.startswith(prefix)):
                return family
        return None
    cleaned = _NON_ALPHANUMERIC.sub("", raw.lower())
    if cleaned in _EXACT_NAMES:
        return _EXACT_NAMES[cleaned]
    for marker, family in _NAME_MARKERS:
        if marker in cleaned:
            return family
    return None


def is_quantum_vulnerable(
    signature_algorithm: str | None, public_key_algorithm: str | None
) -> bool:
    """Tell whether a certificate relies on a classical public-key algorithm.

    Args:
        signature_algorithm: The certificate's signature algorithm.
        public_key_algorithm: The algorithm of the certificate's public key.

    Returns:
        ``True`` when either algorithm belongs to a quantum-vulnerable family.
        ``False`` when both are post-quantum, unknown or missing.
    """
    families = {
        normalize_key_algorithm(signature_algorithm),
        normalize_key_algorithm(public_key_algorithm),
    }
    return bool(families & QUANTUM_VULNERABLE_FAMILIES)
