from censys_enrichment.builder import CensysStixBuilder
from censys_platform import (
    BasicConstraints,
    Certificate,
    CertificateExtensions,
    CertificateParsed,
    EcdsaPublicKey,
    KeyAlgorithm,
    Signature,
    SubjectKeyInfo,
)
from connectors_sdk.models.enums import HashAlgorithm

SHA256 = "73b8ed5becf1ba6493d2e2215a42dfdc7877e91e311ff5e59fb43d094871e699"


def test_add_certificate_filters_missing_fingerprints() -> None:
    # A certificate that only carries a SHA-256 fingerprint must not leak
    # ``None`` values into ``hashes`` (the SDK model rejects them); only the
    # present fingerprint is kept and the object must serialize cleanly.
    builder = CensysStixBuilder()

    certificate = builder.add_certificate(cert=Certificate(fingerprint_sha256=SHA256))

    assert certificate is not None
    assert certificate.hashes == {HashAlgorithm.SHA256: SHA256}
    # Would raise before the fix (None hash values fail validation).
    certificate.to_stix2_object()


def test_add_certificate_without_fingerprints_is_skipped() -> None:
    # A certificate with parsed metadata but no fingerprint cannot be
    # serialized (empty hashes are rejected by stix2), so it is skipped.
    builder = CensysStixBuilder()

    certificate = builder.add_certificate(
        cert=Certificate(
            parsed=CertificateParsed(
                serial_number="123456789",
                issuer_dn="C=US, O=Example",
                subject_dn="CN=example.com",
            ),
        )
    )

    assert certificate is None
    assert builder.bundle == []


def test_add_certificate_returns_none_for_empty_certificate() -> None:
    builder = CensysStixBuilder()

    assert builder.add_certificate(cert=Certificate()) is None
    assert builder.add_certificate(cert=None) is None


def _certificate(
    signature: str,
    key: str,
    curve: str | None = None,
    is_ca: bool | None = None,
) -> Certificate:
    return Certificate(
        fingerprint_sha256=SHA256,
        parsed=CertificateParsed(
            signature=Signature(signature_algorithm=KeyAlgorithm(name=signature)),
            subject_key_info=SubjectKeyInfo(
                key_algorithm=KeyAlgorithm(name=key),
                ecdsa=EcdsaPublicKey(curve=curve) if curve else None,
            ),
            extensions=(
                CertificateExtensions(basic_constraints=BasicConstraints(is_ca=is_ca))
                if is_ca is not None
                else None
            ),
        ),
    )


def test_quantum_labels_are_off_by_default() -> None:
    builder = CensysStixBuilder()

    certificate = builder.add_certificate(cert=_certificate("SHA256-RSA", "RSA"))

    assert certificate is not None
    assert certificate.labels is None


def test_quantum_labels_mark_a_classical_certificate() -> None:
    builder = CensysStixBuilder()
    builder.quantum_vulnerability_labels = True

    certificate = builder.add_certificate(cert=_certificate("SHA256-RSA", "RSA"))

    assert certificate is not None
    assert certificate.labels == ["quantum-vulnerable"]
    stix = certificate.to_stix2_object()
    assert stix["extensions"]


def test_quantum_labels_mark_an_ecdsa_p256_ca() -> None:
    builder = CensysStixBuilder()
    builder.quantum_vulnerability_labels = True

    certificate = builder.add_certificate(
        cert=_certificate("ECDSA-SHA256", "ECDSA", curve="P-256", is_ca=True)
    )

    assert certificate is not None
    assert certificate.labels == ["quantum-vulnerable", "ecdsa-p256-ca"]


def test_quantum_labels_leave_a_post_quantum_certificate_alone() -> None:
    builder = CensysStixBuilder()
    builder.quantum_vulnerability_labels = True

    certificate = builder.add_certificate(
        cert=_certificate("ML-DSA-65", "ML-DSA-65", is_ca=False)
    )

    assert certificate is not None
    assert certificate.labels is None
