from conftest import CERTIFICATE_ID, build_message
from connector import QUANTUM_VULNERABLE_LABEL, X509QuantumProcessor
from pycti import STIX_EXT_OCTI_SCO


def labels_of(certificate: dict) -> list[str]:
    """The labels of an observable, read where pycti reads them."""
    return certificate["extensions"][STIX_EXT_OCTI_SCO]["labels"]


def opencti_labels_of(certificate: dict) -> list[str]:
    """The labels of an observable in its x_opencti_labels property."""
    return certificate["x_opencti_labels"]


def make_processor(settings) -> X509QuantumProcessor:
    processor = X509QuantumProcessor()
    processor.inject_dependencies(settings)
    processor.post_init()
    return processor


def test_rsa_certificate_gets_the_label(connector_settings):
    """A certificate with an RSA key and signature is labelled."""
    message = build_message(
        hashes={"SHA-256": "a" * 64},
        serial_number="01",
        signature_algorithm="sha256WithRSAEncryption",
        subject_public_key_algorithm="rsaEncryption",
    )

    objects = make_processor(connector_settings).process(message)

    assert len(objects) == 1
    certificate = objects[0]
    assert certificate["id"] == CERTIFICATE_ID
    assert certificate["type"] == "x509-certificate"
    assert labels_of(certificate) == [QUANTUM_VULNERABLE_LABEL]
    assert opencti_labels_of(certificate) == [QUANTUM_VULNERABLE_LABEL]
    assert certificate["hashes"] == {"SHA-256": "a" * 64}
    assert certificate["serial_number"] == "01"
    assert "created_by_ref" not in certificate
    assert "object_marking_refs" not in certificate
    assert "is_self_signed" not in certificate


def test_certificate_without_hashes_or_serial_keeps_its_id(connector_settings):
    """A certificate with only its algorithms is still labelled in place."""
    message = build_message(
        signature_algorithm="ECDSA-SHA384",
        subject_public_key_algorithm="ECDSA",
    )

    objects = make_processor(connector_settings).process(message)

    assert [obj["id"] for obj in objects] == [CERTIFICATE_ID]
    assert labels_of(objects[0]) == [QUANTUM_VULNERABLE_LABEL]


def test_a_classical_signature_alone_is_enough(connector_settings):
    """A post-quantum key signed with a classical algorithm is vulnerable."""
    message = build_message(
        serial_number="02",
        signature_algorithm="SHA256-RSA",
        subject_public_key_algorithm="ML-DSA-65",
    )

    assert make_processor(connector_settings).process(message)


def test_post_quantum_certificate_gets_nothing(connector_settings):
    """A certificate that uses only post-quantum algorithms is left as is."""
    message = build_message(
        serial_number="03",
        signature_algorithm="ML-DSA-65",
        subject_public_key_algorithm="id-ml-dsa-65",
    )

    assert make_processor(connector_settings).process(message) == []


def test_certificate_without_algorithms_gets_nothing(connector_settings):
    """A certificate whose algorithms are missing or unknown is left as is."""
    message = build_message(serial_number="04")

    assert make_processor(connector_settings).process(message) == []


def test_already_labelled_certificate_is_not_sent_again(connector_settings):
    """A certificate that has the label already gets nothing, wherever the label is."""
    algorithms = {
        "serial_number": "06",
        "signature_algorithm": "SHA256-RSA",
        "subject_public_key_algorithm": "RSA",
    }
    processor = make_processor(connector_settings)

    for labelled in (
        {"labels": [QUANTUM_VULNERABLE_LABEL]},
        {"x_opencti_labels": ["other", QUANTUM_VULNERABLE_LABEL]},
        {"extensions": {STIX_EXT_OCTI_SCO: {"labels": [QUANTUM_VULNERABLE_LABEL]}}},
    ):
        assert processor.process(build_message(**algorithms, **labelled)) == []


def test_other_labels_are_kept(connector_settings):
    """A certificate with other labels is labelled, its labels kept."""
    message = build_message(
        serial_number="07",
        x_opencti_labels=["censys"],
        extensions={STIX_EXT_OCTI_SCO: {"labels": ["censys"], "score": 50}},
        signature_algorithm="SHA256-RSA",
        subject_public_key_algorithm="RSA",
    )

    objects = make_processor(connector_settings).process(message)

    assert labels_of(objects[0]) == ["censys", QUANTUM_VULNERABLE_LABEL]
    assert opencti_labels_of(objects[0]) == ["censys", QUANTUM_VULNERABLE_LABEL]
    assert objects[0]["extensions"][STIX_EXT_OCTI_SCO]["score"] == 50


def test_playbook_gets_the_received_certificate_with_the_label(connector_settings):
    """In a playbook, the next steps get every property of the certificate."""
    received = {
        "serial_number": "08",
        "issuer": "CN=Example CA",
        "subject": "CN=example.com",
        "signature_algorithm": "sha256WithRSAEncryption",
        "subject_public_key_algorithm": "rsaEncryption",
        "is_self_signed": False,
        "created_by_ref": "identity--8f5c0b49-2d3c-5c4f-9a0e-1d2b3c4d5e6f",
        "object_marking_refs": [
            "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
        ],
        "x_opencti_labels": ["hunting"],
    }
    message = build_message(from_playbook=True, **received)

    objects = make_processor(connector_settings).process(message)

    assert len(objects) == 1
    certificate = objects[0]
    assert certificate["id"] == CERTIFICATE_ID
    for name, value in received.items():
        if name != "x_opencti_labels":
            assert certificate[name] == value
    assert opencti_labels_of(certificate) == ["hunting", QUANTUM_VULNERABLE_LABEL]
    assert labels_of(certificate) == [QUANTUM_VULNERABLE_LABEL]
    # The message itself is left unchanged.
    assert message.stix_objects[0]["x_opencti_labels"] == ["hunting"]


def test_self_signed_flag_is_kept(connector_settings):
    """The is_self_signed flag of the entity is sent back unchanged."""
    message = build_message(
        serial_number="05",
        is_self_signed=True,
        signature_algorithm="Ed25519",
        subject_public_key_algorithm="Ed25519",
    )

    objects = make_processor(connector_settings).process(message)

    assert objects[0]["is_self_signed"] is True


def test_unknown_self_signed_flag_is_not_filled(connector_settings):
    """An unknown is_self_signed is not sent as false."""
    message = build_message(
        serial_number="09",
        signature_algorithm="Ed25519",
        subject_public_key_algorithm="Ed25519",
    )

    objects = make_processor(connector_settings).process(message)

    assert "is_self_signed" not in objects[0]
