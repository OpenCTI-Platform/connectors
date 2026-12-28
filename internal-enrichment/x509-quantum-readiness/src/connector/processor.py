"""Label quantum-vulnerable X.509 certificates.

The processor reads the algorithms already stored on the ``X509-Certificate``
observable (``signature_algorithm`` and ``subject_public_key_algorithm``), so it
labels certificates from every source, including the ones already in the
platform. It makes no network call.

The connector has no author identity, on purpose: it sends back the certificate
it received, with the label added, and an author would replace the
certificate's ``created_by_ref``. connector-linter reports it (VC301, VC302);
this is the expected exception for this connector.
"""

from copy import deepcopy
from typing import Any

from connector.quantum import is_quantum_vulnerable
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from pycti import STIX_EXT_OCTI_SCO

QUANTUM_VULNERABLE_LABEL = "quantum-vulnerable"


def _labels_of(stix_entity: Any) -> list[str]:
    """Read the labels of an observable wherever OpenCTI writes them."""
    extension = (getattr(stix_entity, "extensions", None) or {}).get(
        STIX_EXT_OCTI_SCO, {}
    )
    return [
        *(getattr(stix_entity, "labels", None) or []),
        *(getattr(stix_entity, "x_opencti_labels", None) or []),
        *(extension.get("labels") or []),
    ]


def _with_label(labels: Any) -> list[str]:
    """Return the labels with ``quantum-vulnerable`` appended once."""
    current = list(labels or [])
    if QUANTUM_VULNERABLE_LABEL not in current:
        current.append(QUANTUM_VULNERABLE_LABEL)
    return current


class X509QuantumProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Add the ``quantum-vulnerable`` label to a classical X.509 certificate.

    Attributes:
        handled_entity_types: The OpenCTI entity types this processor enriches.
    """

    handled_entity_types = frozenset({"X509-Certificate"})

    def collect(self, message: EnrichmentMessage) -> dict[str, str | None] | None:
        """Read the algorithms of the certificate from the observable itself.

        Args:
            message: The enrichment message.

        Returns:
            The signature and public-key algorithms, ``None`` when missing, or
            ``None`` when the certificate already has the label: sending it
            again would only trigger another update.
        """
        stix_entity = message.stix_entity
        if QUANTUM_VULNERABLE_LABEL in _labels_of(stix_entity):
            self.logger.info(
                "Certificate already labelled", meta=message.to_log_metadata()
            )
            return None
        return {
            "signature_algorithm": getattr(stix_entity, "signature_algorithm", None),
            "subject_public_key_algorithm": getattr(
                stix_entity, "subject_public_key_algorithm", None
            ),
        }

    def transform(
        self, data: dict[str, str | None] | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Return the certificate with the label when it is quantum-vulnerable.

        The certificate received in the bundle is sent back as it is, with the
        label added to ``x_opencti_labels`` and to the labels of the OpenCTI SCO
        extension: every other property (issuer, subject, algorithms, markings,
        author, existing labels) stays untouched, so the next steps of a
        playbook get the full certificate. A post-quantum certificate, or one
        whose algorithms are missing or unknown, gets nothing.

        Args:
            data: The algorithms returned by ``collect()``.
            message: The enrichment message.

        Returns:
            The labelled certificate, or ``[]``.
        """
        if data is None:
            return []
        if not is_quantum_vulnerable(
            data["signature_algorithm"], data["subject_public_key_algorithm"]
        ):
            self.logger.info(
                "Certificate not quantum-vulnerable or algorithms unknown",
                meta=message.to_log_metadata(),
            )
            return []

        stix_entity = message.stix_entity
        received = next(
            (obj for obj in message.stix_objects if obj.get("id") == stix_entity.id),
            None,
        )
        # Same id as the entity received: the bundle sends it in place of the
        # received object, and OpenCTI adds the label to the stored certificate.
        certificate: dict[str, Any] = deepcopy(
            received if received is not None else stix_entity.model_dump()
        )
        certificate["x_opencti_labels"] = _with_label(
            certificate.get("x_opencti_labels")
        )
        extensions = certificate.setdefault("extensions", {})
        octi_extension = extensions.setdefault(STIX_EXT_OCTI_SCO, {})
        octi_extension["labels"] = _with_label(octi_extension.get("labels"))
        return [certificate]
