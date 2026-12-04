"""Label quantum-vulnerable X.509 certificates.

The processor reads the algorithms already stored on the ``X509-Certificate``
observable (``signature_algorithm`` and ``subject_public_key_algorithm``), so it
labels certificates from every source, including the ones already in the
platform. It makes no network call.
"""

import json
from typing import Any

from connector.quantum import is_quantum_vulnerable
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import X509Certificate
from pycti import STIX_EXT_OCTI_SCO

QUANTUM_VULNERABLE_LABEL = "quantum-vulnerable"

# The properties stix2 derives the id of an x509-certificate from.
_ID_PROPERTIES = ("hashes", "serial_number")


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

        The certificate is sent back with the id of the entity and the label
        alone: OpenCTI adds the label to the stored certificate. A post-quantum
        certificate, or one whose algorithms are missing or unknown, gets
        nothing.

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
        identifying = {
            name: getattr(stix_entity, name)
            for name in _ID_PROPERTIES
            if getattr(stix_entity, name, None)
        }
        certificate = X509Certificate(
            **identifying,
            is_self_signed=getattr(stix_entity, "is_self_signed", None) or False,
            labels=[QUANTUM_VULNERABLE_LABEL],
        )
        stix_certificate: dict[str, Any] = json.loads(
            certificate.to_stix2_object().serialize()
        )
        # Same id as the entity received (stix2 derives it from the same
        # properties): the bundle sends it in place of the entity, and OpenCTI
        # adds the label to the stored certificate.
        stix_certificate["id"] = stix_entity.id
        return [stix_certificate]
