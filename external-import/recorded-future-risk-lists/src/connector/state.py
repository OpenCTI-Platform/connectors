"""Connector persisted state."""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints of each risk list.

    - `<RiskList value>_etag`: ETag of the last imported file. A list whose
      Fusion file still has the same ETag is not downloaded again.
    """

    ip_etag: str | None = None
    domain_etag: str | None = None
    url_etag: str | None = None
    hash_etag: str | None = None
    vulnerability_etag: str | None = None

    def load(self, force: bool = False) -> None:
        """Load the state, dropping the checkpoints a failed run left in memory.

        The base class only overwrites the keys stored on OpenCTI, so a
        checkpoint set by a failed run would otherwise survive into the next.
        """
        if force:
            for name, field in type(self).model_fields.items():
                setattr(self, name, field.default)
        super().load(force=force)
