"""Connector persisted state."""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """ETag of the last imported file of each risk list.

    A risk list whose Fusion file still has the same ETag is not downloaded
    again. Field names are `<RiskList value>_etag`.
    """

    ip_etag: str | None = None
    domain_etag: str | None = None
    url_etag: str | None = None
    hash_etag: str | None = None
    vulnerability_etag: str | None = None
