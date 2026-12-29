"""Connector persisted state: what the last synchronization was made from."""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoint of the last synchronized rule set."""

    last_commit: str | None = None
    last_categories: str | None = None
    last_attack_patterns: bool | None = None
