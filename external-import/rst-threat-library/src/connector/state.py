"""Persisted connector state.

One checkpoint per object type. It is the newest ``modified`` date imported by
the last successful run. The state is saved by the SDK after all processors
succeeded. Processors never save it.
"""

from datetime import datetime

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume imports across connector runs."""

    intrusion_sets_last_modified: datetime | None = None
    malware_last_modified: datetime | None = None
    tools_last_modified: datetime | None = None
    campaigns_last_modified: datetime | None = None
