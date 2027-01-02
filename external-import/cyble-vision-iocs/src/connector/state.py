"""Persisted checkpoint between connector runs.

``last_run`` is inherited and owned by the SDK. ``last_seen_until`` is the end
of the last time slice imported completely.
"""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Resume marker for Cyble Vision IOC imports."""

    # ISO-8601 end of the last fully imported last_seen slice
    last_seen_until: str | None = None
