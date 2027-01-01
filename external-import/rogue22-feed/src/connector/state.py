"""Connector persisted state.

The feed is a current list, not a history, so there is nothing to resume: every
run asks for the whole current list and OpenCTI merges it (an indicator has one
id per address). The inherited `last_run` is all the state the connector keeps.
"""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """No checkpoint beyond the inherited `last_run`."""
