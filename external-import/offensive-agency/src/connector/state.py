"""Connector persisted state."""

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume imports across runs.

    Each checkpoint is the last data day (`meta.ref_day`) fully imported by a
    processor. The next run fetches the records seen since that day,
    inclusive: the one-day overlap is idempotent and loses nothing when the
    source collects data more than once a day.
    """

    hosts_ref_day: str | None = None  # ISO day, e.g. "2026-12-06"
    domains_ref_day: str | None = None  # ISO day, e.g. "2026-12-06"

    def load(self, force: bool = False) -> None:
        """Load the state from OpenCTI, forgetting checkpoints it no longer holds.

        The SDK only overwrites the keys present in the stored state. Without
        this reset, a state cleared from the OpenCTI UI would keep the previous
        checkpoints in memory until the container restarts.

        Args:
            force: Load even if the instance may hold unsaved changes.
        """
        if self._client and (force or self._can_be_loaded):
            self.hosts_ref_day = None
            self.domains_ref_day = None
        super().load(force=force)
