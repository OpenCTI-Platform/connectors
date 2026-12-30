"""Checkpoints kept between two runs."""

from datetime import datetime

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Where to resume in the feed.

    The free feed is one file, so a timestamp is enough. The real-time API has one
    cursor per collection. `selection` identifies the source and the filters these
    checkpoints belong to: when a setting changes (for example when an API key is
    added), the connector starts again from `import_since`.
    """

    selection: str | None = None
    free_feed_checkpoint: datetime | None = None
    live_cursor: str | None = None
    historical_cursor: str | None = None
