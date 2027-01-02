"""Connector state, stored by OpenCTI between runs.

`taxii_collections` holds one cursor per TAXII collection:

- `added_after`: where the next crawl starts (`%Y-%m-%dT%H:%M:%S.%fZ`);
- `next`: the server cursor of a crawl that is not finished yet (a run reached
  its page budget), so the next run continues from the same position;
- `crawl_started_at`: the server time (HTTP `Date`) of the first page of the
  current crawl; when the crawl ends, `added_after` becomes this time minus the
  lookback;
- `last_completed_at`: when the last crawl of the collection ended.

`alarms` holds the alarm change cursor (see `AlarmsProcessor`).
"""

from typing import Any

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume the imports."""

    taxii_collections: dict[str, dict[str, Any]] | None = None
    # Alarm change cursor: the newest `(lastUpdateDate, alarmCode)` imported
    # (`updated` is the exact server string), and `resume`, the keyset position
    # of a crawl stopped by the page budget.
    alarms: dict[str, Any] | None = None
