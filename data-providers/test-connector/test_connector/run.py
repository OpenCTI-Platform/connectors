"""Run one provider from a start date: poll, then extract and transform each id."""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from stix2 import Bundle

from shared.stix_data_provider import StixDataProvider

LOGGER = logging.getLogger(__name__)


@dataclass
class RunResult:
    """Counts of one run. ``written`` and ``failed`` add up to the ids processed."""

    polled: int
    written: int = 0
    failed: int = 0

    @property
    def exit_code(self) -> int:
        return 1 if self.failed else 0


def run(
    provider: StixDataProvider[Any, Any, Any],
    since: datetime,
    sink: Callable[[Bundle], object],
    limit: int | None = None,
) -> RunResult:
    """Poll once from ``since``, then extract, transform and hand each bundle to ``sink``,
    for the first ``limit`` ids. A failing id is logged with its id and counted, and the
    run goes on. A failing poll raises."""
    poll = provider.poll_new_ids(since)
    ids = poll.ids if limit is None else poll.ids[:limit]
    result = RunResult(polled=len(poll.ids))
    for id in ids:
        try:
            sink(provider.transform(provider.extract(id)))
        except Exception as error:
            result.failed += 1
            LOGGER.error("Element %s failed, skipped: %s", id, error, exc_info=error)
        else:
            result.written += 1
    return result
