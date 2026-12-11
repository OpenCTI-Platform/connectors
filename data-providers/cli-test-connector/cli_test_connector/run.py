"""Run one provider from a start date: poll, then extract and transform each id."""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel
from stix2 import Bundle

from shared.stix_data_provider import StixDataProvider
from cli_test_connector.logs import error_line
from cli_test_connector.output import utc_now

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
    sink: Callable[[Bundle, datetime], object],
    limit: int | None = None,
    clock: Callable[[], datetime] = utc_now,
    native_sink: Callable[[str, BaseModel, datetime], object] | None = None,
) -> RunResult:
    """Poll once from ``since``, then extract, transform and hand each bundle to ``sink``,
    for the first ``limit`` ids, with the time at which the extract of that id started (read
    from ``clock`` once per id). A failing id is logged with its id and counted, and the
    run goes on. A failing poll raises. When a ``native_sink`` is given, it receives the id, the
    native model and that same time right after the extract, before the transform, so a
    failing transform still leaves the native data."""
    poll = provider.poll_new_ids(since)
    LOGGER.info(
        "Poll from %s: %d ids, next cursor %s", since.isoformat(), len(poll.ids), poll.next_cursor
    )
    LOGGER.debug("Ids polled: %s", poll.ids)
    ids = poll.ids if limit is None else poll.ids[:limit]
    result = RunResult(polled=len(poll.ids))
    for position, id in enumerate(ids, start=1):
        started = clock()
        LOGGER.info("Extract %d/%d %s", position, len(ids), id)
        try:
            native = provider.extract(id)
            if native_sink is not None:
                native_sink(id, native, started)
            LOGGER.info("Transform %s", id)
            bundle = provider.transform(native)
            LOGGER.debug("%s transformed into %d objects", id, len(bundle.objects or []))
            sink(bundle, started)
        except Exception as error:
            result.failed += 1
            LOGGER.error("Element %s failed, skipped: %s", id, error_line(error))
            LOGGER.debug("Traceback of element %s", id, exc_info=error)
        else:
            result.written += 1
    LOGGER.info(
        "Done: %d ids polled, %d written, %d failed", result.polled, result.written, result.failed
    )
    return result
