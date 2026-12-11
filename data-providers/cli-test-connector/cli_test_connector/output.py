"""Write each bundle as one JSON file, in a folder of the provider."""

import logging
from datetime import UTC, datetime
from pathlib import Path

from stix2 import Bundle

LOGGER = logging.getLogger(__name__)

FILE_TIME_FORMAT = "%Y%m%dT%H%M%SZ"


def utc_now() -> datetime:
    return datetime.now(UTC)


class BundleWriter:
    """Writes ``<output>/<provider>/<datetime>-<bundle id>.json``. The date and time are
    the UTC time at which the extract of the element started, given by the caller: no colon
    in the name, so it is valid on every system."""

    def __init__(self, output_dir: Path, provider: str) -> None:
        self.folder = output_dir / provider

    def write(self, bundle: Bundle, started: datetime) -> Path:
        self.folder.mkdir(parents=True, exist_ok=True)
        stamp = started.astimezone(UTC).strftime(FILE_TIME_FORMAT)
        path = self.folder / f"{stamp}-{bundle.id}.json"
        path.write_text(bundle.serialize(pretty=True), encoding="utf-8")
        LOGGER.info("Wrote %s", path)
        return path
