"""Write the files of a run, in a folder of the provider: one JSON file per bundle, and, on
request, one per native model."""

import logging
import re
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel
from stix2 import Bundle

LOGGER = logging.getLogger(__name__)

FILE_TIME_FORMAT = "%Y%m%dT%H%M%SZ"
UNSAFE_IN_FILE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def utc_now() -> datetime:
    return datetime.now(UTC)


def safe_element_id(element_id: str) -> str:
    """The id of an element as part of a file name: every character other than letters,
    digits, ``.``, ``_`` and ``-`` becomes ``_``, so the name is valid on every system."""
    return UNSAFE_IN_FILE_NAME.sub("_", element_id)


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


class NativeWriter:
    """Writes ``<output>/<provider>/<datetime>-<element id>.json``, the native model that
    the provider's extract returned, as JSON with the field names of the source where the
    model declares them (aliases) and the fields it kept without declaring them. The date and
    time are those of the bundle file of the same element, given by the caller. Two ids that
    give the same safe name in the same second share a file: the later one wins."""

    def __init__(self, output_dir: Path, provider: str) -> None:
        self.folder = output_dir / provider

    def write(self, element_id: str, native: BaseModel, started: datetime) -> Path:
        self.folder.mkdir(parents=True, exist_ok=True)
        stamp = started.astimezone(UTC).strftime(FILE_TIME_FORMAT)
        path = self.folder / f"{stamp}-{safe_element_id(element_id)}.json"
        path.write_text(native.model_dump_json(by_alias=True, indent=2), encoding="utf-8")
        LOGGER.info("Saved native model %s", path)
        return path
