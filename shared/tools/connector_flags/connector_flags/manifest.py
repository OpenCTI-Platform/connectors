"""Manifest writer: the only code in connector-flags that edits a manifest.

A flag is turned on by rewriting the text of ``connector_manifest.json`` in
place, never by loading and dumping it. Most manifests have no trailing
newline and a few are not indented with two spaces, so a dump would rewrite
the whole file. Only ``"<key>": false`` becomes ``"<key>": true``.

Nothing here accepts ``false`` as a target value. ``restore_manifest`` puts
back the exact bytes this module read before writing, which undoes our own
write and never disables a flag that was already on.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path


class ManifestError(Exception):
    """The manifest cannot be edited safely. Nothing was written."""


@dataclass(frozen=True)
class Activation:
    """Result of ``activate_flag``.

    ``original`` holds the exact bytes read before any write, to hand back to
    ``restore_manifest``. ``activated`` is False when the flag was already on.
    """

    activated: bool
    original: bytes


def activate_flag(manifest_path: Path, key: str) -> Activation:
    """Turn ``key`` from ``false`` to ``true`` in the manifest text.

    An already active flag is left untouched, with no write at all. The result
    is always the single-space form ``"<key>": true``, which is the text
    ``mise run gs`` greps for.

    Raises:
        ManifestError: unreadable file, invalid JSON, not an object, key
            missing, value not a boolean, or text that cannot be located
            unambiguously. In every case the file is unchanged.
    """
    try:
        original = manifest_path.read_bytes()
    except OSError as err:
        raise ManifestError(f"Cannot read {manifest_path}: {err}") from err

    try:
        text = original.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ManifestError(f"{manifest_path} is not valid JSON: {err}") from err

    if not isinstance(data, dict):
        raise ManifestError(f"{manifest_path} is not a JSON object")
    if key not in data:
        raise ManifestError(f'"{key}" is missing from {manifest_path}')
    value = data[key]
    if not isinstance(value, bool):
        raise ManifestError(
            f'"{key}" in {manifest_path} is not a boolean (found {value!r})'
        )
    if value is True:
        return Activation(activated=False, original=original)

    pattern = re.compile(rf'"{re.escape(key)}"\s*:\s*false\b')
    if len(pattern.findall(text)) != 1:
        raise ManifestError(
            f'Cannot locate exactly one "{key}": false in {manifest_path}'
        )
    updated = pattern.sub(f'"{key}": true', text, count=1)

    # The one textual match must be the top-level key: every other key and
    # value must be unchanged once the new text is parsed back.
    expected = {**data, key: True}
    if json.loads(updated) != expected:
        raise ManifestError(
            f'The "{key}": false text in {manifest_path} is not the top-level flag'
        )

    manifest_path.write_bytes(updated.encode("utf-8"))
    return Activation(activated=True, original=original)


def restore_manifest(manifest_path: Path, original: bytes) -> None:
    """Write back the bytes ``activate_flag`` returned, undoing its own write."""
    manifest_path.write_bytes(original)
