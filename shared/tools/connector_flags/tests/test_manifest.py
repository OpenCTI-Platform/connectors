"""Tests for the manifest writer: the only code that turns a flag on."""

import json
from pathlib import Path

import pytest
from connector_flags.manifest import (
    Activation,
    ManifestError,
    activate_flag,
    restore_manifest,
)

KEY = "manager_supported"
OFF = b'"manager_supported": false'
ON = b'"manager_supported": true'


def _write(tmp_path: Path, content: str | bytes) -> Path:
    path = tmp_path / "connector_manifest.json"
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    return path


def _indent2(flag_value: bool = False, newline: bool = False) -> bytes:
    data = {"title": "T", "verified": False, KEY: flag_value, "slug": "t"}
    return (json.dumps(data, indent=2) + ("\n" if newline else "")).encode()


@pytest.mark.parametrize("newline", [False, True], ids=["no-eol", "eol"])
def test_only_the_value_changes_byte_for_byte(tmp_path, newline):
    original = _indent2(newline=newline)
    path = _write(tmp_path, original)

    result = activate_flag(path, KEY)

    assert result.activated is True
    assert path.read_bytes() == original.replace(OFF, ON)
    assert path.read_bytes().endswith(b"\n") is newline


def test_original_bytes_are_returned_for_rollback(tmp_path):
    original = _indent2()
    path = _write(tmp_path, original)

    result = activate_flag(path, KEY)

    assert result == Activation(activated=True, original=original)


def test_result_always_has_the_single_space_form_mise_looks_for(tmp_path):
    # `mise run gs` greps for '"manager_supported": true' with exactly one space.
    path = _write(tmp_path, '{"verified":false,"manager_supported":false}')

    activate_flag(path, KEY)

    assert path.read_bytes() == b'{"verified":false,"manager_supported": true}'


def test_non_indent2_format_keeps_everything_else(tmp_path):
    original = (
        b'{\n    "slug": "t",\n    "manager_supported"  :  false,\n'
        b'    "tags": ["a",   "b"]\n}\n'
    )
    path = _write(tmp_path, original)

    activate_flag(path, KEY)

    assert path.read_bytes() == (
        b'{\n    "slug": "t",\n    "manager_supported": true,\n'
        b'    "tags": ["a",   "b"]\n}\n'
    )


def test_key_order_and_crlf_are_preserved(tmp_path):
    original = b'{\r\n  "z": 1,\r\n  "manager_supported": false,\r\n  "a": 2\r\n}\r\n'
    path = _write(tmp_path, original)

    activate_flag(path, KEY)

    assert path.read_bytes() == original.replace(OFF, ON)


def test_already_true_is_never_modified(tmp_path, monkeypatch):
    original = _indent2(flag_value=True, newline=True)
    path = _write(tmp_path, original)
    mtime = path.stat().st_mtime_ns

    def _no_write(*_a, **_k):
        raise AssertionError("an active flag must not be written")

    monkeypatch.setattr(Path, "write_bytes", _no_write)
    monkeypatch.setattr(Path, "write_text", _no_write)

    result = activate_flag(path, KEY)

    assert result == Activation(activated=False, original=original)
    assert path.read_bytes() == original
    assert path.stat().st_mtime_ns == mtime


def test_missing_key_raises_and_writes_nothing(tmp_path):
    original = b'{\n  "slug": "t"\n}'
    path = _write(tmp_path, original)

    with pytest.raises(ManifestError, match="manager_supported"):
        activate_flag(path, KEY)

    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "literal", ['"false"', '"true"', "null", "0", "1", "[]", "{}"], ids=str
)
def test_non_boolean_value_raises_and_writes_nothing(tmp_path, literal):
    original = f'{{\n  "manager_supported": {literal}\n}}'.encode()
    path = _write(tmp_path, original)

    with pytest.raises(ManifestError, match="not a boolean"):
        activate_flag(path, KEY)

    assert path.read_bytes() == original


def test_manifest_that_is_not_an_object_raises(tmp_path):
    path = _write(tmp_path, "[1, 2]")

    with pytest.raises(ManifestError, match="not a JSON object"):
        activate_flag(path, KEY)


def test_invalid_json_raises_and_writes_nothing(tmp_path):
    original = b'{"manager_supported": false,'
    path = _write(tmp_path, original)

    with pytest.raises(ManifestError, match="not valid JSON"):
        activate_flag(path, KEY)

    assert path.read_bytes() == original


def test_missing_file_raises(tmp_path):
    with pytest.raises(ManifestError, match="Cannot read"):
        activate_flag(tmp_path / "nope.json", KEY)


def test_text_lookalike_in_a_string_is_not_enough(tmp_path):
    # The flag is true at top level; a description merely quotes the false form.
    original = b'{"d": "\\"manager_supported\\": false", "manager_supported": true}'
    path = _write(tmp_path, original)

    result = activate_flag(path, KEY)

    assert result.activated is False
    assert path.read_bytes() == original


def test_ambiguous_match_raises_and_writes_nothing(tmp_path):
    # The top-level flag is false, but a nested object repeats the same text.
    original = b'{"manager_supported": false, "nested": {"manager_supported": false}}'
    path = _write(tmp_path, original)

    with pytest.raises(ManifestError, match="exactly one"):
        activate_flag(path, KEY)

    assert path.read_bytes() == original


def test_nested_lookalike_is_never_the_one_rewritten(tmp_path):
    # The top-level key is absent: only the nested one matches the text.
    original = b'{"nested": {"manager_supported": false}}'
    path = _write(tmp_path, original)

    with pytest.raises(ManifestError, match="manager_supported"):
        activate_flag(path, KEY)

    assert path.read_bytes() == original


def test_restore_manifest_puts_back_the_exact_bytes(tmp_path):
    original = _indent2()
    path = _write(tmp_path, original)
    activate_flag(path, KEY)

    restore_manifest(path, original)

    assert path.read_bytes() == original
