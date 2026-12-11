import json
import re
from datetime import UTC, datetime
from pathlib import Path

from stix2 import Bundle, Identity

from cli_test_connector.output import BundleWriter

NOW = datetime(2026, 12, 11, 10, 15, 30, tzinfo=UTC)
NAME = re.compile(r"^20261211T101530Z-bundle--[0-9a-f-]{36}\.json$")


def bundle(name: str = "Fake") -> Bundle:
    return Bundle(objects=[Identity(name=name, identity_class="organization")])


def test_file_name_is_the_utc_time_and_the_bundle_id(tmp_path: Path) -> None:
    written = BundleWriter(tmp_path, "fake", clock=lambda: NOW).write(bundle())

    assert NAME.match(written.name), written.name
    assert written.parent == tmp_path / "fake"


def test_bundle_id_in_the_name_is_the_id_in_the_file(tmp_path: Path) -> None:
    sent = bundle()

    written = BundleWriter(tmp_path, "fake", clock=lambda: NOW).write(sent)

    assert written.name.endswith(f"-{sent.id}.json")
    assert json.loads(written.read_text(encoding="utf-8"))["id"] == sent.id


def test_file_is_a_valid_json_stix_bundle(tmp_path: Path) -> None:
    written = BundleWriter(tmp_path, "fake", clock=lambda: NOW).write(bundle("Fake A"))

    content = json.loads(written.read_text(encoding="utf-8"))

    assert content["type"] == "bundle"
    assert content["objects"][0]["name"] == "Fake A"


def test_two_providers_write_in_two_folders(tmp_path: Path) -> None:
    first = BundleWriter(tmp_path, "first", clock=lambda: NOW).write(bundle())
    second = BundleWriter(tmp_path, "second", clock=lambda: NOW).write(bundle())

    assert first.parent == tmp_path / "first"
    assert second.parent == tmp_path / "second"


def test_missing_folder_is_created(tmp_path: Path) -> None:
    output = tmp_path / "missing" / "output"

    written = BundleWriter(output, "fake", clock=lambda: NOW).write(bundle())

    assert written.is_file()
    assert written.parent == output / "fake"
