import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel, ConfigDict, Field
from stix2 import Bundle, Identity

from cli_test_connector.output import BundleWriter, NativeWriter, safe_element_id

NOW = datetime(2026, 12, 11, 10, 15, 30, tzinfo=UTC)
NAME = re.compile(r"^20261211T101530Z-bundle--[0-9a-f-]{36}\.json$")


def bundle(name: str = "Fake") -> Bundle:
    return Bundle(objects=[Identity(name=name, identity_class="organization")])


def test_file_name_is_the_utc_time_and_the_bundle_id(tmp_path: Path) -> None:
    written = BundleWriter(tmp_path, "fake").write(bundle(), NOW)

    assert NAME.match(written.name), written.name
    assert written.parent == tmp_path / "fake"


def test_bundle_id_in_the_name_is_the_id_in_the_file(tmp_path: Path) -> None:
    sent = bundle()

    written = BundleWriter(tmp_path, "fake").write(sent, NOW)

    assert written.name.endswith(f"-{sent.id}.json")
    assert json.loads(written.read_text(encoding="utf-8"))["id"] == sent.id


def test_file_is_a_valid_json_stix_bundle(tmp_path: Path) -> None:
    written = BundleWriter(tmp_path, "fake").write(bundle("Fake A"), NOW)

    content = json.loads(written.read_text(encoding="utf-8"))

    assert content["type"] == "bundle"
    assert content["objects"][0]["name"] == "Fake A"


def test_two_providers_write_in_two_folders(tmp_path: Path) -> None:
    first = BundleWriter(tmp_path, "first").write(bundle(), NOW)
    second = BundleWriter(tmp_path, "second").write(bundle(), NOW)

    assert first.parent == tmp_path / "first"
    assert second.parent == tmp_path / "second"


def test_missing_folder_is_created(tmp_path: Path) -> None:
    output = tmp_path / "missing" / "output"

    written = BundleWriter(output, "fake").write(bundle(), NOW)

    assert written.is_file()
    assert written.parent == output / "fake"


class SourceModel(BaseModel):
    """A small native model: one field with the source's name as alias, one extra field kept."""

    model_config = ConfigDict(extra="allow")

    cve_id: str = Field(alias="cveId")
    kept: int = 0


def native() -> SourceModel:
    return SourceModel.model_validate({"cveId": "CVE-2024-10270", "kept": 1, "unknown": "é"})


@pytest.mark.parametrize(
    ("element_id", "expected"),
    [
        ("CVE-2024-10270", "CVE-2024-10270"),
        ("11468", "11468"),
        ("team/a:b c", "team_a_b_c"),
        ("a.b_c-d", "a.b_c-d"),
    ],
)
def test_element_id_in_a_file_name(element_id: str, expected: str) -> None:
    assert safe_element_id(element_id) == expected


def test_native_file_name_is_the_time_and_the_safe_element_id(tmp_path: Path) -> None:
    written = NativeWriter(tmp_path, "fake").write("team/a:b", native(), NOW)

    assert written.name == "20261211T101530Z-team_a_b.json"
    assert written.parent == tmp_path / "fake"


def test_native_file_has_the_same_time_as_the_bundle_file_of_the_element(tmp_path: Path) -> None:
    bundle_file = BundleWriter(tmp_path, "fake").write(bundle(), NOW)
    native_file = NativeWriter(tmp_path, "fake").write("a", native(), NOW)

    assert bundle_file.name.split("-")[0] == native_file.name.split("-")[0]
    assert bundle_file.parent == native_file.parent


def test_native_file_holds_the_model_with_source_names_and_kept_fields(tmp_path: Path) -> None:
    written = NativeWriter(tmp_path, "fake").write("a", native(), NOW)

    content = json.loads(written.read_text(encoding="utf-8"))

    assert content == {"cveId": "CVE-2024-10270", "kept": 1, "unknown": "é"}
    assert "é" in written.read_text(encoding="utf-8")


def test_native_folder_is_created(tmp_path: Path) -> None:
    written = NativeWriter(tmp_path / "missing", "fake").write("a", native(), NOW)

    assert written.is_file()
