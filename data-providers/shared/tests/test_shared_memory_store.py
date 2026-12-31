"""Contract: shared memory stores expose the objects they were given."""

import json
from pathlib import Path
from urllib.error import HTTPError

import pytest
from stix2 import Bundle, Filter, MemoryStore

from shared.mitre_attack_settings import MitreAttackSettings
from shared.mitre_attack_shared_memory_store import (
    MITRE_ATTACK_ENTERPRISE_URL,
    MitreAttackSharedStixMemoryStore,
)
from shared.shared_memory_store import SharedStixMemoryStore

TECHNIQUE = {
    "type": "attack-pattern",
    "spec_version": "2.1",
    "id": "attack-pattern--0a3ead4e-6d47-4ccb-854c-a6a4f9d96b22",
    "created": "2020-01-01T00:00:00.000Z",
    "modified": "2020-01-01T00:00:00.000Z",
    "name": "Technique",
    "x_mitre_version": "1.0",
}
BUNDLE_TEXT = json.dumps(
    {
        "type": "bundle",
        "id": "bundle--5d0092c5-5f74-4287-9642-33f4c354e56d",
        "objects": [TECHNIQUE],
    }
)


class Concrete(SharedStixMemoryStore):
    def get_store(self) -> MemoryStore:
        return self._store


class Fetcher:
    def __init__(self, text: str = BUNDLE_TEXT, error: Exception | None = None) -> None:
        self.text, self.error = text, error
        self.urls: list[str] = []

    def __call__(self, url: str) -> str:
        self.urls.append(url)
        if self.error:
            raise self.error
        return self.text


def test_store_built_from_bundle_returns_every_object() -> None:
    bundle = Bundle(objects=[TECHNIQUE], allow_custom=True)
    store = Concrete(bundle).get_store()
    assert [o["id"] for o in store.query()] == [TECHNIQUE["id"]]


def test_store_built_without_data_is_empty() -> None:
    assert Concrete().get_store().query() == []


def test_mitre_store_downloads_enterprise_bundle_once_with_custom_properties() -> None:
    fetch = Fetcher()
    store = MitreAttackSharedStixMemoryStore.from_settings(MitreAttackSettings(), fetch).get_store()
    assert fetch.urls == [MITRE_ATTACK_ENTERPRISE_URL]
    [technique] = store.query([Filter("type", "=", "attack-pattern")])
    assert technique["x_mitre_version"] == "1.0"


def test_repeated_access_returns_same_store_without_new_download() -> None:
    fetch = Fetcher()
    mitre = MitreAttackSharedStixMemoryStore.from_settings(MitreAttackSettings(), fetch)
    assert mitre.get_store() is mitre.get_store()
    assert len(fetch.urls) == 1


@pytest.mark.parametrize(
    "fetch",
    [
        Fetcher(error=HTTPError(MITRE_ATTACK_ENTERPRISE_URL, 503, "down", {}, None)),  # type: ignore[arg-type]
        Fetcher(text="not json"),
        Fetcher(text=json.dumps(TECHNIQUE)),
    ],
    ids=["http-error", "not-json", "not-a-bundle"],
)
def test_failed_load_raises(fetch: Fetcher) -> None:
    with pytest.raises(Exception):
        MitreAttackSharedStixMemoryStore.from_settings(MitreAttackSettings(), fetch)


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MITRE_ATTACK_BUNDLE_URL", "MITRE_ATTACK_LOCAL_FILE_PATH"):
        monkeypatch.delenv(name, raising=False)


def test_settings_have_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    settings = MitreAttackSettings()
    assert settings.bundle_url == MITRE_ATTACK_ENTERPRISE_URL
    assert settings.local_file_path is None


def test_settings_read_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MITRE_ATTACK_BUNDLE_URL", "https://example.test/b.json")
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", "/tmp/b.json")
    settings = MitreAttackSettings()
    assert settings.bundle_url == "https://example.test/b.json"
    assert settings.local_file_path == Path("/tmp/b.json")


def test_empty_local_file_path_is_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", "")
    assert MitreAttackSettings().local_file_path is None


def test_configured_url_is_requested() -> None:
    fetch = Fetcher()
    MitreAttackSharedStixMemoryStore.from_settings(
        MitreAttackSettings(bundle_url="https://example.test/b.json"), fetch
    )
    assert fetch.urls == ["https://example.test/b.json"]


def test_local_file_is_used_without_fetch(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(BUNDLE_TEXT)
    fetch = Fetcher()
    settings = MitreAttackSettings(local_file_path=path)
    store = MitreAttackSharedStixMemoryStore.from_settings(settings, fetch).get_store()
    assert fetch.urls == []
    assert [o["id"] for o in store.query()] == [TECHNIQUE["id"]]


@pytest.mark.parametrize("content", [None, "not json", json.dumps(TECHNIQUE)])
def test_unusable_local_file_raises_without_fetch(tmp_path: Path, content: str | None) -> None:
    path = tmp_path / "bundle.json"
    if content is not None:
        path.write_text(content)
    fetch = Fetcher()
    with pytest.raises(Exception):
        MitreAttackSharedStixMemoryStore.from_settings(
            MitreAttackSettings(local_file_path=path), fetch
        )
    assert fetch.urls == []
