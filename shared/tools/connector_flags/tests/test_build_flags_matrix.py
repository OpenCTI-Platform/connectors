"""Tests for .github/scripts/build_flags_matrix.py, the CI detection step."""

import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPTS = REPO_ROOT / ".github" / "scripts"


@pytest.fixture()
def script(monkeypatch):
    """The script as a module, with _matrix_common importable like in CI."""
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(
        "build_flags_matrix_under_test", SCRIPTS / "build_flags_matrix.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _connector(tmp_path: Path, name: str, manifest: dict | str | None) -> Path:
    root = tmp_path / "external-import" / name
    (root / "__metadata__").mkdir(parents=True)
    if manifest is not None:
        text = manifest if isinstance(manifest, str) else json.dumps(manifest)
        (root / "__metadata__" / "connector_manifest.json").write_text(text)
    return root


@pytest.fixture()
def repo(tmp_path, script, monkeypatch):
    """Three connectors: flag off, flag on, no flag. Discovery is pointed at them.

    Paths are relative to the working directory, as in CI where the script runs
    from the repository root.
    """
    monkeypatch.chdir(tmp_path)
    roots = [
        _connector(tmp_path, "off", {"manager_supported": False}).relative_to(tmp_path),
        _connector(tmp_path, "on", {"manager_supported": True}).relative_to(tmp_path),
        _connector(tmp_path, "none", {"title": "x"}).relative_to(tmp_path),
    ]
    monkeypatch.setattr(script.common, "discover_connector_roots", lambda: roots)
    return roots


def test_flag_keys_come_from_the_registry(script, fake_flag):
    # A new flag is picked up by the CI without editing the script.
    keys = script.registered_flag_keys()

    assert "manager_supported" in keys
    assert "fake_flag" in keys


def test_a_connector_with_a_boolean_flag_is_a_candidate_on_or_off(script, repo):
    # False: it may be activatable. True: it may have regressed.
    off, on, none = repo

    assert script.candidates(["manager_supported"]) == [off, on]


@pytest.mark.parametrize("manifest", ['{"manager_supported": "false"}', "[1]", "{bad"])
def test_malformed_manifests_are_not_candidates(
    script, tmp_path, monkeypatch, manifest
):
    root = _connector(tmp_path, "odd", manifest)
    monkeypatch.setattr(script.common, "discover_connector_roots", lambda: [root])

    assert script.candidates(["manager_supported"]) == []


def test_a_connector_without_any_registered_flag_is_not_a_candidate(
    script, tmp_path, monkeypatch
):
    root = _connector(tmp_path, "plain", {"title": "x", "other": True})
    monkeypatch.setattr(script.common, "discover_connector_roots", lambda: [root])

    assert script.candidates(["manager_supported"]) == []


def test_any_registered_flag_that_is_a_boolean_is_enough(script, tmp_path, monkeypatch):
    root = _connector(tmp_path, "two", {"manager_supported": True, "other": False})
    monkeypatch.setattr(script.common, "discover_connector_roots", lambda: [root])

    assert script.candidates(["other"]) == [root]
    assert script.candidates(["missing"]) == []


def test_only_changed_connectors_are_selected(script, repo, monkeypatch):
    off = repo[0]
    changed: list[tuple] = []

    def fake_has_changes(base, *paths):
        changed.append((base, paths))
        return False

    monkeypatch.setattr(script.common, "has_changes", fake_has_changes)

    assert script.select([off], "abc123") == []
    assert changed == [("abc123", (str(off),))]


def test_every_candidate_is_selected_without_a_base_commit(script, repo):
    assert script.select([repo[0]], None) == [repo[0]]


@pytest.fixture()
def outputs(tmp_path, monkeypatch):
    path = tmp_path / "github_output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(path))

    def read() -> dict[str, str]:
        lines = path.read_text().splitlines() if path.exists() else []
        return dict(line.split("=", 1) for line in lines)

    return read


def test_main_writes_the_selected_paths(script, repo, outputs, monkeypatch):
    monkeypatch.setattr(script.common, "get_base_commit", lambda: None)

    script.main()

    out = outputs()
    assert out["has_connectors"] == "true"
    assert out["connector_count"] == "2"
    assert out["connector_paths"] == f"{repo[0]} {repo[1]}"


def test_main_writes_nothing_to_check_when_no_candidate_changed(
    script, repo, outputs, monkeypatch
):
    monkeypatch.setattr(script.common, "get_base_commit", lambda: "abc")
    monkeypatch.setattr(script.common, "has_changes", lambda *a: False)

    script.main()

    out = outputs()
    assert out["has_connectors"] == "false"
    assert out["connector_count"] == "0"
    assert out["connector_paths"] == ""


@pytest.mark.parametrize(
    "name", ["has space", "star*", "q?", "br[a]", "quo'te", "semi;colon", "$(id)"]
)
def test_main_drops_a_path_the_shell_could_split_or_expand(
    script, tmp_path, outputs, monkeypatch, capsys, name
):
    odd = _connector(tmp_path, name, {"manager_supported": False})
    monkeypatch.setattr(script.common, "discover_connector_roots", lambda: [odd])
    monkeypatch.setattr(script.common, "get_base_commit", lambda: None)

    script.main()

    assert outputs()["has_connectors"] == "false"
    assert outputs()["connector_paths"] == ""
    assert "Skipping" in capsys.readouterr().out


def test_safe_path_accepts_real_connector_paths(script):
    for path in ("external-import/vxvault", "stream/a.b_c-1", "internal-enrichment/x"):
        assert script.SAFE_PATH.match(path)


@pytest.mark.parametrize(
    ("changed_path", "expected"),
    [
        ("shared/tools/connector_flags", "true"),
        ("shared/tools/connector_linter", "true"),
        (".github/scripts/build_flags_matrix.py", "true"),
        ("external-import/foo", "false"),
    ],
)
def test_main_runs_the_tests_when_the_tool_or_its_inputs_change(
    script, repo, outputs, monkeypatch, changed_path, expected
):
    monkeypatch.setattr(script.common, "get_base_commit", lambda: "abc")
    monkeypatch.setattr(
        script.common,
        "has_changes",
        lambda base, *paths: any(changed_path.startswith(p) for p in paths),
    )

    script.main()

    assert outputs()["run_tests"] == expected


def test_main_runs_the_tests_without_a_base_commit(script, repo, outputs, monkeypatch):
    monkeypatch.setattr(script.common, "get_base_commit", lambda: None)

    script.main()

    assert outputs()["run_tests"] == "true"
