"""The manager_supported flag as a whole: criteria list and post-activation."""

import subprocess
from pathlib import Path

import connector_flags.flags.manager_supported as ms
import pytest
from connector_flags.models import FlagStatus
from connector_flags.registry import FlagRegistry
from connector_flags.runner import apply_flag, discover_flags, evaluate_flag
from ms_support import GOOD_UUID, SETTINGS, TEST_SETTINGS

MANIFEST = Path("__metadata__") / "connector_manifest.json"

SETTINGS_WITHOUT_ID = SETTINGS.replace(
    f'        default="{GOOD_UUID}",\n',
    "",
)
TEST_SETTINGS_MINIMAL = TEST_SETTINGS.replace(
    "def test_settings_should_apply_defaults", "def renamed_one"
)


@pytest.fixture()
def flag():
    discover_flags()
    return FlagRegistry.get("manager_supported")


@pytest.fixture()
def mise(monkeypatch):
    """Replace subprocess.run: records calls, returns a configurable result."""

    class Mise:
        calls: list[tuple[list[str], dict]] = []
        returncode = 0
        stdout = ""
        stderr = ""
        error: Exception | None = None

    def fake_run(cmd, **kwargs):
        Mise.calls.append((cmd, kwargs))
        if Mise.error:
            raise Mise.error
        return subprocess.CompletedProcess(
            cmd, Mise.returncode, Mise.stdout, Mise.stderr
        )

    Mise.calls = []
    Mise.returncode, Mise.stdout, Mise.stderr, Mise.error = 0, "", "", None
    monkeypatch.setattr(ms.subprocess, "run", fake_run)
    return Mise


def test_flag_is_registered_with_the_fourteen_criteria_in_order(flag):
    assert flag.key == "manager_supported"
    assert [c.id for c in flag.criteria] == [f"MS{n}" for n in range(1, 15)]
    assert flag.has_post_activate is True


def test_the_code_heuristics_and_end_state_criteria_are_advisory(flag):
    # On purpose: a check that reads the code can be wrong, and most connectors that
    # are already manager-supported fail the end-state ones. Set blocking=True in
    # criteria.CRITERIA to make one required.
    advisory = [c.id for c in flag.criteria if not c.blocking]

    assert advisory == [
        "MS2",
        "MS3",
        "MS4",
        "MS6",
        "MS7",
        "MS8",
        "MS9",
        "MS10",
        "MS12",
        "MS14",
    ]


def test_every_criterion_has_a_name_and_a_function(flag):
    assert all(c.name and callable(c.func) for c in flag.criteria)


def test_a_compliant_connector_is_activatable(flag, connector, repo):
    connector()

    report = evaluate_flag(repo.path, flag)

    assert [(o.id, o.reason) for o in report.failed] == []
    assert report.status is FlagStatus.ACTIVATABLE


NO_GENERATOR_DEPENDENCY = {"src/requirements.txt": "pycti\n"}


def test_a_connector_the_schema_generator_cannot_run_is_blocked_with_hints(
    flag, connector, repo
):
    connector(NO_GENERATOR_DEPENDENCY)

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.BLOCKED
    assert {o.id for o in report.failed} == {"MS5"}
    assert all(o.hint for o in report.failed)


def test_apply_writes_the_flag_then_runs_mise_from_the_repository_root(
    flag, connector, repo, mise
):
    connector()
    manifest = repo.path / MANIFEST
    before = manifest.read_bytes()

    report = apply_flag(repo.path, flag)

    assert report.status is FlagStatus.ACTIVATED
    assert manifest.read_bytes() == before.replace(
        b'"manager_supported": false', b'"manager_supported": true'
    )
    ((cmd, kwargs),) = mise.calls
    assert cmd == ["mise", "run", "gs", "external-import/good"]
    assert Path(kwargs["cwd"]).resolve() == repo.root.resolve()


def test_apply_without_post_activate_does_not_call_mise(flag, connector, repo, mise):
    connector()

    report = apply_flag(repo.path, flag, run_post_activate=False)

    assert report.status is FlagStatus.ACTIVATED
    assert mise.calls == []


def test_a_failing_mise_run_rolls_the_manifest_back_with_its_output(
    flag, connector, repo, mise
):
    connector()
    manifest = repo.path / MANIFEST
    before = manifest.read_bytes()
    mise.returncode = 1
    mise.stderr = "ImportError: cannot import name 'ConnectorSettings'\n"

    report = apply_flag(repo.path, flag)

    assert report.status is FlagStatus.ROLLED_BACK
    assert manifest.read_bytes() == before
    assert "exited with 1" in report.message
    assert "cannot import name 'ConnectorSettings'" in report.message


def test_mise_output_in_the_message_is_trimmed_to_the_tail(flag, connector, repo, mise):
    connector()
    mise.returncode = 2
    mise.stderr = "\n".join(f"line {n}" for n in range(100))

    report = apply_flag(repo.path, flag)

    assert "line 99" in report.message
    assert "line 0\n" not in report.message


def test_a_missing_mise_binary_rolls_back_and_says_so(flag, connector, repo, mise):
    connector()
    manifest = repo.path / MANIFEST
    before = manifest.read_bytes()
    mise.error = FileNotFoundError("mise")

    report = apply_flag(repo.path, flag)

    assert report.status is FlagStatus.ROLLED_BACK
    assert manifest.read_bytes() == before
    assert "mise" in report.message and "--no-post-activate" in report.message


def test_an_active_flag_is_never_modified_even_if_criteria_fail(
    flag, connector, repo, mise
):
    connector(
        {
            "__metadata__/connector_manifest.json": '{"manager_supported": true}\n',
            "src/legacy.py": "x = get_config_variable('A')\n",
        }
    )
    manifest = repo.path / MANIFEST
    before, mtime = manifest.read_bytes(), manifest.stat().st_mtime_ns

    report = apply_flag(repo.path, flag)

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert manifest.read_bytes() == before
    assert manifest.stat().st_mtime_ns == mtime
    assert mise.calls == []


def test_a_blocked_connector_is_not_written_and_mise_is_not_run(
    flag, connector, repo, mise
):
    connector(NO_GENERATOR_DEPENDENCY)
    manifest = repo.path / MANIFEST
    before = manifest.read_bytes()

    report = apply_flag(repo.path, flag)

    assert report.status is FlagStatus.BLOCKED
    assert manifest.read_bytes() == before
    assert mise.calls == []


def test_a_connector_failing_only_advisory_criteria_can_enable_the_flag(
    flag, connector, repo, mise
):
    # No helper call and renamed tests: both advisory.
    connector(
        {
            "tests/tests_connector/test_settings.py": TEST_SETTINGS_MINIMAL,
            "tests/test_main.py": None,
            "src/main.py": "from settings import ConnectorSettings\n",
        }
    )

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.ACTIVATABLE
    assert {o.id for o in report.advisories} == {"MS10", "MS12"}

    applied = apply_flag(repo.path, flag)

    assert applied.status is FlagStatus.ACTIVATED
    assert len(mise.calls) == 1


def test_hygiene_and_id_gaps_do_not_block_the_flag(flag, connector, repo, mise):
    # No id default (MS8), no tests (MS3, MS12), CONNECTOR_TYPE still in the compose
    # (MS6) and a bad ChangeMe case (MS4): reported as notes, never blocking.
    connector(
        {
            "src/settings.py": SETTINGS_WITHOUT_ID,
            "tests/test-requirements.txt": None,
            "tests/conftest.py": None,
            "tests/tests_connector/test_settings.py": None,
            "tests/test_main.py": None,
            "docker-compose.yml": (
                "services:\n  c:\n    environment:\n"
                "      - OPENCTI_TOKEN=CHANGEME\n      - CONNECTOR_TYPE=EXTERNAL_IMPORT\n"
            ),
        }
    )

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.ACTIVATABLE
    assert {o.id for o in report.advisories} >= {"MS3", "MS4", "MS6", "MS8", "MS12"}

    applied = apply_flag(repo.path, flag)

    assert applied.status is FlagStatus.ACTIVATED
    assert len(mise.calls) == 1


def test_only_the_criteria_the_flag_needs_to_work_are_blocking(flag):
    blocking = [c.id for c in flag.criteria if c.blocking]

    assert blocking == ["MS1", "MS5", "MS11", "MS13"]


LEGACY = "x = get_config_variable('A')\n"


def test_the_schema_generation_criteria_are_tagged(flag):
    tagged = [c.id for c in flag.criteria if c.schema_generation]

    assert tagged == ["MS5", "MS11"]


def test_an_active_flag_that_lost_its_criteria_is_reported_regressed(
    flag, connector, repo
):
    # manager_supported is true but the schema generator can no longer run.
    connector(
        {
            "__metadata__/connector_manifest.json": '{"manager_supported": true}\n',
            **NO_GENERATOR_DEPENDENCY,
        }
    )

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.REGRESSED
    assert "MS5" in {o.id for o in report.failed}


def test_a_compliant_active_connector_is_not_regressed(flag, connector, repo):
    connector({"__metadata__/connector_manifest.json": '{"manager_supported": true}\n'})

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.ALREADY_ACTIVE


def test_schema_generation_only_evaluates_just_those_criteria(flag, connector, repo):
    connector(
        {
            "__metadata__/connector_manifest.json": '{"manager_supported": true}\n',
            "src/requirements.txt": "pycti\n",  # MS5: schema generator has no dependency
            "tests/test_main.py": None,  # MS12 would fail, but it is not a schema criterion
            "docker-compose.yml": "services: {}\n",  # MS6/MS4 would fail too
        }
    )

    report = evaluate_flag(repo.path, flag, schema_generation_only=True)

    assert {o.id for o in report.outcomes} == {"MS5", "MS11"}
    assert report.status is FlagStatus.REGRESSED
    assert "MS5" in {o.id for o in report.failed}


def test_a_leftover_legacy_loader_is_only_a_note_and_never_a_regression(
    flag, connector, repo
):
    # A connector with working settings and a dead legacy loader still generates
    # its schema, and a code heuristic must not mark it regressed.
    connector(
        {
            "__metadata__/connector_manifest.json": '{"manager_supported": true}\n',
            "src/legacy.py": LEGACY,
        }
    )

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert "MS9" in {o.id for o in report.advisories}


def test_a_connector_with_a_legacy_loader_can_still_enable_the_flag(
    flag, connector, repo, mise
):
    connector({"src/legacy.py": LEGACY})

    applied = apply_flag(repo.path, flag)

    assert applied.status is FlagStatus.ACTIVATED
    assert "MS9" in {o.id for o in applied.advisories}
    assert len(mise.calls) == 1


def test_a_uuid_shared_with_another_connector_blocks_the_flag(
    flag, connector, repo, mise
):
    connector()
    repo.add("external-import/other/src/settings.py", f'ID = "{GOOD_UUID}"\n')

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.BLOCKED
    assert [o.id for o in report.failed] == ["MS13"]

    applied = apply_flag(repo.path, flag)

    assert applied.status is FlagStatus.BLOCKED
    assert mise.calls == []


def test_a_scope_without_a_default_is_a_note_that_does_not_block_the_flag(
    flag, connector, repo, mise
):
    # The repository's schema tests want a default, but the check that reads the code
    # for it is a heuristic: it is reported, it does not decide.
    connector({"src/settings.py": SETTINGS.replace('default=["good"]', "default=None")})

    report = evaluate_flag(repo.path, flag)

    assert report.status is FlagStatus.ACTIVATABLE
    assert "MS14" in {o.id for o in report.advisories}
