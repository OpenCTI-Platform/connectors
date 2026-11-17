"""Criteria MS1 to MS6: manifest, linter checks, dependencies, config files."""

import connector_flags.flags.manager_supported.criteria as criteria
import pytest
from connector_linter.models import CheckResult, Severity

MANIFEST = "__metadata__/connector_manifest.json"
REQ = "src/requirements.txt"
SDK = (
    "connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git"
    "@master#subdirectory=connectors-sdk\n"
)


# --- MS1: manifest -------------------------------------------------------


def test_ms1_passes_with_a_boolean_flag(connector):
    assert criteria.manifest_flag(connector()).passed


def test_ms1_accepts_a_flag_that_is_already_true(connector):
    manifest = '{"manager_supported": true}'
    assert criteria.manifest_flag(connector({MANIFEST: manifest})).passed


@pytest.mark.parametrize(
    ("manifest", "reason"),
    [
        (None, "No __metadata__/connector_manifest.json"),
        ('{"title": "x"}', "key is missing"),
        ('{"manager_supported": "false"}', "not a boolean"),
        ('{"manager_supported": null}', "not a boolean"),
        ('{"manager_supported": false,', "not valid JSON"),
        ("[1]", "not a JSON object"),
    ],
)
def test_ms1_fails_on_a_manifest_that_cannot_hold_the_flag(connector, manifest, reason):
    result = criteria.manifest_flag(connector({MANIFEST: manifest}))

    assert not result.passed
    assert reason in result.reason


# --- MS2 to MS4: connector-linter checks --------------------------------


def test_ms2_passes_with_sdk_settings(connector):
    assert criteria.linter_sdk_settings(connector()).passed


def test_ms2_fails_on_legacy_config(connector):
    ctx = connector(
        {
            "src/settings.py": "from pycti import get_config_variable\n"
            "x = get_config_variable('A')\n"
        }
    )

    result = criteria.linter_sdk_settings(ctx)

    assert not result.passed
    assert "VC305" in result.reason


def test_ms2_tolerates_a_custom_pydantic_settings_warning(connector):
    # VC305 only warns for a custom pydantic BaseSettings. Connectors that are
    # already manager-supported use that pattern, so only an ERROR blocks.
    ctx = connector(
        {
            "src/settings.py": "from pydantic_settings import BaseSettings\n\n\n"
            "class S(BaseSettings):\n    pass\n"
        }
    )

    assert criteria.linter_sdk_settings(ctx).passed


def test_ms2_still_fails_when_no_settings_implementation_exists(connector):
    result = criteria.linter_sdk_settings(
        connector({"src/settings.py": "x = 1\n", "src/main.py": "x = 1\n"})
    )

    assert not result.passed
    assert "VC305" in result.reason


def test_ms3_passes_with_settings_tests(connector):
    assert criteria.linter_settings_tests(connector()).passed


def test_ms3_fails_without_a_tests_directory(connector):
    no_tests = {
        "tests/test-requirements.txt": None,
        "tests/conftest.py": None,
        "tests/tests_connector/test_settings.py": None,
        "tests/test_main.py": None,
    }

    result = criteria.linter_settings_tests(connector(no_tests))

    assert not result.passed
    assert "VC325" in result.reason


def test_ms3_tolerates_a_warning(connector):
    # VC325 only warns when no pytest.raises is found: the criterion is "no ERROR".
    ctx = connector(
        {
            "tests/tests_connector/test_settings.py": (
                "from src import ConnectorSettings\n\n\n"
                "def test_a():\n    ConnectorSettings()\n"
            )
        }
    )

    assert criteria.linter_settings_tests(ctx).passed


def test_ms4_passes_with_config_samples(connector):
    assert criteria.linter_config_samples(connector()).passed


def test_ms4_fails_without_config_sample(connector):
    ctx = connector({"config.yml.sample": None})

    result = criteria.linter_config_samples(ctx)

    assert not result.passed
    assert "VC104" in result.reason


def test_ms4_tolerates_a_warning(connector):
    # An uncommented setting with a default is a VC104 WARNING only.
    compose = (
        "services:\n  c:\n    environment:\n      - OPENCTI_URL=http://x\n"
        "      - OPENCTI_TOKEN=ChangeMe\n      - CONNECTOR_NAME=Good\n"
    )
    assert criteria.linter_config_samples(
        connector({"docker-compose.yml": compose})
    ).passed


@pytest.mark.parametrize(
    "criterion",
    [
        criteria.linter_sdk_settings,
        criteria.linter_settings_tests,
        criteria.linter_config_samples,
    ],
)
def test_a_linter_check_that_returns_nothing_does_not_pass(
    connector, monkeypatch, criterion
):
    # If the check was renamed, ignored in pyproject.toml or suppressed with
    # noqa, run_checks returns no result: that must not read as success.
    monkeypatch.setattr(criteria, "run_checks", lambda *a, **k: [])

    result = criterion(connector())

    assert not result.passed
    assert "returned no result" in result.reason


def test_a_linter_error_on_other_checks_is_ignored(connector, monkeypatch):
    other = CheckResult("VC999", "x", "boom", Severity.ERROR)
    ok = CheckResult("VC305", "x", "fine", Severity.INFO)
    monkeypatch.setattr(criteria, "run_checks", lambda *a, **k: [other, ok])

    assert criteria.linter_sdk_settings(connector()).passed


# --- MS5: dependencies ---------------------------------------------------
#
# The rule is the one `mise run gs` and has_config_schema_deps apply: the schema
# cannot be generated unless connectors-sdk or pydantic-settings is declared.


def test_ms5_passes_with_connectors_sdk_and_pydantic(connector):
    assert criteria.dependencies(connector()).passed


@pytest.mark.parametrize(
    "requirements",
    [
        SDK,
        "pydantic-settings>=2\n",
        "pycti\nconnectors-sdk @ git+https://x\n",
        "# connectors-sdk\n",  # a plain text search, like the grep in mise
    ],
)
def test_ms5_passes_with_either_dependency_the_generator_needs(connector, requirements):
    assert criteria.dependencies(connector({REQ: requirements})).passed


@pytest.mark.parametrize(
    "requirements",
    [
        "pydantic>=2\n",
        "requests\npycti\n",
        "Pydantic_Settings==2.1\n",  # case-sensitive, like grep
        "",
    ],
)
def test_ms5_fails_without_a_dependency_the_generator_needs(connector, requirements):
    result = criteria.dependencies(connector({REQ: requirements}))

    assert not result.passed
    assert "connectors-sdk" in result.reason and "pydantic-settings" in result.reason


def test_ms5_only_reads_the_shallowest_requirements_file(connector):
    ctx = connector({REQ: "requests\n", "tests/deep/er/requirements.txt": SDK})

    assert not criteria.dependencies(ctx).passed


def test_ms5_accepts_pyproject_dependencies(connector):
    pyproject = (
        '[project]\nname = "good"\nversion = "0"\n'
        'dependencies = ["connectors-sdk @ git+https://x"]\n'
    )

    assert criteria.dependencies(
        connector({REQ: None, "pyproject.toml": pyproject})
    ).passed


def test_ms5_fails_when_pyproject_lacks_them(connector):
    pyproject = '[project]\nname = "good"\nversion = "0"\ndependencies = ["pydantic"]\n'

    assert not criteria.dependencies(
        connector({REQ: None, "pyproject.toml": pyproject})
    ).passed


def test_ms5_fails_on_an_unreadable_pyproject(connector):
    assert not criteria.dependencies(
        connector({REQ: None, "pyproject.toml": "[project"})
    ).passed


def test_ms5_fails_without_any_dependency_file(connector):
    assert not criteria.dependencies(connector({REQ: None})).passed


# --- MS6: config files ---------------------------------------------------


def test_ms6_passes_on_normalized_files(connector):
    assert criteria.config_files(connector()).passed


def test_ms6_fails_with_a_yaml_extension_compose(connector, repo):
    ctx = connector({"docker-compose.yaml": "services: {}\n"})

    result = criteria.config_files(ctx)

    assert not result.passed
    assert "docker-compose.yaml" in result.reason


def test_ms6_fails_without_compose(connector):
    result = criteria.config_files(connector({"docker-compose.yml": None}))

    assert not result.passed
    assert "docker-compose.yml" in result.reason


@pytest.mark.parametrize(
    "target",
    ["docker-compose.yml", ".env.sample", "config.yml.sample", "src/config.yml.sample"],
)
def test_ms6_fails_when_a_file_still_has_connector_type(connector, target):
    content = "A=1\nCONNECTOR_TYPE=EXTERNAL_IMPORT\n"
    if target == "docker-compose.yml":
        content = "services:\n  c:\n    environment:\n      - CONNECTOR_TYPE=EXTERNAL_IMPORT\n"

    result = criteria.config_files(connector({target: content}))

    assert not result.passed
    assert "CONNECTOR_TYPE" in result.reason


def test_ms6_accepts_the_yaml_type_key_of_the_template(connector):
    # The template's config.yml.sample keeps `type:` under `connector:`.
    ctx = connector()
    assert "type: 'EXTERNAL_IMPORT'" in (ctx.path / "config.yml.sample").read_text()

    assert criteria.config_files(ctx).passed
