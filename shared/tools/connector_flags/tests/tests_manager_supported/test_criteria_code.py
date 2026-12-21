"""Criteria MS7 to MS12: settings class, id, legacy code, helper, export, tests."""

import connector_flags.flags.manager_supported.criteria as criteria
import pytest
from connector_linter.models import ConnectorType
from ms_support import GOOD_UUID, OTHER_UUID, SETTINGS

SETTINGS_PY = "src/settings.py"


# --- MS7: connector config class -----------------------------------------


def test_ms7_passes_with_a_config_subclass(connector):
    assert criteria.connector_config_class(connector()).passed


def test_ms7_accepts_the_base_through_an_attribute(connector):
    text = SETTINGS.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig)",
        "class GoodConnectorConfig(connectors_sdk.BaseExternalImportConnectorConfig)",
    )

    assert text != SETTINGS
    assert criteria.connector_config_class(connector({SETTINGS_PY: text})).passed


def test_ms7_accepts_a_base_reached_through_a_local_class(connector):
    text = SETTINGS.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig):",
        "class Mid(BaseExternalImportConnectorConfig):\n    pass\n\n\n"
        "class GoodConnectorConfig(Mid):",
    )

    assert text != SETTINGS
    assert criteria.connector_config_class(connector({SETTINGS_PY: text})).passed


def test_ms7_fails_without_a_connector_settings_class(connector):
    text = SETTINGS.replace("class ConnectorSettings(", "class OtherSettings(")

    result = criteria.connector_config_class(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "No ConnectorSettings or ConfigLoader class" in result.reason


def test_ms7_and_ms8_also_read_a_config_loader_class(connector):
    # Connectors that already are manager-supported often name it ConfigLoader.
    text = SETTINGS.replace("class ConnectorSettings(", "class ConfigLoader(")
    ctx = connector({SETTINGS_PY: text})

    assert criteria.connector_config_class(ctx).passed
    assert criteria.connector_id(ctx).passed


def test_ms7_fails_without_a_connector_field(connector):
    text = SETTINGS.replace(
        "    connector: GoodConnectorConfig = Field(default_factory=GoodConnectorConfig)\n",
        "",
    )

    result = criteria.connector_config_class(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "connector" in result.reason


def test_ms7_fails_when_the_type_does_not_inherit_a_sdk_base(connector):
    text = SETTINGS.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig)",
        "class GoodConnectorConfig(BaseConfigModel)",
    )

    result = criteria.connector_config_class(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "BaseExternalImportConnectorConfig" in result.reason


def test_ms7_fails_with_the_base_of_another_connector_type(connector):
    text = SETTINGS.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig)",
        "class GoodConnectorConfig(BaseStreamConnectorConfig)",
    )

    result = criteria.connector_config_class(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "BaseExternalImportConnectorConfig" in result.reason


def test_ms7_fails_when_the_field_uses_the_sdk_class_itself(connector):
    text = SETTINGS.replace(
        "connector: GoodConnectorConfig =",
        "connector: BaseExternalImportConnectorConfig =",
    )

    assert not criteria.connector_config_class(connector({SETTINGS_PY: text})).passed


# --- MS8: connector id ---------------------------------------------------


def test_ms8_passes_with_a_uuid4_default(connector):
    assert criteria.connector_id(connector()).passed


def test_ms8_accepts_a_plain_assignment_default(connector):
    text = SETTINGS.replace(
        'id: str = Field(\n        description="A UUID v4 to identify the connector in OpenCTI.",\n'
        f'        default="{GOOD_UUID}",\n    )',
        f'id: str = "{GOOD_UUID}"',
    )
    assert text != SETTINGS

    assert criteria.connector_id(connector({SETTINGS_PY: text})).passed


def test_ms8_accepts_an_id_declared_on_a_local_parent(connector):
    text = SETTINGS.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig):\n    id: str = Field(",
        "class Parent(BaseExternalImportConnectorConfig):\n    id: str = Field(",
    ).replace(
        "class GoodConfig(BaseConfigModel)",
        "class GoodConnectorConfig(Parent):\n    pass\n\n\nclass GoodConfig(BaseConfigModel)",
    )

    assert "class Parent(" in text
    assert criteria.connector_id(connector({SETTINGS_PY: text})).passed


@pytest.mark.parametrize(
    ("default", "reason"),
    [
        ('"ChangeMe"', "not a valid UUID"),
        ('"template-connector-uuid"', "not a valid UUID"),
        ('"c232b7b4-5a2e-11ef-8f8e-0242ac120002"', "version 1"),
        ("make_id()", "not a string literal"),
        ("None", "not a string literal"),
    ],
)
def test_ms8_fails_on_an_id_that_is_not_a_static_uuid4(connector, default, reason):
    text = SETTINGS.replace(f'default="{GOOD_UUID}"', f"default={default}")

    result = criteria.connector_id(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert reason in result.reason


def test_ms8_fails_without_an_id_default(connector):
    text = SETTINGS.replace(
        f'        default="{GOOD_UUID}",\n', ""
    )  # Field() with no default

    result = criteria.connector_id(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "no default" in result.reason


def test_ms8_fails_without_an_id_field(connector):
    text = SETTINGS.replace(
        'id: str = Field(\n        description="A UUID v4 to identify the connector in OpenCTI.",\n'
        f'        default="{GOOD_UUID}",\n    )\n',
        "",
    )

    result = criteria.connector_id(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "does not set" in result.reason


def test_ms8_does_not_look_at_other_connectors_or_the_repository(connector, repo):
    # Uniqueness is MS13. MS8 only asks for a valid UUIDv4 default.
    ctx = connector()
    repo.add("external-import/other/src/settings.py", f'ID = "{GOOD_UUID}"\n')
    (repo.root / ".git").rmdir()

    assert criteria.connector_id(ctx).passed


# --- MS13: the connector id is not shared with another connector ---------


def test_ms13_passes_when_the_uuid_is_unique(connector):
    assert criteria.connector_id_unique(connector()).passed


def test_ms13_fails_when_another_connector_uses_the_uuid(connector, repo):
    ctx = connector()
    repo.add("external-import/other/src/settings.py", f'ID = "{GOOD_UUID}"\n')

    result = criteria.connector_id_unique(ctx)

    assert not result.passed
    assert "external-import/other/src/settings.py" in result.reason


def test_ms13_ignores_the_uuid_in_the_tests_of_another_connector(connector, repo):
    # The shodan case: another connector reuses the id as sample data in a fixture.
    ctx = connector()
    repo.add("external-import/other/tests/test_settings.py", f'ID = "{GOOD_UUID}"\n')
    repo.add("external-import/other/tests/tests_connector/test_s.py", GOOD_UUID)

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_still_fails_when_a_test_dir_is_not_the_only_place(connector, repo):
    ctx = connector()
    repo.add("external-import/other/tests/test_settings.py", f'ID = "{GOOD_UUID}"\n')
    repo.add("external-import/other/src/settings.py", f'ID = "{GOOD_UUID}"\n')

    result = criteria.connector_id_unique(ctx)

    assert not result.passed
    assert "external-import/other/src/settings.py" in result.reason
    assert "tests/" not in result.reason


def test_ms13_matches_the_uuid_whatever_its_case(connector, repo):
    ctx = connector()
    repo.add("stream/other/src/s.py", f'ID = "{GOOD_UUID.upper()}"\n')

    assert not criteria.connector_id_unique(ctx).passed


@pytest.mark.parametrize(
    "path",
    [
        "tests/tests_connector/test_settings.py",
        "tests/conftest.py",
        "src/helpers.py",
        "tests_extra/ids.py",
    ],
)
def test_ms13_ignores_the_uuid_inside_the_connector_itself(connector, path):
    # Only a duplicate between connectors is a problem: the connector may repeat
    # its own id, in its tests (the migration procedure asks for one) or elsewhere.
    ctx = connector({path: f'ID = "{GOOD_UUID}"\n'})

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_ignores_the_uuid_in_non_python_files(connector, repo):
    ctx = connector()
    repo.add("external-import/other/README.md", GOOD_UUID)

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_ignores_virtualenvs_when_scanning(connector, repo):
    ctx = connector()
    repo.add("external-import/other/.venv/lib/x.py", f'X = "{GOOD_UUID}"\n')

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_ignores_other_uuids(connector, repo):
    ctx = connector()
    repo.add("external-import/other/src/settings.py", f'ID = "{OTHER_UUID}"\n')

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_has_nothing_to_check_without_a_uuid_default(connector, repo):
    # A missing or non-UUID default is MS8's business, not a duplicate.
    ctx = connector(
        {SETTINGS_PY: SETTINGS.replace(f'default="{GOOD_UUID}"', 'default="ChangeMe"')}
    )
    repo.add("external-import/other/src/s.py", 'ID = "ChangeMe"\n')

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_fails_when_the_repository_root_cannot_be_found(connector, repo):
    ctx = connector()
    (repo.root / ".git").rmdir()

    result = criteria.connector_id_unique(ctx)

    assert not result.passed
    assert "repository root" in result.reason


def test_ms13_accepts_a_jj_only_repository(connector, repo):
    ctx = connector()
    (repo.root / ".git").rmdir()
    (repo.root / ".jj").mkdir()

    assert criteria.connector_id_unique(ctx).passed


def test_ms13_reads_a_config_loader_class_too(connector, repo):
    text = SETTINGS.replace("class ConnectorSettings(", "class ConfigLoader(")
    ctx = connector({SETTINGS_PY: text})
    repo.add("external-import/other/src/s.py", f'ID = "{GOOD_UUID}"\n')

    assert not criteria.connector_id_unique(ctx).passed


# --- MS14: connector.scope has a list default in the schema ---------------
#
# The metadata tests require a list default for CONNECTOR_SCOPE, non-empty for
# every type except external-import and stream. The SDK declares `scope` with no
# default, so the connector's config class must override it.

SCOPE_LINE = (
    '    scope: ListFromString = Field(description="Scope.", default=["good"])\n'
)


def test_ms14_passes_with_a_list_default(connector):
    assert criteria.connector_scope_default(connector()).passed


def test_ms14_accepts_a_plain_assignment_default(connector):
    text = SETTINGS.replace(SCOPE_LINE, '    scope: ListFromString = ["a", "b"]\n')
    assert text != SETTINGS

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


def test_ms14_accepts_a_scope_declared_on_a_local_parent(connector):
    without = SETTINGS.replace(SCOPE_LINE, "")
    text = without.replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig):",
        "class Parent(BaseExternalImportConnectorConfig):\n"
        + SCOPE_LINE
        + "\n\nclass GoodConnectorConfig(Parent):",
    )
    assert "class Parent(" in text and text.count(SCOPE_LINE) == 1

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


def test_ms14_reads_a_config_loader_class_too(connector):
    text = SETTINGS.replace("class ConnectorSettings(", "class ConfigLoader(")

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


def test_ms14_accepts_an_empty_list_for_external_import_and_stream(connector):
    text = SETTINGS.replace('default=["good"]', "default=[]")
    ctx = connector({SETTINGS_PY: text})

    for kind in (ConnectorType.EXTERNAL_IMPORT, ConnectorType.STREAM):
        ctx.connector_type = kind
        assert criteria.connector_scope_default(ctx).passed


@pytest.mark.parametrize(
    "kind",
    [
        ConnectorType.INTERNAL_ENRICHMENT,
        ConnectorType.INTERNAL_EXPORT_FILE,
        ConnectorType.INTERNAL_IMPORT_FILE,
    ],
)
def test_ms14_needs_a_non_empty_list_for_the_other_types(connector, kind):
    text = SETTINGS.replace('default=["good"]', "default=[]")
    ctx = connector({SETTINGS_PY: text})
    ctx.connector_type = kind

    result = criteria.connector_scope_default(ctx)

    assert not result.passed
    assert "empty" in result.reason

    ctx2 = connector()
    ctx2.connector_type = kind
    assert criteria.connector_scope_default(ctx2).passed


def test_ms14_fails_when_scope_is_not_overridden(connector):
    # The SDK field has no default: the schema would have none either.
    result = criteria.connector_scope_default(
        connector({SETTINGS_PY: SETTINGS.replace(SCOPE_LINE, "")})
    )

    assert not result.passed
    assert "does not override `scope`" in result.reason


def test_ms14_fails_without_a_default(connector):
    text = SETTINGS.replace(
        SCOPE_LINE, '    scope: ListFromString = Field(description="Scope.")\n'
    )

    result = criteria.connector_scope_default(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "no default" in result.reason


def test_ms14_fails_when_the_default_is_none(connector):
    text = SETTINGS.replace('default=["good"]', "default=None")

    result = criteria.connector_scope_default(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "None" in result.reason


def test_ms14_fails_on_a_default_factory(connector):
    # pydantic leaves a default_factory out of the JSON schema.
    text = SETTINGS.replace('default=["good"]', 'default_factory=lambda: ["good"]')

    result = criteria.connector_scope_default(connector({SETTINGS_PY: text}))

    assert not result.passed
    assert "default_factory" in result.reason


@pytest.mark.parametrize(
    "default", ['"a, b"', "SCOPE", "build_scope()", "[x for x in 'a']"]
)
def test_ms14_does_not_guess_when_the_default_cannot_be_read_statically(
    connector, default
):
    # Calibrated on connectors that already generate a schema with a list default
    # from a constant or a call: only a proven gap blocks.
    text = SETTINGS.replace('default=["good"]', f"default={default}")

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


def test_ms14_has_nothing_to_judge_without_a_settings_class(connector):
    # MS2, MS7 and MS11 report a missing or unusual settings class.
    text = SETTINGS.replace("class ConnectorSettings(", "class OtherSettings(")

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


def test_ms14_has_nothing_to_judge_on_a_custom_pydantic_base(connector):
    # `scope` is not declared, but the base is not an SDK one: it may provide it.
    text = SETTINGS.replace(SCOPE_LINE, "").replace(
        "class GoodConnectorConfig(BaseExternalImportConnectorConfig)",
        "class GoodConnectorConfig(CompanyBaseConfig)",
    )

    assert criteria.connector_scope_default(connector({SETTINGS_PY: text})).passed


# --- MS9: no legacy configuration ----------------------------------------


def test_ms9_passes_without_legacy_code(connector):
    assert criteria.legacy_config_removed(connector()).passed


@pytest.mark.parametrize(
    "code",
    [
        "from pycti import get_config_variable\n",
        "x = get_config_variable('A', ['a', 'b'], {})\n",
        "import pycti\nx = pycti.get_config_variable('A')\n",
    ],
)
def test_ms9_fails_on_get_config_variable(connector, code):
    result = criteria.legacy_config_removed(connector({"src/legacy.py": code}))

    assert not result.passed
    assert "get_config_variable" in result.reason
    assert "src/legacy.py" in result.reason


def test_ms9_ignores_a_comment_or_string_mention(connector):
    code = '# was get_config_variable\nDOC = "get_config_variable"\n'

    assert criteria.legacy_config_removed(connector({"src/doc.py": code})).passed


@pytest.mark.parametrize(
    "code",
    [
        "import yaml\nCFG = yaml.load(open('config.yml'), Loader=yaml.FullLoader)\n",
        "import yaml\nCFG = yaml.safe_load(open('../config.yaml'))\n",
        "import yaml as y\nCFG = y.safe_load(open('config.yml'))\n",
    ],
)
def test_ms9_fails_on_yaml_loading_of_config_yml(connector, code):
    result = criteria.legacy_config_removed(connector({"src/legacy.py": code}))

    assert not result.passed
    assert "config.yml" in result.reason


def test_ms9_allows_yaml_that_does_not_touch_config_yml(connector):
    code = "import yaml\nDATA = yaml.safe_load(open('rules.yml'))\n"

    assert criteria.legacy_config_removed(connector({"src/rules.py": code})).passed


def test_ms9_fails_closed_on_a_file_it_cannot_parse(connector):
    result = criteria.legacy_config_removed(connector({"src/broken.py": "def (:\n"}))

    assert not result.passed
    assert "src/broken.py" in result.reason


# --- MS10: helper built from the settings --------------------------------


def test_ms10_passes_with_to_helper_config(connector):
    assert criteria.helper_from_settings(connector()).passed


def test_ms10_accepts_a_variable_assigned_from_to_helper_config(connector):
    main = (
        "from pycti import OpenCTIConnectorHelper\n"
        "from settings import ConnectorSettings\n\n"
        "def build():\n"
        "    cfg = ConnectorSettings().to_helper_config()\n"
        "    return OpenCTIConnectorHelper(config=cfg)\n"
    )

    assert criteria.helper_from_settings(connector({"src/main.py": main})).passed


@pytest.mark.parametrize(
    "call",
    [
        "OpenCTIConnectorHelper(config)",
        "OpenCTIConnectorHelper(config=config)",
        "OpenCTIConnectorHelper(config=self.config.model_dump())",
        "OpenCTIConnectorHelper()",
    ],
)
def test_ms10_fails_when_the_helper_does_not_use_to_helper_config(connector, call):
    main = f"from pycti import OpenCTIConnectorHelper\nh = {call}\n"

    result = criteria.helper_from_settings(connector({"src/main.py": main}))

    assert not result.passed
    assert "to_helper_config" in result.reason


def test_ms10_fails_when_one_of_several_helpers_is_wrong(connector):
    main = (
        "from pycti import OpenCTIConnectorHelper\n"
        "a = OpenCTIConnectorHelper(config=s.to_helper_config())\n"
        "b = OpenCTIConnectorHelper(config)\n"
    )

    assert not criteria.helper_from_settings(connector({"src/main.py": main})).passed


def test_ms10_fails_without_any_helper_call(connector):
    result = criteria.helper_from_settings(connector({"src/main.py": "x = 1\n"}))

    assert not result.passed
    assert "No OpenCTIConnectorHelper" in result.reason


def test_ms10_accepts_the_helper_called_through_a_module(connector):
    main = (
        "import pycti\n"
        "h = pycti.OpenCTIConnectorHelper(config=s.to_helper_config())\n"
    )

    assert criteria.helper_from_settings(connector({"src/main.py": main})).passed


# --- MS11: ConnectorSettings export --------------------------------------


def test_ms11_passes_with_an_init_export(connector):
    assert criteria.settings_exported(connector()).passed


def test_ms11_passes_with_a_main_import(connector):
    ctx = connector({"src/__init__.py": ""})

    assert criteria.settings_exported(ctx).passed  # src/main.py imports it


def test_ms11_passes_when_main_defines_the_class(connector):
    ctx = connector(
        {"src/__init__.py": "", "src/main.py": "class ConnectorSettings:\n    pass\n"}
    )

    assert criteria.settings_exported(ctx).passed


def test_ms11_passes_with_an_aliased_import(connector):
    init = "from settings import Other as ConnectorSettings\n"

    assert criteria.settings_exported(connector({"src/__init__.py": init})).passed


def test_ms11_fails_when_neither_file_exposes_it(connector):
    ctx = connector({"src/__init__.py": "", "src/main.py": "x = 1\n"})

    result = criteria.settings_exported(ctx)

    assert not result.passed
    assert "src/__init__.py" in result.reason
    assert "ConfigLoader" in result.reason


@pytest.mark.parametrize("where", ["src/__init__.py", "src/main.py"])
def test_ms11_accepts_a_config_loader_export(connector, where):
    # The schema generator tries ConfigLoader first, then ConnectorSettings: a
    # connector exporting only ConfigLoader generates its schema just the same.
    other = "src/main.py" if where == "src/__init__.py" else "src/__init__.py"
    ctx = connector({where: "from config import ConfigLoader\n", other: "x = 1\n"})

    assert criteria.settings_exported(ctx).passed


def test_ms11_accepts_both_names_exported(connector):
    init = "from config import ConfigLoader\n" + SETTINGS_IMPORT

    assert criteria.settings_exported(connector({"src/__init__.py": init})).passed


SETTINGS_IMPORT = "from settings import ConnectorSettings\n"


# --- MS12: tests ---------------------------------------------------------

SETTINGS_TESTS = "tests/tests_connector/test_settings.py"
MAIN_TESTS = "tests/test_main.py"


def test_ms12_passes_with_the_expected_tests(connector):
    assert criteria.tests_present(connector()).passed


@pytest.mark.parametrize(
    "path",
    ["tests/test-requirements.txt", "tests/conftest.py", SETTINGS_TESTS, MAIN_TESTS],
)
def test_ms12_fails_when_a_file_is_missing(connector, path):
    result = criteria.tests_present(connector({path: None}))

    assert not result.passed
    assert path in result.reason


@pytest.mark.parametrize(
    "name",
    [
        "test_settings_should_accept_valid_input",
        "test_settings_should_apply_defaults",
        "test_settings_should_default_connector_id",
        "test_settings_should_raise_when_invalid_input",
    ],
)
def test_ms12_fails_when_a_settings_test_is_missing(connector, repo, name):
    ctx = connector()
    path = ctx.path / SETTINGS_TESTS
    path.write_text(path.read_text().replace(f"def {name}", "def renamed"))

    result = criteria.tests_present(repo.ctx())

    assert not result.passed
    assert name in result.reason


@pytest.mark.parametrize(
    "name",
    [
        "test_connector_settings_is_instantiated",
        "test_opencti_connector_helper_is_instantiated",
        "test_connector_is_instantiated",
    ],
)
def test_ms12_fails_when_a_main_test_is_missing(connector, repo, name):
    ctx = connector()
    path = ctx.path / MAIN_TESTS
    path.write_text(path.read_text().replace(f"def {name}", "def renamed"))

    result = criteria.tests_present(repo.ctx())

    assert not result.passed
    assert name in result.reason


def test_ms12_finds_tests_written_as_methods(connector):
    body = "class TestMain:\n" + "".join(
        f"    def {n}(self):\n        pass\n"
        for n in (
            "test_connector_settings_is_instantiated",
            "test_opencti_connector_helper_is_instantiated",
            "test_connector_is_instantiated",
        )
    )

    assert criteria.tests_present(connector({MAIN_TESTS: body})).passed


def test_ms12_does_not_count_a_commented_out_test(connector):
    body = "# def test_connector_is_instantiated(): pass\n" + "".join(
        f"def {n}():\n    pass\n"
        for n in (
            "test_connector_settings_is_instantiated",
            "test_opencti_connector_helper_is_instantiated",
        )
    )

    result = criteria.tests_present(connector({MAIN_TESTS: body}))

    assert not result.passed
    assert "test_connector_is_instantiated" in result.reason


def test_ms12_fails_on_a_test_file_that_does_not_parse(connector):
    result = criteria.tests_present(connector({MAIN_TESTS: "def (:\n"}))

    assert not result.passed
