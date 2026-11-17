"""Tests for the command line interface."""

import json

from click.testing import CliRunner
from connector_flags.__main__ import cli
from support import MANIFEST_RELATIVE_PATH, manifest_text

KEY = "fake_flag"


def _run(*args: str):
    return CliRunner().invoke(cli, list(args))


def _manifest(connector):
    return connector / MANIFEST_RELATIVE_PATH


# A flag registered by the tests (``fake_flag`` fixture) shows up everywhere
# below without any change to the CLI: that is the modularity contract.


def test_list_shows_a_flag_registered_by_a_test(fake_flag):
    result = _run("list")

    assert result.exit_code == 0
    assert KEY in result.output
    assert "F1" in result.output and "marker absent" in result.output


def test_check_reports_activatable_and_never_writes(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    before = _manifest(connector).read_bytes()

    result = _run("check", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "activatable" in result.output
    assert _manifest(connector).read_bytes() == before


def test_check_exits_zero_even_when_blocked(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    (connector / "BLOCK").write_text("")

    result = _run("check", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "blocked" in result.output
    assert "BLOCK file present" in result.output


def test_check_exits_zero_on_a_path_that_is_not_a_connector(fake_flag, tmp_path):
    odd = tmp_path / "odd"
    odd.mkdir()

    result = _run("check", str(odd), "--flag", KEY)

    assert result.exit_code == 0
    assert "error" in result.output


def test_check_json_format(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    result = _run("check", str(connector), "--flag", KEY, "--format", "json")

    (entry,) = json.loads(result.output)
    assert entry["flag"] == KEY
    assert entry["status"] == "activatable"
    assert entry["criteria"] == [
        {
            "id": "F1",
            "name": "marker absent",
            "passed": True,
            "reason": "",
            "hint": None,
            "blocking": True,
        }
    ]


def test_check_only_activatable_filters_the_others(fake_flag, make_connector):
    ok = make_connector(manifest_text(KEY), name="ok")
    blocked = make_connector(manifest_text(KEY), name="blocked")
    (blocked / "BLOCK").write_text("")

    result = _run(
        "check",
        str(ok),
        str(blocked),
        "--flag",
        KEY,
        "--only-activatable",
        "--format",
        "json",
    )

    assert [e["connector"] for e in json.loads(result.output)] == [str(ok)]


def test_check_unknown_flag_is_a_usage_error(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    result = _run("check", str(connector), "--flag", "nope")

    assert result.exit_code == 2
    assert "nope" in result.output


def test_check_without_flag_option_covers_every_registered_flag(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY))

    result = _run("check", str(connector), "--format", "json")

    assert KEY in {e["flag"] for e in json.loads(result.output)}


def test_apply_activates_and_runs_post_activate(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    result = _run("apply", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert b'"fake_flag": true' in _manifest(connector).read_bytes()
    assert fake_flag.calls == [connector.resolve()]


def test_apply_no_post_activate_skips_the_hook(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    result = _run("apply", str(connector), "--flag", KEY, "--no-post-activate")

    assert result.exit_code == 0
    assert fake_flag.calls == []


def test_apply_explicit_flag_that_is_blocked_exits_one(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    (connector / "BLOCK").write_text("")
    before = _manifest(connector).read_bytes()

    result = _run("apply", str(connector), "--flag", KEY)

    assert result.exit_code == 1
    assert _manifest(connector).read_bytes() == before


def test_apply_explicit_flag_rolled_back_exits_one(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    before = _manifest(connector).read_bytes()
    fake_flag.post_result = False

    result = _run("apply", str(connector), "--flag", KEY)

    assert result.exit_code == 1
    assert _manifest(connector).read_bytes() == before
    assert "rolled back" in result.output


def test_apply_explicit_flag_already_active_exits_zero(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY, "true"))

    result = _run("apply", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "already active" in result.output


def test_apply_without_flag_option_exits_zero_when_nothing_is_activatable(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY))
    (connector / "BLOCK").write_text("")

    result = _run("apply", str(connector))

    assert result.exit_code == 0


# --- already-active flags ---------------------------------------------------


def test_check_reports_a_regression_on_an_active_flag_and_never_writes(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY, "true"))
    (connector / "BLOCK").write_text("")
    before = _manifest(connector).read_bytes()

    result = _run("check", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "regressed" in result.output
    assert "BLOCK file present" in result.output
    assert _manifest(connector).read_bytes() == before


def test_check_reports_an_active_flag_that_still_holds_as_active(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY, "true"))

    result = _run("check", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "already active" in result.output


def test_check_only_regressed_keeps_the_regressions(fake_flag, make_connector):
    ok = make_connector(manifest_text(KEY, "true"), name="ok")
    broken = make_connector(manifest_text(KEY, "true"), name="broken")
    (broken / "BLOCK").write_text("")
    ready = make_connector(manifest_text(KEY), name="ready")

    result = _run(
        "check",
        str(ok),
        str(broken),
        str(ready),
        "--flag",
        KEY,
        "--only-regressed",
        "--format",
        "json",
    )

    assert [e["connector"] for e in json.loads(result.output)] == [str(broken)]


def test_check_both_only_options_are_a_union(fake_flag, make_connector):
    ok = make_connector(manifest_text(KEY, "true"), name="ok")
    broken = make_connector(manifest_text(KEY, "true"), name="broken")
    (broken / "BLOCK").write_text("")
    ready = make_connector(manifest_text(KEY), name="ready")

    result = _run(
        "check",
        str(ok),
        str(broken),
        str(ready),
        "--flag",
        KEY,
        "--only-activatable",
        "--only-regressed",
        "--format",
        "json",
    )

    assert sorted(e["connector"] for e in json.loads(result.output)) == sorted(
        [str(broken), str(ready)]
    )


def test_check_schema_generation_only_option(schema_flag, make_connector):
    connector = make_connector(manifest_text("schema_flag", "true"))
    (connector / "X").write_text("")  # not a schema-generation criterion

    full = _run("check", str(connector), "--flag", "schema_flag")
    subset = _run(
        "check", str(connector), "--flag", "schema_flag", "--schema-generation-only"
    )

    assert "regressed" in full.output
    assert "already active" in subset.output


def test_apply_on_a_regressed_flag_changes_nothing_and_exits_zero(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY, "true"))
    (connector / "BLOCK").write_text("")
    before = _manifest(connector).read_bytes()

    result = _run("apply", str(connector), "--flag", KEY)

    assert result.exit_code == 0
    assert "already active" in result.output
    assert _manifest(connector).read_bytes() == before
    assert fake_flag.calls == []
