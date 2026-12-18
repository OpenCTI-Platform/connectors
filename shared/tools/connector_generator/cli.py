"""Single entry point to create and maintain a connector (prototype).

Run it through mise, from anywhere in the repository::

    mise run connector new <type> <slug>   # scaffold, then check and generate the schema
    mise run connector check <dir>         # manifest / pyproject / declaration agree
    mise run connector generate <dir>      # write Dockerfile, compose, config sample
    mise run connector schema <dir>        # config schema and doc (the `gs` task)
    mise run connector test <dir>          # the connector tests (run_test.sh)

Running a connector is not a development command: it is `python -m connectors_sdk`.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import copier

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parents[2]
TEMPLATES_DIR = TOOL_DIR / "templates"
PYTHON_VERSION = "3.12"
CONNECTOR_TYPES = ("internal-enrichment", "external-import")


def fail(message: str) -> int:
    sys.stderr.write(f"error: {message}\n")
    return 1


def step(message: str) -> None:
    sys.stdout.write(f"\n==> {message}\n")
    sys.stdout.flush()


# --------------------------------------------------------------------------
# Scaffolding
# --------------------------------------------------------------------------
def format_code(target: Path) -> int:
    """Format the generated code with the versions CI uses (ci-requirements.txt)."""
    pins = {}
    for line in (REPO_ROOT / "ci-requirements.txt").read_text().splitlines():
        match = re.match(r"^(isort|black)\s*==\s*(\S+)$", line)
        if match:
            pins[match.group(1)] = f"{match.group(1)}=={match.group(2)}"
    for command in (
        ["isort", "--profile", "black", "--line-length", "88", "--quiet"],
        ["black", "--quiet"],
    ):
        status = subprocess.run(
            ["uvx", pins[command[0]], *command[1:], str(target)], check=False
        ).returncode
        if status != 0:
            return fail(f"{command[0]} failed")
    return 0


def scaffold(args: argparse.Namespace) -> int:
    target = REPO_ROOT / args.type / args.slug
    if target.exists():
        return fail(f"{target.relative_to(REPO_ROOT)} already exists")

    # What is not given falls back to the default of the template's copier.yml
    data = {
        "connector_type": args.type,
        "slug": args.slug,
        "connector_id": str(uuid.uuid4()),
    }
    for name in ("title", "short_description", "scope"):
        if getattr(args, name):
            data[name] = getattr(args, name)

    step(f"Create {target.relative_to(REPO_ROOT)}")
    try:
        # The common template asks the questions and computes the values; the
        # template of the type has no question and renders with these answers.
        common = copier.run_copy(
            str(TEMPLATES_DIR / "common"),
            target,
            data=data,
            defaults=True,
            quiet=True,
        )
        answers = {
            name: value
            for name, value in common.answers.combined.items()
            if not name.startswith("_") and not callable(value)
        }
        copier.run_copy(
            str(TEMPLATES_DIR / args.type),
            target,
            data=answers,
            defaults=True,
            overwrite=True,
            quiet=True,
        )
    except ValueError as err:
        shutil.rmtree(target, ignore_errors=True)
        return fail(str(err))
    if format_code(target) != 0:
        return 1

    relative = target.relative_to(REPO_ROOT)
    for command in (check_command, schema_command):
        status = command(argparse.Namespace(connector_dir=relative))
        if status != 0:
            return status

    sys.stdout.write(
        f"\nDone. Next, in {relative}:\n"
        "  - __metadata__/connector_manifest.json: description, use cases, license,"
        " contact, logo.png\n"
        "  - src/connector/settings.py: the settings of the source\n"
        "  - src/connector/processor.py: collect() and transform()\n"
        f"  - mise run connector test {relative}\n"
    )
    return 0


# --------------------------------------------------------------------------
# Checks, generation, schema, tests
# --------------------------------------------------------------------------
def resolve_connector(path: Path) -> Path | None:
    connector_dir = (path if path.is_absolute() else Path.cwd() / path).resolve()
    if (connector_dir / "pyproject.toml").is_file():
        return connector_dir
    repo_relative = (REPO_ROOT / path).resolve()
    if (repo_relative / "pyproject.toml").is_file():
        return repo_relative
    return None


def clean_build_artifacts(connector_dir: Path) -> None:
    """Remove what pip and Python leave in the connector directory."""
    shutil.rmtree(connector_dir / "build", ignore_errors=True)
    for pattern in ("src/*.egg-info", "**/__pycache__", ".pytest_cache"):
        for path in connector_dir.glob(pattern):
            shutil.rmtree(path, ignore_errors=True)


def clean_test_artifacts() -> None:
    """Remove the (git-ignored) files run_test.sh leaves at the repository root.

    Its coverage data accumulates across runs: the sources of a connector that
    no longer exists make the next run fail.
    """
    for name in (
        ".coverage",
        "coverage.xml",
        "test_outputs",
        ".pytest_cache",
        ".temp_venv",
    ):
        path = REPO_ROOT / name
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)


def introspect(connector_dir: Path) -> dict | None:
    """Describe the connector (settings, docker packages, mismatches).

    Runs introspect.py in a throwaway venv that has the connector installed,
    against this checkout's connectors-sdk, so SDK changes that are not merged
    yet are used.
    """
    with tempfile.TemporaryDirectory() as temp:
        venv = Path(temp) / "venv"
        python = venv / "bin" / "python"
        overrides = Path(temp) / "overrides.txt"
        model_file = Path(temp) / "model.json"
        overrides.write_text(f"connectors-sdk @ {REPO_ROOT / 'connectors-sdk'}\n")
        try:
            subprocess.run(
                ["uv", "venv", "--quiet", "--python", PYTHON_VERSION, str(venv)],
                check=True,
            )
            subprocess.run(
                [
                    "uv", "pip", "install", "--quiet", "--python", str(python),
                    "--overrides", str(overrides),
                    str(connector_dir), str(REPO_ROOT / "connectors-sdk"),
                ],
                check=True,
            )  # fmt: skip
        except subprocess.CalledProcessError:
            fail("cannot install the connector, see the output above")
            return None
        finally:
            clean_build_artifacts(connector_dir)
        command = [
            str(python),
            str(TOOL_DIR / "introspect.py"),
            str(connector_dir),
            "--model",
            str(model_file),
        ]
        if subprocess.run(command, check=False).returncode != 0:
            fail("cannot read the connector, see the output above")
            return None
        return json.loads(model_file.read_text())


def report_problems(model: dict) -> int:
    for problem in model["problems"]:
        sys.stdout.write(f"MANIFEST: {problem}\n")
    sys.stdout.write(f"{len(model['problems'])} manifest inconsistency(ies)\n")
    return 1 if model["problems"] else 0


def check_command(args: argparse.Namespace) -> int:
    connector_dir = resolve_connector(args.connector_dir)
    if connector_dir is None:
        return fail(f"{args.connector_dir} has no pyproject.toml")
    step(f"Check {connector_dir.name}")
    model = introspect(connector_dir)
    return 1 if model is None else report_problems(model)


def generate_command(args: argparse.Namespace) -> int:
    connector_dir = resolve_connector(args.connector_dir)
    if connector_dir is None:
        return fail(f"{args.connector_dir} has no pyproject.toml")
    step(f"Generate the deployment files of {connector_dir.name} in {args.out}")
    model = introspect(connector_dir)
    if model is None:
        return 1
    copier.run_copy(
        str(TEMPLATES_DIR / "deployment"),
        args.out.resolve(),
        data=model,
        defaults=True,
        overwrite=True,
        quiet=True,
    )
    sys.stdout.write(f"generated 4 files in {args.out}\n")
    return report_problems(model)


def schema_command(args: argparse.Namespace) -> int:
    connector_dir = resolve_connector(args.connector_dir)
    if connector_dir is None:
        return fail(f"{args.connector_dir} has no pyproject.toml")
    step(f"Generate the config schema and doc of {connector_dir.name}")
    # `gs` traces every command: show its output only when it fails
    result = subprocess.run(
        ["mise", "run", "gs", str(connector_dir)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    clean_build_artifacts(connector_dir)
    if result.returncode != 0:
        sys.stderr.write(result.stdout + result.stderr)
    return result.returncode


def test_command(args: argparse.Namespace) -> int:
    connector_dir = resolve_connector(args.connector_dir)
    if connector_dir is None:
        return fail(f"{args.connector_dir} has no pyproject.toml")
    step(f"Run the tests of {connector_dir.name}")
    requirements = connector_dir.relative_to(REPO_ROOT) / "tests/test-requirements.txt"
    # run_test.sh skips a connector without changes since the merge base; force it
    env = {**os.environ, "CIRCLE_BRANCH": "master"}
    clean_test_artifacts()
    result = subprocess.run(
        ["bash", "run_test.sh", f"./{requirements}"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    clean_build_artifacts(connector_dir)
    clean_test_artifacts()
    # run_test.sh is verbose (it prints the SDK diff): keep the test lines
    output = (result.stdout + result.stderr).splitlines()
    if result.returncode == 0:
        shown = [
            line
            for line in output
            if re.search(r"^(PASSED|FAILED)| passed| failed", line)
        ]
    else:
        shown = output[-40:]
    sys.stdout.write("\n".join(shown) + "\n")
    return result.returncode


# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mise run connector", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    new = commands.add_parser(
        "new", help="scaffold a connector, check it, generate its schema"
    )
    new.add_argument("type", choices=CONNECTOR_TYPES)
    new.add_argument("slug", help="lowercase words joined by '-', e.g. my-source")
    new.add_argument("--title", help="display name (default: the slug, capitalized)")
    new.add_argument(
        "--description",
        dest="short_description",
        help="short description, 250 characters at most",
    )
    new.add_argument("--scope", help="comma-separated entity types")
    new.set_defaults(handler=scaffold)

    check = commands.add_parser(
        "check", help="manifest, pyproject and declaration agree"
    )
    check.add_argument("connector_dir", type=Path)
    check.set_defaults(handler=check_command)

    generate = commands.add_parser(
        "generate", help="write the Dockerfile, compose and config sample"
    )
    generate.add_argument("connector_dir", type=Path)
    generate.add_argument("--out", type=Path, required=True)
    generate.set_defaults(handler=generate_command)

    schema = commands.add_parser("schema", help="config schema and doc")
    schema.add_argument("connector_dir", type=Path)
    schema.set_defaults(handler=schema_command)

    tests = commands.add_parser("test", help="run the connector tests")
    tests.add_argument("connector_dir", type=Path)
    tests.set_defaults(handler=test_command)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
