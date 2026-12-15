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
import colorsys
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parents[2]
SKELETON_DIR = TOOL_DIR / "skeleton"
PYTHON_VERSION = "3.12"

# Per connector type: manifest values, default scope and skeleton directory
CONNECTOR_TYPES = {
    "internal-enrichment": {
        "container_type": "INTERNAL_ENRICHMENT",
        "scope": ["IPv4-Addr"],
        "use_cases": ["Infrastructure & Attack Surface Visibility"],
        "solution_categories": ["Enrichment & Reputation"],
        "playbook_supported": True,
    },
    "external-import": {
        "container_type": "EXTERNAL_IMPORT",
        "scope": ["Report"],
        "use_cases": ["Vulnerability & Exploit Awareness"],
        "solution_categories": ["Threat Intelligence Feed"],
        "playbook_supported": False,
    },
}
RESERVED_SECTIONS = {"opencti", "connector"}
SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")


def fail(message: str) -> int:
    sys.stderr.write(f"error: {message}\n")
    return 1


def step(message: str) -> None:
    sys.stdout.write(f"\n==> {message}\n")
    sys.stdout.flush()


# --------------------------------------------------------------------------
# Scaffolding
# --------------------------------------------------------------------------
def placeholder_logo(slug: str) -> bytes:
    """A flat-colour 96x96 PNG, to be replaced by the real logo."""
    hue = int(hashlib.sha256(slug.encode()).hexdigest()[:4], 16) / 0xFFFF
    red, green, blue = (round(c * 255) for c in colorsys.hsv_to_rgb(hue, 0.5, 0.8))
    size = 96
    row = b"\x00" + bytes([red, green, blue]) * size

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(row * size))
        + chunk(b"IEND", b"")
    )


def build_manifest(
    connector_type: str, slug: str, title: str, description: str, scope_kind: dict
) -> dict:
    return {
        "title": title,
        "slug": slug,
        "description": description,
        "short_description": description,
        "logo": f"{connector_type}/{slug}/__metadata__/logo.png",
        "use_cases": scope_kind["use_cases"],
        "solution_categories": scope_kind["solution_categories"],
        "license_type": "Free",
        "contact": None,
        "verified": False,
        "last_verified_date": None,
        "playbook_supported": scope_kind["playbook_supported"],
        "max_confidence_level": 50,
        "support_version": ">=6.8.12",
        "subscription_link": None,
        "source_code": (
            "https://github.com/OpenCTI-Platform/connectors/tree/master/"
            f"{connector_type}/{slug}"
        ),
        "manager_supported": True,
        "error_observability": False,
        "container_version": "rolling",
        "container_image": f"opencti/connector-{slug}",
        "container_type": scope_kind["container_type"],
    }


def render_skeleton(target: Path, connector_type: str, values: dict[str, str]) -> None:
    """Copy the common and the type-specific skeleton files, filling the placeholders."""
    for source_dir in (SKELETON_DIR / "common", SKELETON_DIR / connector_type):
        for source in sorted(source_dir.rglob("*.tmpl")):
            destination = target / source.relative_to(source_dir).with_suffix("")
            destination.parent.mkdir(parents=True, exist_ok=True)
            text = source.read_text()
            for key, value in values.items():
                text = text.replace(key, value)
            destination.write_text(text)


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
        tool = pins[command[0]]
        status = subprocess.run(
            ["uvx", tool, *command[1:], str(target)], check=False
        ).returncode
        if status != 0:
            return fail(f"{command[0]} failed")
    return 0


def scaffold(args: argparse.Namespace) -> int:
    connector_type, slug = args.type, args.slug
    if not SLUG_PATTERN.match(slug):
        return fail(f"slug {slug!r} must be lowercase words joined by '-'")
    section = slug.replace("-", "_")
    if section in RESERVED_SECTIONS:
        return fail(f"slug {slug!r} collides with the {section!r} settings section")
    target = REPO_ROOT / connector_type / slug
    if target.exists():
        return fail(f"{target.relative_to(REPO_ROOT)} already exists")

    kind = CONNECTOR_TYPES[connector_type]
    words = slug.split("-")
    title = args.title or " ".join(word.capitalize() for word in words)
    description = args.description or "TODO: describe what the connector does."
    if len(description) > 250:
        return fail("the description must have 250 characters or fewer")
    scope = (
        [item.strip() for item in args.scope.split(",")]
        if args.scope
        else kind["scope"]
    )
    values = {
        "__SLUG__": slug,
        "__TITLE__": title,
        "__CLASS__": "".join(word.capitalize() for word in words),
        "__SECTION__": section,
        "__UUID__": str(uuid.uuid4()),
        "__TYPE_DIR__": connector_type,
        "__SCOPE__": json.dumps(scope),
        "__ENTITY_TYPES__": json.dumps(scope),
        "__SHORT_DESCRIPTION__": description,
        "__SHORT_DESCRIPTION_JSON__": json.dumps(description),
    }

    step(f"Create {target.relative_to(REPO_ROOT)}")
    render_skeleton(target, connector_type, values)
    metadata = target / "__metadata__"
    metadata.mkdir(exist_ok=True)
    manifest = build_manifest(connector_type, slug, title, description, kind)
    (metadata / "connector_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    )
    (metadata / "logo.png").write_bytes(placeholder_logo(slug))
    if format_code(target) != 0:
        return 1

    relative = target.relative_to(REPO_ROOT)
    for command in (generate_command, schema_command):
        status = command(argparse.Namespace(connector_dir=relative, out=None))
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


def run_generator(connector_dir: Path, extra: list[str]) -> int:
    """Run generate.py in a throwaway venv that has the connector installed.

    The connector is installed against this checkout's connectors-sdk, so SDK
    changes that are not merged yet are used.
    """
    with tempfile.TemporaryDirectory() as temp:
        venv = Path(temp) / "venv"
        python = venv / "bin" / "python"
        overrides = Path(temp) / "overrides.txt"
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
            return fail("cannot install the connector, see the output above")
        finally:
            clean_build_artifacts(connector_dir)
        command = [str(python), str(TOOL_DIR / "generate.py"), str(connector_dir)]
        return subprocess.run(command + extra, check=False).returncode


def generate_command(args: argparse.Namespace) -> int:
    connector_dir = resolve_connector(args.connector_dir)
    if connector_dir is None:
        return fail(f"{args.connector_dir} has no pyproject.toml")
    if args.out is None:
        step(f"Check {connector_dir.name}")
        return run_generator(connector_dir, [])
    step(f"Generate the deployment files of {connector_dir.name} in {args.out}")
    return run_generator(connector_dir, ["--out", str(args.out.resolve())])


def check_command(args: argparse.Namespace) -> int:
    args.out = None
    return generate_command(args)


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
    new.add_argument("type", choices=sorted(CONNECTOR_TYPES))
    new.add_argument("slug", help="lowercase words joined by '-', e.g. my-source")
    new.add_argument("--title", help="display name (default: the slug, capitalized)")
    new.add_argument("--description", help="short description, 250 characters at most")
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
