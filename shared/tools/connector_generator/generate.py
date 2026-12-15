"""Prototype: generate the boilerplate of a connector from its settings.

Throwaway prototype for the TDR "Minimal connector declaration and generated
boilerplate". It imports the connector's real `ConnectorSettings` class (the
single source of truth for names, defaults and descriptions) and renders:

- `docker-compose.yml`
- `config.yml.sample`
- `Dockerfile`
- `.dockerignore`

It also checks that the manifest fields derivable from the connector agree
with what is committed.

Usage (from a Python environment where the connector and connectors-sdk are
importable)::

    python generate.py <connector_dir> --out <output_dir>

Reads from the connector's `pyproject.toml`: the `opencti.connector` entry point
(checked against the manifest slug) and, optionally,
`[tool.opencti-connector.docker] build-dependencies / runtime-dependencies`
(apk packages; build ones are removed after the install).

Nothing is written inside the connector directory.
"""

import argparse
import enum
import json
import sys
import tomllib
import typing
from datetime import timedelta
from pathlib import Path

from pydantic import BaseModel, SecretStr
from pydantic_core import PydanticUndefined

PLACEHOLDER = "ChangeMe"
FIXED_PLACEHOLDERS = {"OPENCTI_URL": "http://localhost"}
# Same set as templates/<type>/Dockerfile. Installed to build the connector, then removed.
DEFAULT_BUILD_DEPENDENCIES = [
    "git",
    "build-base",
    "libffi-dev",
    "libxml2-dev",
    "libxslt-dev",
]


# --------------------------------------------------------------------------
# Reading the settings
# --------------------------------------------------------------------------
class Setting(typing.NamedTuple):
    section: str
    name: str
    default: typing.Any  # PydanticUndefined when required
    required: bool
    description: str
    choices: list[str]
    secret: bool
    examples: list

    @property
    def shown(self):
        """Value written in the generated files: the default, else the first example
        (for a setting with no default or an empty list)."""
        if (self.default is None or self.default == []) and self.examples:
            return self.examples[0]
        return self.default

    @property
    def env(self) -> str:
        return f"{self.section}_{self.name}".upper()


def _unwrap(annotation):
    """Strip Annotated / Optional wrappers."""
    while True:
        origin = typing.get_origin(annotation)
        if origin is typing.Annotated:
            annotation = typing.get_args(annotation)[0]
        elif origin in (typing.Union, getattr(__import__("types"), "UnionType", None)):
            args = [a for a in typing.get_args(annotation) if a is not type(None)]
            if len(args) != 1:
                return annotation
            annotation = args[0]
        else:
            return annotation


def _choices(annotation) -> list[str]:
    annotation = _unwrap(annotation)
    origin = typing.get_origin(annotation)
    if origin is typing.Literal:
        return [str(a) for a in typing.get_args(annotation)]
    if origin is list and typing.get_args(annotation):
        return _choices(typing.get_args(annotation)[0])
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return [str(m.value) for m in annotation]
    return []


def read_settings(settings_class) -> list[Setting]:
    settings = []
    for section, section_field in settings_class.model_fields.items():
        section_model = _unwrap(section_field.annotation)
        if not (
            isinstance(section_model, type) and issubclass(section_model, BaseModel)
        ):
            continue
        for name, field in section_model.model_fields.items():
            if name == "type":  # fixed by the connector type, not a user setting
                continue
            if field.default_factory is not None:
                default = field.default_factory()
            else:
                default = field.default
            settings.append(
                Setting(
                    section=section,
                    name=name,
                    default=default,
                    required=field.is_required(),
                    description=field.description or "",
                    choices=_choices(field.annotation),
                    secret=_unwrap(field.annotation) is SecretStr,
                    examples=list(field.examples or []),
                )
            )
    # Required settings first inside each section, as in the templates.
    order = {
        section: i
        for i, section in enumerate(dict.fromkeys(s.section for s in settings))
    }
    return sorted(settings, key=lambda s: (order[s.section], not s.required))


# --------------------------------------------------------------------------
# Rendering values
# --------------------------------------------------------------------------
def _iso_duration(value: timedelta) -> str:
    seconds = int(value.total_seconds())
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    date_part = f"{days}D" if days else ""
    time_part = "".join(
        f"{n}{u}" for n, u in ((hours, "H"), (minutes, "M"), (seconds, "S")) if n
    )
    if not date_part and not time_part:
        return "PT0S"
    return "P" + date_part + ("T" + time_part if time_part else "")


def render_value(value) -> str | None:
    """Plain string form of a default, as written in an environment variable."""
    if value is None or value is PydanticUndefined:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, enum.Enum):
        return str(value.value)
    if isinstance(value, timedelta):
        return _iso_duration(value)
    if isinstance(value, (list, tuple)):
        return ",".join(render_value(v) or "" for v in value)
    return str(value)


def short_description(setting: Setting) -> str:
    """Description (whitespace-normalised), plus the allowed values."""
    text = " ".join(setting.description.split())
    first = text.rstrip(".")
    if setting.choices and len(setting.choices) <= 8:
        quoted = ", ".join(f"'{c}'" for c in setting.choices)
        first = f"{first}; one of {quoted}" if first else f"one of {quoted}"
    return first


def yaml_scalar(raw: str, original) -> str:
    if isinstance(original, bool) or (
        isinstance(original, (int, float)) and not isinstance(original, bool)
    ):
        return raw
    return "'" + raw.replace("'", "''") + "'"


# --------------------------------------------------------------------------
# Generators
# --------------------------------------------------------------------------
def placeholder_for(setting: Setting) -> str:
    return FIXED_PLACEHOLDERS.get(setting.env, PLACEHOLDER)


def generate_compose(slug: str, connector_type: str, settings: list[Setting]) -> str:
    lines = [
        "version: '3'",
        "services:",
        f"  connector-{slug}:",
        f"    image: opencti/connector-{slug}:latest",
        "    environment:",
    ]
    current_section = None
    headers = {
        "opencti": "# Generic parameters (connection with OpenCTI)",
        "connector": f"# Common parameters for connectors of type {connector_type}",
    }
    for setting in settings:
        if setting.section != current_section:
            current_section = setting.section
            lines.append(
                "      "
                + headers.get(
                    current_section, f"# Custom parameters for connector-{slug}"
                )
            )
        comment = short_description(setting)
        suffix = f" # {comment}" if comment else ""
        if setting.required:
            lines.append(f"      - {setting.env}={placeholder_for(setting)}")
        else:
            value = render_value(setting.shown)
            lines.append(
                f"      # - {setting.env}={value if value is not None else ''}{suffix}"
            )
    lines.append("    restart: always")
    return "\n".join(lines) + "\n"


def generate_config_sample(settings: list[Setting]) -> str:
    """The config.yml sample.

    A section with only optional settings would be written as an empty (null)
    section, which is not a valid configuration. Its first setting is therefore
    left uncommented.
    """
    first_of_section = {}
    for setting in settings:
        first_of_section.setdefault(setting.section, setting)
    has_required = {s.section for s in settings if s.required}

    lines: list[str] = []
    current_section = None
    for setting in settings:
        if setting.section != current_section:
            if current_section is not None:
                lines.append("")
            current_section = setting.section
            lines.append(f"{current_section}:")
        comment = short_description(setting)
        suffix = f" # {comment}" if comment else ""
        if setting.required:
            lines.append(
                f"  {setting.name}: {yaml_scalar(placeholder_for(setting), '')}"
            )
            continue
        raw = render_value(setting.shown)
        value = yaml_scalar(raw, setting.shown) if raw is not None else "null"
        keep_active = (
            setting.section not in has_required
            and first_of_section[setting.section] is setting
        )
        prefix = "  " if keep_active else "  # "
        lines.append(f"{prefix}{setting.name}: {value}{suffix}")
    return "\n".join(lines) + "\n"


def generate_dockerignore() -> str:
    """Files left out of the image build context, generated with the Dockerfile."""
    return (
        "\n".join(
            [
                "**/logs",
                "**/*.gql",
                "**/venv",
                "**/.venv",
                "**/__pycache__/",
                "**/*.egg-info/",
                "**/config.yml",
                "**/__metadata__",
                "**/__docs__",
            ]
        )
        + "\n"
    )


def generate_dockerfile(
    slug: str, build_dependencies: list[str], runtime_dependencies: list[str]
) -> str:
    """Dockerfile: build dependencies are removed after the install, runtime ones kept."""
    installed = " ".join(build_dependencies + runtime_dependencies)
    removed = " ".join(build_dependencies)
    return f"""ARG PYTHON_VERSION=3.12
FROM python:${{PYTHON_VERSION}}-alpine AS base

# Prevents Python from writing pyc files.
ENV PYTHONDONTWRITEBYTECODE=1

# Keeps Python from buffering stdout and stderr to avoid situations where
# the application crashes without emitting any logs due to buffering.
ENV PYTHONUNBUFFERED=1

# Install Python modules
# hadolint ignore=DL3003
RUN apk update && apk upgrade && \\
    apk --no-cache add {installed}

# Copy the connector (pyproject.toml declares README.md as its readme)
COPY pyproject.toml README.md /opt/opencti-connector-{slug}/
COPY src /opt/opencti-connector-{slug}/src
WORKDIR /opt/opencti-connector-{slug}

# Install the connector, then drop the build inputs and build dependencies
RUN pip3 install --no-cache-dir . && \\
    apk del {removed} && \\
    rm -rf src pyproject.toml README.md build

# The connector is found through its `opencti.connector` entry point
ENTRYPOINT ["python", "-m", "connectors_sdk", "{slug}"]
"""


# --------------------------------------------------------------------------
# Manifest consistency
# --------------------------------------------------------------------------
def declaration_type(declaration) -> str | None:
    """Container type implied by the declaration class."""
    # Imported here: the SDK is only needed once the connector is loaded
    from connectors_sdk import (  # noqa: PLC0415
        ExternalImportDeclaration,
        InternalEnrichmentDeclaration,
    )

    if isinstance(declaration, InternalEnrichmentDeclaration):
        return "INTERNAL_ENRICHMENT"
    if isinstance(declaration, ExternalImportDeclaration):
        return "EXTERNAL_IMPORT"
    return None


def check_manifest(
    manifest: dict,
    settings: list[Setting],
    connector_type: str,
    pyproject: dict,
    declaration,
) -> list[str]:
    """Derivable manifest fields that disagree with the connector."""
    slug = manifest["slug"]
    expected = {
        "container_image": f"opencti/connector-{slug}",
        "container_type": connector_type,
    }
    problems = [
        f"manifest.{key} = {manifest.get(key)!r}, derived {value!r}"
        for key, value in expected.items()
        if manifest.get(key) != value
    ]
    entry_points = pyproject.get("project", {}).get("entry-points", {})
    declared = entry_points.get("opencti.connector", {})
    if slug not in declared:
        problems.append(
            f"pyproject.toml has no 'opencti.connector' entry point named {slug!r}"
        )
    project = pyproject.get("project", {})
    if project.get("name") != slug:
        problems.append(
            f"pyproject.toml [project] name = {project.get('name')!r}, "
            f"manifest.slug = {slug!r}"
        )
    if project.get("description") != manifest.get("short_description"):
        problems.append(
            "pyproject.toml [project] description differs from "
            "manifest.short_description"
        )
    implied_type = declaration_type(declaration)
    if implied_type != connector_type:
        problems.append(
            f"manifest.container_type = {connector_type!r}, "
            f"declaration class implies {implied_type!r}"
        )
    name = next((s.default for s in settings if s.env == "CONNECTOR_NAME"), None)
    if name != manifest["title"]:
        problems.append(
            f"manifest.title = {manifest['title']!r}, CONNECTOR_NAME default {name!r}"
        )
    scope = next((s.default for s in settings if s.env == "CONNECTOR_SCOPE"), None)
    if (
        scope is not None
        and connector_type == "INTERNAL_ENRICHMENT"
        and not manifest.get("playbook_supported")
    ):
        problems.append(
            "manifest.playbook_supported is false for an SDK enrichment connector"
        )
    return problems


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("connector_dir", type=Path)
    parser.add_argument(
        "--out",
        type=Path,
        help="Directory of the generated files (none: only check the manifest)",
    )
    args = parser.parse_args()

    connector_dir = args.connector_dir.resolve()
    manifest = json.loads(
        (connector_dir / "__metadata__" / "connector_manifest.json").read_text()
    )
    slug = manifest["slug"]
    connector_type = manifest["container_type"]
    pyproject = tomllib.loads((connector_dir / "pyproject.toml").read_text())
    docker = pyproject.get("tool", {}).get("opencti-connector", {}).get("docker", {})
    build_dependencies = docker.get("build-dependencies", DEFAULT_BUILD_DEPENDENCIES)
    runtime_dependencies = docker.get("runtime-dependencies", [])

    sys.path.insert(0, str(connector_dir / "src"))
    from connector import ConnectorSettings, declaration  # noqa: PLC0415

    settings = read_settings(ConnectorSettings)

    generated = 0
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "docker-compose.yml").write_text(
            generate_compose(slug, connector_type, settings)
        )
        (args.out / "config.yml.sample").write_text(generate_config_sample(settings))
        (args.out / "Dockerfile").write_text(
            generate_dockerfile(slug, build_dependencies, runtime_dependencies)
        )

        (args.out / ".dockerignore").write_text(generate_dockerignore())
        generated = 4

    problems = check_manifest(
        manifest, settings, connector_type, pyproject, declaration
    )
    for problem in problems:
        print(f"MANIFEST: {problem}")
    print(
        (f"generated {generated} files in {args.out}" if generated else "checked")
        + f"; {len(problems)} manifest inconsistency(ies)"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
