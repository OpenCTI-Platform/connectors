"""Read a connector and describe it, for the Copier templates.

Throwaway prototype for the TDR "Minimal connector declaration and generated
boilerplate". It imports the connector's real `ConnectorSettings` class (the
single source of truth for names, defaults and descriptions) and writes a JSON
model that `templates/deployment` renders into `docker-compose.yml`,
`config.yml.sample`, `Dockerfile` and `.dockerignore`.

It also checks that the manifest, `pyproject.toml`, the settings and the
declaration agree, and lists each mismatch under `problems`.

Usage (from a Python environment where the connector and connectors-sdk are
importable)::

    python introspect.py <connector_dir> --model <model.json>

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
# The model rendered by templates/deployment
# --------------------------------------------------------------------------
def placeholder_for(setting: Setting) -> str:
    return FIXED_PLACEHOLDERS.get(setting.env, PLACEHOLDER)


def section_header(section: str, slug: str, connector_type: str) -> str:
    """Comment above a section of the docker-compose environment."""
    headers = {
        "opencti": "# Generic parameters (connection with OpenCTI)",
        "connector": f"# Common parameters for connectors of type {connector_type}",
    }
    return headers.get(section, f"# Custom parameters for connector-{slug}")


def build_sections(
    settings: list[Setting], slug: str, connector_type: str
) -> list[dict]:
    """The settings grouped by section, with every value ready to be written.

    A section with only optional settings would be written as an empty (null)
    section in the config sample, which is not a valid configuration. Its first
    setting is therefore marked `active` (left uncommented).
    """
    sections: dict[str, list[Setting]] = {}
    for setting in settings:
        sections.setdefault(setting.section, []).append(setting)

    result = []
    for name, section_settings in sections.items():
        has_required = any(setting.required for setting in section_settings)
        rendered = []
        for index, setting in enumerate(section_settings):
            if setting.required:
                value = placeholder_for(setting)
                yaml_value = yaml_scalar(value, "")
            else:
                raw = render_value(setting.shown)
                value = raw if raw is not None else ""
                yaml_value = (
                    yaml_scalar(raw, setting.shown) if raw is not None else "null"
                )
            rendered.append(
                {
                    "env": setting.env,
                    "name": setting.name,
                    "required": setting.required,
                    "value": value,
                    "yaml_value": yaml_value,
                    "comment": short_description(setting),
                    "active": index == 0 and not has_required,
                }
            )
        result.append(
            {
                "name": name,
                "header": section_header(name, slug, connector_type),
                "settings": rendered,
            }
        )
    return result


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
    parser.add_argument("--model", type=Path, required=True)
    args = parser.parse_args()

    connector_dir = args.connector_dir.resolve()
    manifest = json.loads(
        (connector_dir / "__metadata__" / "connector_manifest.json").read_text()
    )
    slug = manifest["slug"]
    connector_type = manifest["container_type"]
    pyproject = tomllib.loads((connector_dir / "pyproject.toml").read_text())
    docker = pyproject.get("tool", {}).get("opencti-connector", {}).get("docker", {})
    build_packages = docker.get("build-dependencies", DEFAULT_BUILD_DEPENDENCIES)
    runtime_packages = docker.get("runtime-dependencies", [])

    sys.path.insert(0, str(connector_dir / "src"))
    from connector import ConnectorSettings, declaration  # noqa: PLC0415

    settings = read_settings(ConnectorSettings)
    problems = check_manifest(
        manifest, settings, connector_type, pyproject, declaration
    )

    model = {
        "slug": slug,
        "connector_type": connector_type,
        "install_packages": build_packages + runtime_packages,
        "removed_packages": build_packages,
        "sections": build_sections(settings, slug, connector_type),
        "problems": problems,
    }
    args.model.write_text(json.dumps(model, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
