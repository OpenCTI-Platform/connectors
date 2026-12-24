"""S3 settings, read under their ``STREAM_EXPORTER_S3_*`` / ``stream_exporter.s3_*``
names or their former ``MINIO_*`` / ``minio.*`` names.

The names carry the connector's section: pycti already reads ``S3_*`` and the ``s3``
section of ``config.yml`` for its own bundle upload to OpenCTI's storage.

The environment beats ``config.yml``, as for any other setting: the first of the
two that sets a setting under either name decides, and inside one of them the new
name wins over the former one. An empty value (``STREAM_EXPORTER_S3_PORT=``, a key
without value in ``config.yml``) counts as not set, so that it does not hide a
value set under the other name. Each connector builds its own image, so this
module is not shared with the stream-importer connector, which has its own copy.
"""

import os

from pycti import get_config_variable

# Name handed to get_config_variable when no variable is the source
NO_VARIABLE = ""

SECTION = "stream_exporter"
FORMER_SECTION = "minio"
FIELDS = (
    "endpoint",
    "port",
    "bucket",
    "folder",
    "access_key",
    "secret_key",
    "secure",
    "cert_check",
)


def _is_set(value) -> bool:
    return value is not None and value != ""


def _in_section(config: dict, section: str, key: str) -> bool:
    values = config.get(section)
    return isinstance(values, dict) and _is_set(values.get(key))


def resolve_s3_setting(field: str, config: dict):
    """Tell where ``field`` is read from.

    Returns the ``(env_var, yaml_path)`` pair to hand to ``get_config_variable``,
    the former name the value comes from (or None), and the names set under the
    other naming (former or new) that are not used. ``get_config_variable`` takes a
    variable that is set but empty as the value: the pair names the variable only
    when it is the source, ``NO_VARIABLE`` is never in the environment.
    """
    new_env = f"{SECTION.upper()}_S3_{field.upper()}"
    former_env = f"{FORMER_SECTION.upper()}_{field.upper()}"
    new_yaml = [SECTION, f"s3_{field}"]
    former_yaml = [FORMER_SECTION, field]
    # In precedence order: environment before config.yml, new name before former.
    candidates = [
        (new_env, (new_env, None), False, _is_set(os.environ.get(new_env))),
        (former_env, (former_env, None), True, _is_set(os.environ.get(former_env))),
        (
            ".".join(new_yaml),
            (NO_VARIABLE, new_yaml),
            False,
            _in_section(config, *new_yaml),
        ),
        (
            ".".join(former_yaml),
            (NO_VARIABLE, former_yaml),
            True,
            _in_section(config, *former_yaml),
        ),
    ]
    set_candidates = [c for c in candidates if c[3]]
    if not set_candidates:
        return (NO_VARIABLE, None), None, []
    name, source, former, _ = set_candidates[0]
    ignored = [c[0] for c in set_candidates if c[2] != former]
    return source, name if former else None, ignored


class S3Settings:
    """Reads the S3 settings.

    Every setting is resolved up front, so that the names met can be logged before
    a value is parsed and possibly refused.
    """

    def __init__(self, config: dict | None):
        self.config = config if isinstance(config, dict) else {}
        self.former_names_used: list[str] = []
        self.names_ignored: list[str] = []
        self.sources = {}
        for field in FIELDS:
            source, used, ignored = resolve_s3_setting(field, self.config)
            self.sources[field] = source
            if used:
                self.former_names_used.append(used)
            self.names_ignored.extend(ignored)

    def get(self, field: str, **kwargs):
        env_var, yaml_path = self.sources[field]
        return get_config_variable(env_var, yaml_path, self.config, **kwargs)

    def log_names(self, logger):
        """Warn about the former names read and the names left unused (names only)."""
        if self.former_names_used:
            logger.warning(
                "Deprecated MinIO setting names, rename them to their "
                "STREAM_EXPORTER_S3_* / stream_exporter.s3_* names",
                meta={"names": self.former_names_used},
            )
        if self.names_ignored:
            logger.warning(
                "S3 setting names ignored, the setting is read from its other name",
                meta={"names": self.names_ignored},
            )

    def require(self, *fields):
        """Refuse to start without the settings the connector cannot do without.

        An empty value counts as not set, so this names the missing settings instead
        of letting ``None`` reach the client (``host:None``).
        """
        missing = [field for field in fields if self.get(field) is None]
        if missing:
            names = ", ".join(
                f"{SECTION.upper()}_S3_{field.upper()} / {SECTION}.s3_{field} "
                f"(formerly {FORMER_SECTION.upper()}_{field.upper()} / "
                f"{FORMER_SECTION}.{field})"
                for field in missing
            )
            raise ValueError(f"Missing S3 settings: {names}")
