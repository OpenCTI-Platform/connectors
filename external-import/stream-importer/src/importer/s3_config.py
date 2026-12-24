"""S3 settings, read under their ``STREAM_IMPORTER_S3_*`` names or their former
``MINIO_*`` names.

The names carry the connector's section: pycti already reads ``S3_*`` for its own
bundle upload to OpenCTI's storage. The new name wins when both are set. Each
connector builds its own image, so this module is not shared with the
stream-exporter connector, which has its own copy.

An empty variable (``STREAM_IMPORTER_S3_SECURE=``) counts as not set, so that it
does not hide a value set under the other name.
"""

import os

PREFIX = "STREAM_IMPORTER_S3_"
FORMER_PREFIX = "MINIO_"


class S3Settings:
    """Reads the S3 settings and remembers the names met on the way."""

    def __init__(self, environ=os.environ):
        self.environ = environ
        self.former_names_used: list[str] = []
        self.names_ignored: list[str] = []
        self.values = {}

    def get(self, field: str, default=None):
        new_env, former_env = f"{PREFIX}{field}", f"{FORMER_PREFIX}{field}"
        new_value = self.environ.get(new_env)
        former_value = self.environ.get(former_env)
        value = default
        if new_value:
            if former_value:
                self.names_ignored.append(former_env)
            value = new_value
        elif former_value:
            self.former_names_used.append(former_env)
            value = former_value
        self.values[field] = value
        return value

    def log_names(self, logger):
        """Warn about the former names read and the names left unused (names only)."""
        if self.former_names_used:
            logger.warning(
                "Deprecated MinIO setting names, rename them to their "
                "STREAM_IMPORTER_S3_* names",
                meta={"names": self.former_names_used},
            )
        if self.names_ignored:
            logger.warning(
                "S3 setting names ignored, the setting is read from its new name",
                meta={"names": self.names_ignored},
            )

    def require(self, *fields):
        """Refuse to start without the settings the connector cannot do without.

        Checks settings already read with ``get``. An empty value counts as not set,
        so this names the missing settings instead of failing later on ``None``.
        """
        missing = [field for field in fields if self.values.get(field) is None]
        if missing:
            names = ", ".join(
                f"{PREFIX}{field} (formerly {FORMER_PREFIX}{field})"
                for field in missing
            )
            raise ValueError(f"Missing S3 settings: {names}")
