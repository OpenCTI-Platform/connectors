"""Run a connector from its declaration, instead of a per-connector ``main.py``.

A connector exposes one declaration object: its settings class and its
processors. The runner builds the settings, builds the connector, starts it
and owns the error reporting and the exit code, which every ``main.py`` used to
copy.

The declaration is found either by an entry point of the group
``opencti.connector`` (declared in the connector's ``pyproject.toml``), or by a
``module:attribute`` reference. The runner is started with ``python -m connectors_sdk``
(not ``-m connectors_sdk.runner``, which would load the module twice)::

    python -m connectors_sdk                    # the only installed connector
    python -m connectors_sdk spur-enrichment-poc  # an entry point name
    python -m connectors_sdk connector:declaration
"""

import importlib
import importlib.metadata
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from connectors_sdk.connectors.external_import.base_data_processor import (
    BaseDataProcessor,
)
from connectors_sdk.connectors.external_import.external_import_connector import (
    ExternalImportConnector,
)
from connectors_sdk.connectors.internal_enrichment.base_enrichment_processor import (
    BaseEnrichmentProcessor,
)
from connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector import (
    InternalEnrichmentConnector,
)
from connectors_sdk.settings.base_settings import (
    BaseExternalImportConnectorSettings,
    BaseInternalEnrichmentConnectorSettings,
)
from connectors_sdk.settings.exceptions import ConfigValidationError
from pydantic import ValidationError

ENTRY_POINT_GROUP = "opencti.connector"


@dataclass(frozen=True)
class InternalEnrichmentDeclaration:
    """What an internal enrichment connector is made of.

    Attributes:
        settings: The connector settings class.
        processors: The enrichment processor classes, instantiated without
            argument when the connector is built.
    """

    settings: type[BaseInternalEnrichmentConnectorSettings]
    processors: Sequence[Callable[[], BaseEnrichmentProcessor[Any]]]

    def build(self) -> InternalEnrichmentConnector[Any]:
        """Build the connector, reading the settings from the environment."""
        return InternalEnrichmentConnector(
            settings=self.settings(),
            enrichment_processors=[processor() for processor in self.processors],
        )


@dataclass(frozen=True)
class ExternalImportDeclaration:
    """What an external import connector is made of.

    Attributes:
        settings: The connector settings class.
        processors: The data processor classes, instantiated without argument
            when the connector is built.
        state: The connector state class, when it is not the base one.
    """

    settings: type[BaseExternalImportConnectorSettings]
    processors: Sequence[Callable[[], BaseDataProcessor[Any, Any]]]
    state: Callable[[], Any] | None = None

    def build(self) -> ExternalImportConnector[Any, Any]:
        """Build the connector, reading the settings from the environment."""
        return ExternalImportConnector(
            settings=self.settings(),
            data_processors=[processor() for processor in self.processors],
            state=self.state() if self.state else None,
        )


ConnectorDeclaration = InternalEnrichmentDeclaration | ExternalImportDeclaration


def load_declaration(reference: str | None = None) -> ConnectorDeclaration:
    """Find the declaration of the connector to run.

    Args:
        reference: A ``module:attribute`` reference, an entry point name, or
            ``None`` for the only connector installed.

    Returns:
        The declaration.

    Raises:
        LookupError: If no declaration, or more than one, matches.
    """
    if reference and ":" in reference:
        module_name, _, attribute = reference.partition(":")
        try:
            declaration = getattr(importlib.import_module(module_name), attribute)
        except (ImportError, AttributeError) as err:
            raise LookupError(f"Cannot load {reference!r}: {err}") from err
    else:
        entry_points = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)
        if reference:
            entry_points = entry_points.select(name=reference)
        if len(entry_points) != 1:
            raise LookupError(
                f"Expected one '{ENTRY_POINT_GROUP}' entry point"
                f"{f' named {reference!r}' if reference else ''}, "
                f"found {len(entry_points)}."
            )
        (entry_point,) = entry_points
        declaration = entry_point.load()

    if not isinstance(
        declaration, (InternalEnrichmentDeclaration, ExternalImportDeclaration)
    ):
        raise LookupError(
            f"{reference or 'The entry point'} is not a connector declaration."
        )
    return declaration


def run(declaration: ConnectorDeclaration) -> int:
    """Build and start the connector, reporting errors on stderr.

    Args:
        declaration: The declaration of the connector.

    Returns:
        The exit code: 0 when the connector stopped, 1 on any failure.
    """
    try:
        declaration.build().start()
    except ConfigValidationError as err:
        sys.stderr.write("Error validating configuration.\n")
        if isinstance(err.__cause__, ValidationError):
            for error in err.__cause__.errors(
                include_input=False, include_context=False, include_url=False
            ):
                field = ".".join(str(part) for part in error["loc"])
                sys.stderr.write(f"{field}: {error['type']}\n")
        return 1
    except Exception:  # noqa: BLE001 # last resort: report, then exit 1
        traceback.print_exc()
        return 1
    return 0


def main(declaration: ConnectorDeclaration | str | None = None) -> None:
    """Entry point: load the declaration if needed, run it and exit.

    Args:
        declaration: A declaration, a reference to one (see ``load_declaration``),
            or ``None`` to read the reference from the command line.
    """
    if declaration is None:
        declaration = sys.argv[1] if len(sys.argv) > 1 else None
    if not isinstance(
        declaration, (InternalEnrichmentDeclaration, ExternalImportDeclaration)
    ):
        try:
            declaration = load_declaration(declaration)
        except LookupError as err:
            sys.stderr.write(f"{err}\n")
            sys.exit(1)
    sys.exit(run(declaration))
