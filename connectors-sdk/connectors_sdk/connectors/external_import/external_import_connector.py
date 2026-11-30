"""Base external import connector module.

This module provides the ``ExternalImportConnector`` class that serves as the foundation
for all external import connectors. It handles the common orchestration logic:
state management, scheduling, error handling, and running data processors.

Architecture::

    ExternalImportConnector
    ├── OpenCTIConnectorHelper       → pycti bridge (created in _init_dependencies)
    ├── ConnectorLoggerAdapter       → Logging (stdlib logging, pycti's format)
    ├── ExternalImportConnectorState → State persistence (last_run, custom fields)
    └── BaseDataProcessor[]          → process(): with work_manager: send(transform(collect()))
        └── WorkManager              → context manager: open work → send → close work
"""

from datetime import datetime, timezone
from typing import Generic, cast

from connectors_sdk.connectors.external_import.base_data_processor import (
    BaseDataProcessor,
    SettingsT,
    StateT,
)
from connectors_sdk.connectors.external_import.report_connector_errors import (
    report_connector_errors,
)
from connectors_sdk.logger._class_logger import _ClassLoggerMixin
from connectors_sdk.states.states import ExternalImportConnectorState
from pycti import OpenCTIConnectorHelper


class ExternalImportConnector(_ClassLoggerMixin, Generic[SettingsT, StateT]):
    """Base class for external import connectors.

    This class provides the common orchestration logic for external import connectors:

    - State management (``last_run`` tracking via ``ExternalImportConnectorState``)
    - Scheduling (periodic execution via ``schedule_process``)
    - Error reporting: the errors of each run are reported to OpenCTI (see
      ``report_connector_errors``)
    - Running one or more ``BaseDataProcessor`` instances

    The ``OpenCTIConnectorHelper`` is created lazily in ``_init_dependencies()``
    (called by ``start()``), so the connector can be instantiated without
    connecting to OpenCTI. This makes it easier to test.

    A connector may have **multiple processors** to handle different data types
    (e.g. one for indicators, one for reports, one for vulnerabilities).

    The class is generic over the settings type (``SettingsT``, a subclass of
    ``BaseExternalImportConnectorSettings``) and the state type (``StateT``, a
    subclass of ``ExternalImportConnectorState``). Type checkers infer them from the
    arguments, so the settings, the state and every processor must share the same
    parameters. Both default to the SDK base classes.

    Attributes:
        logger: A logger named after the module defining the connector class.
        settings: The connector configuration (``SettingsT``).
        state: The connector state (``StateT``) for persisting connector state.
        data_processors: The list of ``BaseDataProcessor`` instances.

    Example:
        >>> class IndicatorProcessor(
        ...     BaseDataProcessor[MyConnectorSettings, MyConnectorState]
        ... ):
        ...     work_name = "Indicators import"
        ...     def collect(self):
        ...         return api_client.get_indicators()
        ...     def transform(self, data):
        ...         return [to_stix(d) for d in data]
        ...     # send() inherited — handles list or generator from transform()
        ...
        >>> settings = MyConnectorSettings()
        >>> connector = ExternalImportConnector(
        ...     settings=settings,
        ...     data_processors=[IndicatorProcessor()],
        ...     state=MyConnectorState(),
        ... )
        >>> connector.start()
    """

    def __init__(
        self,
        settings: SettingsT,
        data_processors: list[BaseDataProcessor[SettingsT, StateT]],
        state: StateT | None = None,
    ) -> None:
        """Initialize the base external import connector.

        The ``OpenCTIConnectorHelper`` is **not** created here. It will be
        created when ``start()`` is called (via ``_init_dependencies()``).

        Args:
            settings: The connector configuration settings.
            data_processors: The list of ``BaseDataProcessor`` instances to run.
            state: Optional custom state instance. If ``None``, a base
                ``ExternalImportConnectorState`` is created here, in ``__init__()``.
                This is only correct when ``StateT`` is that class. A connector
                that uses its own state class must pass an instance with
                ``state=``: the type checker does not catch the omission, and
                reading a custom field then raises ``AttributeError``.
        """
        if not data_processors:
            raise ValueError("At least one BaseDataProcessor must be provided.")
        self.settings = settings
        self.data_processors = data_processors
        # No `state`: assume StateT is ExternalImportConnectorState
        # (see the `state` docstring).
        self.state = (
            state
            if state is not None
            else cast("StateT", ExternalImportConnectorState())
        )

    def _init_dependencies(self) -> None:
        """Create the OpenCTI connector helper and wire up all components.

        This method:
        1. Creates the ``OpenCTIConnectorHelper`` from the config
        2. Initializes the state and injects dependencies
        3. Calls ``inject_dependencies()`` on each data processor
        """
        self._helper = OpenCTIConnectorHelper(config=self.settings.to_helper_config())
        self.state.inject_dependencies(self._helper)
        for processor in self.data_processors:
            processor.inject_dependencies(
                settings=self.settings,
                helper=self._helper,
                state=self.state,
            )
            processor.post_init()

    def callback(self) -> None:
        """Main processing method for the connector.

        This method orchestrates the full processing pipeline:

        1. Load the connector state from OpenCTI
        2. Run each ``BaseDataProcessor`` inside its ``WorkManager`` context
        3. Update state with ``last_run``

        ``start()`` gives this method to pycti through ``report_connector_errors``,
        which reports the errors of each run to OpenCTI. An error that escapes this
        method (for example, the state cannot be loaded) is reported too.

        Override this method for fully custom processing logic. ``start()`` wraps
        the override the same way.
        """
        self.logger.info("Connector's run starting")

        self.state.load(force=True)
        self.logger.info(
            "Connector's state loaded from OpenCTI",
            meta={"state": self.state.to_json()},
        )

        if self.state.last_run:
            self.logger.info(
                "Connector's 'last_run' datetime found in state",
                meta={"last_run": self.state.last_run.isoformat()},
            )
        else:
            self.logger.info("Connector has never run before")

        self.logger.info("Running connector's data processors")
        for processor in self.data_processors:
            processor.process()

        self.state.last_run = datetime.now(tz=timezone.utc)
        self.state.save()
        self.logger.info(
            "Connector's state saved on OpenCTI",
            meta={"state": self.state.to_json()},
        )

        self.logger.info(
            "Connector's run completed, 'last_run' datetime stored in state",
            meta={"last_run": self.state.last_run.isoformat()},
        )

    def start(self) -> None:
        """Start the connector with scheduled execution.

        Calls ``_init_dependencies()`` to create the helper and wire up components,
        then uses ``OpenCTIConnectorHelper.schedule_process`` to run ``callback``
        at the interval defined by ``connector.duration_period`` in the configuration.

        ``callback`` is wrapped with ``report_connector_errors``, so the errors of
        each run are reported to OpenCTI, even when a subclass overrides
        ``callback``.

        The scheduler also checks the connector's queue size. If ``CONNECTOR_QUEUE_THRESHOLD``
        is set and the queue exceeds the threshold, the main process will be paused
        until the queue is reduced.

        Note:
            ``settings.connector`` is a ``BaseExternalImportConnectorConfig``
            (or subclass), which has the ``duration_period`` field.
        """
        self.logger.info("Connector starting")

        self._init_dependencies()
        self._helper.schedule_process(
            message_callback=report_connector_errors(self.callback),
            duration_period=self.settings.connector.duration_period.total_seconds(),
        )
