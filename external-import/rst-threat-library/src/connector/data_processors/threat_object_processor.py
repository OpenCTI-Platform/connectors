"""Processor that imports one type of RST threat object."""

from collections.abc import Generator
from datetime import datetime, timezone

from connector.converter_to_stix import ConversionError, ConverterToStix
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import BaseIdentifiedObject, OrganizationAuthor, TLPMarking
from rst_threat_library_client import ThreatLibraryClient
from rst_threat_library_client.models import (
    RstCampaign,
    RstIntrusionSet,
    RstMalware,
    RstThreatObject,
    RstTool,
)

# Model used to validate the items of each object type.
THREAT_OBJECT_MODELS: dict[str, type[RstThreatObject]] = {
    "intrusion-sets": RstIntrusionSet,
    "malware": RstMalware,
    "tools": RstTool,
    "campaigns": RstCampaign,
}


class ThreatObjectProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Import one object type (intrusion-sets, malware, tools or campaigns).

    There is one processor per type. So each type has its own work in OpenCTI
    and its own checkpoint in the state.
    """

    def __init__(self, object_type: str) -> None:
        """Initialize the processor.

        Args:
            object_type: Path of the RST object type, for example ``malware``.
        """
        self.object_type = object_type
        self.model = THREAT_OBJECT_MODELS[object_type]
        self.checkpoint_field = f"{object_type.replace('-', '_')}_last_modified"
        self.work_name = f"RST Threat Library [{object_type}]"

    def post_init(self) -> None:
        """Build the client, the author, the marking and the converter once."""
        config = self.settings.rst_threat_library
        self.client = ThreatLibraryClient(
            base_url=str(config.base_url),
            api_key=config.api_key.get_secret_value(),
            auth_header=config.auth_header,
            timeout=config.timeout,
            max_retries=config.retry,
            ssl_verify=config.ssl_verify,
            page_size=config.page_size,
            proxy=config.proxy,
        )
        self.author = OrganizationAuthor(
            name="RST Cloud",
            description="Threat Intelligence Company https://www.rstcloud.com",
        )
        self.marking = TLPMarking(level=self.settings.connector.tlp_level)
        self.converter = ConverterToStix(author=self.author, marking=self.marking)

    def _checkpoint(self) -> datetime | None:
        return getattr(self.state, self.checkpoint_field)

    def collect(self) -> Generator[list[RstThreatObject], None, None]:
        """Fetch the objects modified since the checkpoint, newest first.

        On the first run there is no checkpoint, so ``import_since`` is used.
        API errors are not caught here. The run fails and nothing is saved.
        """
        since = self._checkpoint() or self.settings.rst_threat_library.import_since
        # No date at all means the whole catalogue.
        since = since or datetime.min.replace(tzinfo=timezone.utc)
        yield from self.client.iter_threat_objects(
            self.object_type, self.model, since=since
        )

    def transform(
        self, pages: Generator[list[RstThreatObject], None, None]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each API page into one bundle.

        The checkpoint moves to the newest ``modified`` date of the run, only if
        every object was converted. It is set after the last bundle is sent. If
        the run fails before, nothing is saved by the SDK.

        Args:
            pages: Pages of validated RST objects, newest first.

        Yields:
            One list per page: the author, the marking and the converted objects.
        """
        newest: datetime | None = None
        has_failure = False
        for page in pages:
            objects: list[BaseIdentifiedObject] = []
            for item in page:
                newest = max(newest, item.modified) if newest else item.modified
                try:
                    objects.append(self.converter.to_sdk_model(item))
                except ConversionError:
                    has_failure = True
                    self.logger.warning(
                        "Skipping object that failed to convert",
                        meta={"object_type": self.object_type, "name": item.name},
                    )
            if objects:
                yield [self.author, self.marking, *objects]

        if newest and not has_failure:
            setattr(self.state, self.checkpoint_field, newest)
