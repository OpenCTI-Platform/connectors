"""Athar connector: registers the `athar` pattern type before the first run."""

from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import ExternalImportConnector

PATTERN_TYPE = "athar"
PATTERN_TYPE_DESCRIPTION = (
    "Athar service fingerprint rule (https://github.com/Athar-HQ/Athar)"
)


class AtharConnector(ExternalImportConnector[ConnectorSettings, ConnectorState]):
    """External import connector with one startup step of its own."""

    def _init_dependencies(self) -> None:
        super()._init_dependencies()
        self._ensure_pattern_type()

    def _ensure_pattern_type(self) -> None:
        """Add `athar` to the `pattern_type_ov` vocabulary when it is missing.

        The platform accepts an indicator whose pattern type is unknown, so a
        silent failure here would leave a type nobody can select or filter on.
        """
        vocabulary = self._helper.api.vocabulary.read_or_create_unchecked(
            name=PATTERN_TYPE,
            category="pattern_type_ov",
            description=PATTERN_TYPE_DESCRIPTION,
            required=True,
        )
        if vocabulary is None:
            raise RuntimeError(
                "Cannot create the 'athar' pattern type: give the connector's user "
                "the 'Manage vocabularies' capability, or add 'athar' to the "
                "pattern types in Settings > Taxonomies > Vocabularies."
            )
        self.logger.info("Pattern type is available", meta={"name": PATTERN_TYPE})
