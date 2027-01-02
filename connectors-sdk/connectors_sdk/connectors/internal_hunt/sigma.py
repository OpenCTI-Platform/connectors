"""Sigma rules, translated to the language of a platform with pySigma.

pySigma is not a dependency of the SDK: a connector that translates Sigma adds
`pysigma` and the backend of its platform to its requirements.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from connectors_sdk.connectors.internal_hunt.exceptions import HuntError
from connectors_sdk.settings.exceptions import ConfigValidationError

if TYPE_CHECKING:
    from sigma.conversion.base import Backend
    from sigma.processing.pipeline import ProcessingPipeline


class SigmaTranslator:
    """Translates a Sigma rule with the pipeline of the platform, then the customer's mapping.

    Args:
        backend: Builds the pySigma backend of the platform from a pipeline.
        pipeline: Builds the default pipeline of the platform.
        mapping_file: A pySigma pipeline (YAML) applied after it, None for no mapping.

    Raises:
        ConfigValidationError: If the mapping cannot be read. The connector must not start.
    """

    def __init__(
        self,
        backend: Callable[[ProcessingPipeline], Backend],
        pipeline: Callable[[], ProcessingPipeline],
        mapping_file: Path | None = None,
    ) -> None:
        """Read the mapping."""
        self._backend = backend
        self._default_pipeline = pipeline
        self._mapping: str | None = None
        if mapping_file:
            try:
                self._mapping = mapping_file.read_text(encoding="utf-8")
                self._pipeline()
            except Exception as err:
                raise ConfigValidationError(
                    f"The Sigma mapping {mapping_file} is not a valid pySigma pipeline: {err}"
                ) from err

    def _pipeline(self) -> ProcessingPipeline:
        # Built for each rule: a pipeline keeps the state of the last rule it processed.
        from sigma.processing.pipeline import ProcessingPipeline

        pipeline = self._default_pipeline()
        if self._mapping is not None:
            pipeline = pipeline + ProcessingPipeline.from_yaml(self._mapping)
        return pipeline

    def translate(self, content: str) -> str:
        """Return the query of a Sigma rule.

        Raises:
            HuntError: If the rule is invalid or the platform cannot express it.
        """
        from sigma.collection import SigmaCollection

        try:
            collection = SigmaCollection.from_yaml(content)
        except Exception as err:
            raise HuntError(f"This Sigma rule is not valid: {err}") from err
        if len(collection.rules) != 1:
            raise HuntError(
                "One indicator must hold one Sigma rule: "
                f"this one holds {len(collection.rules)}."
            )
        try:
            converted = self._backend(self._pipeline()).convert(collection)
        except Exception as err:
            raise HuntError(
                f"This Sigma rule cannot be translated for this platform: {err}"
            ) from err
        # Some pipelines end by joining the queries in one text.
        queries = converted if isinstance(converted, list) else [converted]
        if len(queries) != 1 or not str(queries[0]).strip():
            raise HuntError("This Sigma rule does not translate to one query.")
        return str(queries[0]).strip()
