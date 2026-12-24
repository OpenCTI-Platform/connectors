# pragma: no cover # Do not compute coverage on test files
"""Offer tests for the translation of Sigma rules."""

from pathlib import Path
from typing import Any

import pytest
from connectors_sdk import ConfigValidationError
from connectors_sdk.connectors.internal_hunt.exceptions import HuntError
from connectors_sdk.connectors.internal_hunt.sigma import SigmaTranslator
from sigma.processing.pipeline import ProcessingPipeline

RULE = """title: t
logsource:
  category: process_creation
detection:
  a:
    Image: x
  condition: a
"""
MAPPING = """name: mine
priority: 10
transformations:
  - id: image
    type: field_name_mapping
    mapping:
      Image: my_image
"""


class FakeBackend:
    """Gives the field of the rule, once the pipeline is applied."""

    result: Any = None

    def __init__(self, pipeline: ProcessingPipeline) -> None:
        self.pipeline = pipeline

    def convert(self, collection: Any) -> Any:
        if self.result is not None:
            return self.result
        rule = collection.rules[0]
        self.pipeline.apply(rule)
        return [f" {rule.detection.detections['a'].detection_items[0].field} "]


def translator(result: Any = None, mapping: Path | None = None) -> SigmaTranslator:
    backend = type("Backend", (FakeBackend,), {"result": result})
    return SigmaTranslator(backend, ProcessingPipeline, mapping)


def test_translation() -> None:
    """A backend gives a list, or a text when its pipeline joins the queries."""
    assert translator().translate(RULE) == "Image"
    assert translator("a = 1").translate(RULE) == "a = 1"


def test_mapping(tmp_path: Path) -> None:
    """The mapping applies to every rule, not only to the first."""
    file = tmp_path / "mapping.yml"
    file.write_text(MAPPING)
    sigma = translator(mapping=file)
    assert [sigma.translate(RULE), sigma.translate(RULE)] == ["my_image"] * 2


def test_wrong_mapping(tmp_path: Path) -> None:
    """It is found when the connector starts, not at the first hunt."""
    with pytest.raises(ConfigValidationError, match="missing.yml"):
        translator(mapping=tmp_path / "missing.yml")


@pytest.mark.parametrize(
    "result, content, message",
    [
        (None, "title: t", "not valid"),
        (None, f"{RULE}---\n{RULE}", "holds 2"),
        (["a", "b"], RULE, "one query"),
        ([" "], RULE, "one query"),
        (3, "a: [", "not valid"),
    ],
)
def test_refused(result: Any, content: str, message: str) -> None:
    """Analysts read why a rule is not run."""
    with pytest.raises(HuntError, match=message):
        translator(result).translate(content)


def test_backend_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """What the platform cannot express is told."""

    def refuse(*_: Any) -> None:
        raise NotImplementedError("no field reference")

    monkeypatch.setattr(FakeBackend, "convert", refuse)
    with pytest.raises(HuntError, match="no field reference"):
        translator().translate(RULE)
