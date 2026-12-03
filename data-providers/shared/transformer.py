"""Transform chain: an initial conversion to a STIX bundle, then bundle steps."""

import logging
from abc import ABC, abstractmethod
from enum import Enum
from typing import ClassVar, Generic, TypeVar

from stix2 import Bundle

LOGGER = logging.getLogger(__name__)

NativeDataModel = TypeVar("NativeDataModel")


class Criticality(Enum):
    """What a failure of a bundle step does to the chain."""

    COMPULSORY = "compulsory"
    """The step failing fails the whole item."""

    NICE_TO_HAVE = "nice_to_have"
    """The step failing is logged and skipped: the next step gets its input."""


class InitialTransformer(ABC, Generic[NativeDataModel]):
    """Convert a native model into a STIX bundle. Compulsory by design."""

    @abstractmethod
    def convert(self, item: NativeDataModel) -> Bundle:
        """Return the bundle of ``item``, or raise when it cannot be converted."""


class BundleTransformer(ABC):
    """Turn a bundle into another bundle (add objects, enrich, filter...)."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def convert(self, bundle: Bundle) -> Bundle:
        """Return the new bundle, or raise when the step cannot be applied."""


class TransformChainError(Exception):
    """The initial transform or a compulsory step failed."""


class TransformChain(Generic[NativeDataModel]):
    """Run the initial transform, then each bundle step in order."""

    def __init__(
        self,
        initial: InitialTransformer[NativeDataModel],
        *steps: BundleTransformer,
    ) -> None:
        self.initial = initial
        self.steps = steps

    def run(self, item: NativeDataModel) -> Bundle:
        try:
            bundle = self.initial.convert(item)
        except Exception as error:
            raise TransformChainError(
                f"Initial transform {type(self.initial).__name__} failed"
            ) from error
        for step in self.steps:
            try:
                bundle = step.convert(bundle)
            except Exception as error:
                if step.criticality is Criticality.COMPULSORY:
                    raise TransformChainError(
                        f"Compulsory step {type(step).__name__} failed"
                    ) from error
                LOGGER.warning(
                    "Nice-to-have step %s failed, skipped",
                    type(step).__name__,
                    exc_info=error,
                )
        return bundle
