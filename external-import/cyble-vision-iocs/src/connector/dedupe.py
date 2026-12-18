"""Send each object at most once per run.

Many IOCs name the same malware or actor, and with it the same targets and
links. Object IDs are deterministic, so OpenCTI would merge the repeats anyway,
but each repeat still costs a trip through its queue. This keeps them out.
"""

from __future__ import annotations

from typing import Any, Iterable

from connectors_sdk.models import Relationship


def detail(obj: Any) -> int:
    """How many fields of an object are filled in.

    A threat named inside another profile is sent with its name only; when its
    own profile arrives later in the run, the fuller version must still be sent,
    even if Cyble has no description for it.
    """
    if hasattr(obj, "model_dump"):
        values = obj.model_dump().values()
    else:  # a stix2 object
        values = [obj[key] for key in obj]
    return sum(1 for value in values if value not in (None, "", [], {}))


class SentObjects:
    """Objects already handed to OpenCTI during this run."""

    def __init__(self) -> None:
        self._sent: dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._sent)

    def select_new(self, objects: Iterable[Any]) -> list[Any]:
        """The objects not sent yet in this run, plus what they need.

        An object is new when its ID was not sent, or when only a less
        detailed version was. A new relationship keeps its source and target
        in the same bundle, so OpenCTI never waits on a missing reference.
        """
        best: dict[str, tuple[Any, int]] = {}
        for obj in objects:
            score = detail(obj)
            current = best.get(obj.id)
            if current is None or score > current[1]:
                best[obj.id] = (obj, score)

        selected: dict[str, Any] = {}
        for object_id, (obj, score) in best.items():
            if score > self._sent.get(object_id, -1):
                selected[object_id] = obj

        for obj in list(selected.values()):
            if isinstance(obj, Relationship):
                for end in (obj.source, obj.target):
                    if end.id not in selected:
                        selected[end.id] = best.get(end.id, (end, 0))[0]

        for object_id, obj in selected.items():
            self._sent[object_id] = max(self._sent.get(object_id, -1), detail(obj))
        return list(selected.values())
