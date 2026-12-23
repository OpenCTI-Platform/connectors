"""Send each object at most once per run, unless its content changes.

Many IOCs name the same malware or actor, and with it the same targets and
links. Object IDs are deterministic, so OpenCTI would merge the repeats anyway,
but each repeat still costs a trip through its queue. This keeps them out.
"""

from __future__ import annotations

import json
from typing import Any, Iterable

from connectors_sdk.models import Relationship

# Set again on every conversion, so they never mark a real change.
_VOLATILE = ("created", "modified")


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


def fingerprint(obj: Any) -> str:
    """The object's STIX content, without the fields set at conversion time."""
    stix = obj.to_stix2_object() if hasattr(obj, "to_stix2_object") else obj
    content = json.loads(stix.serialize())
    for key in _VOLATILE:
        content.pop(key, None)
    return json.dumps(content, sort_keys=True)


class SentObjects:
    """Objects already handed to OpenCTI during this run."""

    def __init__(self) -> None:
        # ID -> (detail, fingerprint) of the version sent.
        self._sent: dict[str, tuple[int, str]] = {}

    def __len__(self) -> int:
        return len(self._sent)

    def select_new(self, objects: Iterable[Any]) -> list[Any]:
        """The objects not sent yet in this run, plus what they need.

        An object is new when its ID was not sent, or when its content changed
        and it is at least as detailed as the version sent: an IOC seen again
        with a new score is sent again, while a name-only copy of a threat never
        replaces its profiled version. Within a batch, the most detailed
        version wins, and the later one on a tie. A new relationship keeps its
        source and target in the same bundle, so OpenCTI never waits on a
        missing reference.
        """
        best: dict[str, tuple[Any, int]] = {}
        for obj in objects:
            score = detail(obj)
            current = best.get(obj.id)
            if current is None or score >= current[1]:
                best[obj.id] = (obj, score)

        selected: dict[str, tuple[Any, int, str]] = {}
        for object_id, (obj, score) in best.items():
            content = fingerprint(obj)
            sent = self._sent.get(object_id)
            if sent is None or (content != sent[1] and score >= sent[0]):
                selected[object_id] = (obj, score, content)

        for obj, _, _ in list(selected.values()):
            if isinstance(obj, Relationship):
                for end in (obj.source, obj.target):
                    if end.id not in selected:
                        end_obj, end_score = best.get(end.id, (end, detail(end)))
                        selected[end.id] = (end_obj, end_score, fingerprint(end_obj))

        for object_id, (_, score, content) in selected.items():
            sent = self._sent.get(object_id)
            if sent is None or score >= sent[0]:
                self._sent[object_id] = (score, content)
        return [obj for obj, _, _ in selected.values()]
