"""Bounded progress receipts for a claims window that cannot yet advance."""

from datetime import datetime, timezone
from typing import Any, Literal


class RecoveryStateError(ValueError):
    """An active recovery window cannot be safely interpreted."""


class RecoveryCapacityError(RecoveryStateError):
    """The recovery window has more claims than its receipt limit."""


def _is_sha256_hex(value: Any) -> bool:
    """Accept the canonical lowercase SHA-256 digests produced by this connector."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _timestamp(value: Any, field: Literal["start", "end"]) -> datetime:
    input_type = type(value).__name__
    try:
        if isinstance(value, str):
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            value = datetime.fromisoformat(value)
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise ValueError
        return value.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError) as error:
        raise RecoveryStateError(
            f"Invalid recovery window {field} timestamp: {input_type}"
        ) from error


class RecoveryState:
    """Content-free, non-evicting receipts for one pinned collection window."""

    def __init__(self, namespace: str, start: datetime, end: datetime, limit: int):
        if not _is_sha256_hex(namespace):
            raise RecoveryStateError("Invalid recovery namespace")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise RecoveryStateError("Invalid recovery receipt limit")
        self.start = _timestamp(start, "start")
        self.end = _timestamp(end, "end")
        if self.start > self.end:
            raise RecoveryStateError("Invalid recovery window bounds")
        self.namespace = namespace
        self.limit = limit
        self.phase = "collect"
        self.resweep_required = False
        self.prioritize_pending = False
        self._receipts: dict[str, dict[str, str]] = {}

    @classmethod
    def create(
        cls, namespace: str, start: datetime, end: datetime, limit: int
    ) -> "RecoveryState":
        return cls(namespace, start, end, limit)

    @classmethod
    def load(cls, raw: Any, namespace: str, limit: int) -> "RecoveryState | None":
        """Load a bounded recovery snapshot, rejecting invalid persisted state.

        ``raw`` is None or a dict with a lowercase SHA-256 ``namespace``,
        timezone-aware ``start`` and ``end`` timestamps, a ``phase`` of
        ``collect`` or ``refresh``, and ``receipts`` mapping lowercase SHA-256
        keys to dicts with a lowercase SHA-256 ``fingerprint`` and ``phase``.
        An optional boolean ``resweep_required`` records an unfinished rescan;
        legacy refresh states without it require a rescan.
        Timestamps are normalized to UTC. Invalid bounds, digests, phases, or
        receipts fail closed; receipts exceeding ``limit`` raise a capacity error.
        A namespace change retains the bounds but resets validated receipts and phase.
        """
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise RecoveryStateError("Invalid recovery state")
        original_namespace = raw.get("namespace")
        if not _is_sha256_hex(original_namespace):
            raise RecoveryStateError("Invalid persisted recovery namespace")
        recovery = cls(original_namespace, raw.get("start"), raw.get("end"), limit)
        if not _is_sha256_hex(namespace):
            raise RecoveryStateError("Invalid recovery namespace")
        phase = raw.get("phase")
        receipts = raw.get("receipts")
        if phase not in ("collect", "refresh") or not isinstance(receipts, dict):
            raise RecoveryStateError("Invalid recovery phase or receipts")
        resweep_required = raw.get("resweep_required", phase == "refresh")
        if not isinstance(resweep_required, bool):
            raise RecoveryStateError("Invalid recovery resweep requirement")
        prioritize_pending = raw.get("prioritize_pending", False)
        if not isinstance(prioritize_pending, bool):
            raise RecoveryStateError("Invalid recovery retry priority")
        if len(receipts) > limit:
            raise RecoveryCapacityError("Recovery receipt limit exceeded")
        for key, receipt in receipts.items():
            if (
                not _is_sha256_hex(key)
                or not isinstance(receipt, dict)
                or not _is_sha256_hex(receipt.get("fingerprint"))
                or receipt.get("phase") not in ("collect", "refresh")
                or (phase == "collect" and receipt["phase"] != "collect")
            ):
                raise RecoveryStateError("Invalid recovery receipt")
            recovery._receipts[key] = {
                "fingerprint": receipt["fingerprint"],
                "phase": receipt["phase"],
            }
        recovery.phase = phase
        recovery.resweep_required = resweep_required
        recovery.prioritize_pending = prioritize_pending
        if original_namespace != namespace:
            return cls(namespace, recovery.start, recovery.end, limit)
        return recovery

    def matches(self, key: str, fingerprint: str) -> bool:
        receipt = self._receipts.get(key)
        return bool(
            receipt
            and receipt["phase"] == self.phase
            and receipt["fingerprint"] == fingerprint
        )

    def validate_stage(self, fingerprints: dict[str, str]) -> None:
        """Validate receipt updates without changing recovery progress."""
        if not isinstance(fingerprints, dict) or any(
            not _is_sha256_hex(key) or not _is_sha256_hex(fingerprint)
            for key, fingerprint in fingerprints.items()
        ):
            raise RecoveryStateError("Invalid delivered recovery receipt")
        new_count = sum(key not in self._receipts for key in fingerprints)
        if len(self._receipts) + new_count > self.limit:
            raise RecoveryCapacityError("Recovery receipt limit exceeded")

    def stage(self, fingerprints: dict[str, str]) -> None:
        """Record delivered claims atomically; never evict recovery progress."""
        self.validate_stage(fingerprints)
        self._receipts.update(
            {
                key: {"fingerprint": fingerprint, "phase": self.phase}
                for key, fingerprint in fingerprints.items()
            }
        )

    def begin_refresh(self) -> None:
        self.phase = "refresh"

    def export(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "phase": self.phase,
            "resweep_required": self.resweep_required,
            "prioritize_pending": self.prioritize_pending,
            "receipts": {key: dict(value) for key, value in self._receipts.items()},
        }
