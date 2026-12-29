"""MITRE ATT&CK enterprise objects, exposed as a shared STIX memory store."""

import urllib.request
from collections.abc import Callable
from typing import Self

import stix2
from stix2 import Bundle, MemoryStore

from shared.mitre_attack_settings import MITRE_ATTACK_ENTERPRISE_URL, MitreAttackSettings
from shared.shared_memory_store import SharedStixMemoryStore

__all__ = ["MITRE_ATTACK_ENTERPRISE_URL", "MitreAttackSharedStixMemoryStore"]


def _download(url: str) -> str:
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
        return str(response.read().decode("utf-8"))


class MitreAttackSharedStixMemoryStore(SharedStixMemoryStore):
    """Holds the MITRE ATT&CK enterprise bundle, read at construction.

    The bundle comes from ``config.local_file_path`` when it is set (nothing is
    downloaded), else from ``config.bundle_url`` through ``fetch``. The whole
    bundle (tens of megabytes) is kept in memory: build one store per process.
    Construction raises if the source cannot be read or is not a valid STIX
    bundle; a bad local file never falls back to the URL."""

    def __init__(
        self, config: MitreAttackSettings, fetch: Callable[[str], str] = _download
    ) -> None:
        if config.local_file_path is not None:
            text = config.local_file_path.read_text(encoding="utf-8")
        else:
            text = fetch(config.bundle_url)
        bundle = stix2.parse(text, allow_custom=True)
        if not isinstance(bundle, Bundle):
            raise ValueError("MITRE ATT&CK content is not a STIX bundle")
        super().__init__(bundle)

    @classmethod
    def from_settings(
        cls, config: MitreAttackSettings, fetch: Callable[[str], str] = _download
    ) -> Self:
        return cls(config, fetch)

    def get_store(self) -> MemoryStore:
        return self._store
