"""Look a domain up in the NRD Lookup Table files."""

import hashlib
import json
import time
import urllib.request
from http.client import HTTPException

import tldextract

BASE_URL = "https://domainkits.com/nrd-lookup-table"
USER_AGENT = "opencti-connector-nrd-lookup-table/1.0"
WINDOWS = (7, 30, 60)
REFRESH_SECONDS = 6 * 3600
RETRY_SECONDS = 600
CONNECTION_ERRORS = (OSError, HTTPException)
DOWNLOAD_ERRORS = (*CONNECTION_ERRORS, ValueError, KeyError, TypeError)

_MASK = 0xFFFFFFFFFFFFFFFF
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registered_domain(name: str) -> str:
    """Return `example.co.uk` for `www.example.co.uk`.

    Local names, IP addresses and bare suffixes give an empty string.
    """
    host = name.strip().lower().rstrip(".")
    try:
        return _extract(host).top_domain_under_public_suffix.encode("idna").decode()
    except UnicodeError:
        return ""


def http_get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return response.read()


def _rotl(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (64 - bits))) & _MASK


def _siphash(data: bytes) -> int:
    """SipHash-2-4 with an all-zero key."""
    v0, v1 = 0x736F6D6570736575, 0x646F72616E646F6D
    v2, v3 = 0x6C7967656E657261, 0x7465646279746573

    def rounds(count: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(count):
            v0 = (v0 + v1) & _MASK
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = (v2 + v3) & _MASK
            v3 = _rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & _MASK
            v3 = _rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & _MASK
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    full = len(data) // 8 * 8
    words = [int.from_bytes(data[i : i + 8], "little") for i in range(0, full, 8)]
    words.append(int.from_bytes(data[full:], "little") | (len(data) & 0xFF) << 56)
    for word in words:
        v3 ^= word
        rounds(2)
        v0 ^= word
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


def _cells(layer: dict, digest: int) -> list[int]:
    segment = layer["seg"]
    first = (digest >> 32) * layer["nseg"] >> 32
    mix = digest * 0x9E3779B97F4A7C15 & _MASK
    return [(first + i) * segment + (mix >> 22 * i & (segment - 1)) for i in range(3)]


def load_table(raw: bytes) -> tuple[dict, memoryview]:
    """Split a table file into its JSON header line and its data, without a copy.

    Raises:
        ValueError: If the data is shorter or longer than the two layers.
    """
    end = raw.index(b"\n")
    header, body = json.loads(raw[:end]), memoryview(raw)[end + 1 :]
    expected = header["layer1"]["cells"] + (header["layer2"]["cells"] + 7) // 8
    if len(body) != expected:
        raise ValueError(f"table data has {len(body)} bytes instead of {expected}")
    return header, body


def in_table(domain: str, table: tuple[dict, memoryview]) -> bool:
    """Tell whether a loaded table lists the domain."""
    header, body = table
    layer1, layer2 = header["layer1"], header["layer2"]
    digest = _siphash(domain.encode())
    a, b, c = _cells(layer1, digest)
    fingerprint = ((digest ^ digest >> 29) * 0xBF58476D1CE4E5B9 & _MASK) >> 56
    if body[a] ^ body[b] ^ body[c] != fingerprint:
        return False
    odd = 0
    second = (digest ^ digest >> 31) * 0x94D049BB133111EB & _MASK
    for cell in _cells(layer2, second):
        odd ^= body[layer1["cells"] + cell // 8] >> (cell % 8)
    return bool(odd & 1)


class NrdTables:
    """The three table files, kept in memory and checked for a new version.

    They are replaced together, so the windows always come from the same refresh.
    """

    def __init__(self, fetch=http_get) -> None:
        self.error: Exception | None = None
        self._fetch = fetch
        self._files: dict[int, tuple[dict, memoryview]] = {}
        self._latest: dict[int, tuple[str, tuple[dict, memoryview]]] = {}
        self._due = 0.0

    def window(self, domain: str) -> int | None:
        """Return 7, 30 or 60, the narrowest window that lists the domain, or `None`.

        Without an earlier copy of the files, the error of the last download is
        raised: one of `DOWNLOAD_ERRORS`.
        """
        self._refresh()
        # A wider window includes the narrower ones, so a match has to be in the
        # wider tables too.
        match = None
        for days in reversed(WINDOWS):
            if not in_table(domain, self._files[days]):
                break
            match = days
        return match

    def _refresh(self) -> None:
        now = time.monotonic()
        if now >= self._due:
            try:
                for days in WINDOWS:
                    self._download(days)
                self._files = {days: self._latest[days][1] for days in WINDOWS}
                self.error = None
                self._due = now + REFRESH_SECONDS
            except DOWNLOAD_ERRORS as err:
                self.error = err.with_traceback(None)
                self._due = now + (REFRESH_SECONDS if self._files else RETRY_SECONDS)
        if self.error and not self._files:
            raise self.error.with_traceback(None)

    def _download(self, days: int) -> None:
        """Put the latest version of a table aside, unless it is already there."""
        url = f"{BASE_URL}/NRDS-{days}d"
        checksum = json.loads(self._fetch(f"{url}.json"))["sha256"]
        if days in self._latest and self._latest[days][0] == checksum:
            return
        raw = self._fetch(f"{url}.bin")
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise ValueError(f"checksum mismatch on the {days}-day table")
        self._latest[days] = checksum, load_table(raw)
