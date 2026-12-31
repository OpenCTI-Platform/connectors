"""A check that a downloaded file is a whole PNG picture.

A signature alone lets a file through that was cut on the way, and it would be
attached to the observable as evidence. This reads the whole file, with the
standard library only, and never holds the decoded picture in memory.
"""

import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_SIDE = 8192
MAX_PIECE = 65536
# Color type: the number of samples per pixel and the bit depths the format allows.
COLOR_TYPES = {
    0: (1, (1, 2, 4, 8, 16)),
    2: (3, (8, 16)),
    3: (1, (1, 2, 4, 8)),
    4: (2, (8, 16)),
    6: (4, (8, 16)),
}


class _Rows:
    """The picture data, decoded in small pieces and counted, not kept."""

    def __init__(self, header: bytes) -> None:
        """Read the size and the format of the picture (the `IHDR` chunk)."""
        width, height, depth, color, compression, filtering, interlace = struct.unpack(
            ">IIBBBBB", header
        )
        samples, depths = COLOR_TYPES[color]
        if not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE):
            raise ValueError("size")
        # Interlaced pictures are valid, but Automatio does not make them.
        if depth not in depths or (compression, filtering, interlace) != (0, 0, 0):
            raise ValueError("format")
        # Every row starts with one byte that names its filter.
        self._row = 1 + (width * samples * depth + 7) // 8
        self._expected = self._row * height
        self._seen = 0
        self._decoder = zlib.decompressobj()

    def _count(self, piece: bytes) -> None:
        if max(piece[-self._seen % self._row :: self._row], default=0) > 4:
            raise ValueError("filter")
        self._seen += len(piece)
        if self._seen > self._expected:
            raise ValueError("too much data")

    def add(self, data: bytes | memoryview) -> None:
        """Decode the content of one `IDAT` chunk."""
        while data:
            self._count(self._decoder.decompress(data, MAX_PIECE))
            data = self._decoder.unconsumed_tail

    def complete(self) -> bool:
        """Whether every row is there, and the checksum of the data was right."""
        while piece := self._decoder.decompress(b"", MAX_PIECE):
            self._count(piece)
        return (
            self._seen == self._expected
            and self._decoder.eof
            and not self._decoder.unused_data
        )


def _check(content: bytes) -> bool:
    view = memoryview(content)
    position = len(SIGNATURE)
    rows: _Rows | None = None
    previous = b""
    palette = data_ended = False
    while True:
        length, kind = struct.unpack_from(">I4s", view, position)
        end = position + 8 + length
        (checksum,) = struct.unpack_from(">I", view, end)
        if zlib.crc32(view[position + 4 : end]) != checksum:
            return False
        data = view[position + 8 : end]
        position = end + 4
        data_ended = data_ended or (previous == b"IDAT" and kind != b"IDAT")
        if rows is None:
            if kind != b"IHDR":
                return False
            rows = _Rows(bytes(data))
            needs_palette = data[9] == 3
        elif kind == b"IDAT":
            if data_ended or (needs_palette and not palette):
                return False
            rows.add(data)
        elif kind == b"PLTE":
            palette = True
        elif kind == b"IEND":
            return length == 0 and position == len(view) and rows.complete()
        elif not kind[0] & 0x20:
            return False  # an unknown chunk a reader must not ignore
        previous = kind


def is_whole_png(content: bytes) -> bool:
    """Whether the bytes are one PNG picture, complete and not damaged."""
    if not content.startswith(SIGNATURE):
        return False
    try:
        return _check(content)
    except (struct.error, zlib.error, ValueError, KeyError):
        return False
