import struct
import zlib

import pytest
from automatio_client.png import MAX_SIDE, SIGNATURE, is_whole_png
from tests_connector.fake_api import PNG


def chunk(kind: bytes, data: bytes = b"") -> bytes:
    checksum = zlib.crc32(kind + data)
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)


def header(width=2, height=2, depth=8, color=2, interlace=0) -> bytes:
    return chunk(
        b"IHDR", struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, interlace)
    )


ROWS = (b"\x00" + b"\x10" * 6) * 2  # 2 x 2 pixels, RGB
DATA = chunk(b"IDAT", zlib.compress(ROWS))
END = chunk(b"IEND")


def test_whole_pictures():
    packed = zlib.compress(ROWS)

    assert is_whole_png(PNG)
    assert is_whole_png(SIGNATURE + header() + DATA + END)
    assert is_whole_png(
        SIGNATURE
        + header()
        + chunk(b"tEXt", b"a\x00b")
        + chunk(b"IDAT", packed[:5])
        + chunk(b"IDAT", packed[5:])
        + END
    )
    assert is_whole_png(
        SIGNATURE
        + header(width=9, height=1, depth=1, color=3)
        + chunk(b"PLTE", b"\x00" * 6)
        + chunk(b"IDAT", zlib.compress(b"\x00\xff\x80"))
        + END
    )


def test_a_picture_cut_anywhere_is_refused():
    assert not any(is_whole_png(PNG[:length]) for length in range(len(PNG)))


def test_a_changed_byte_is_refused():
    for position in range(len(PNG)):
        damaged = bytearray(PNG)
        damaged[position] ^= 0x40
        assert not is_whole_png(bytes(damaged))


@pytest.mark.parametrize(
    "content",
    [
        SIGNATURE + b"picture",
        SIGNATURE + END,
        SIGNATURE + header() + END,
        SIGNATURE + DATA + header() + END,
        SIGNATURE + header() + DATA + END + b"x",
        SIGNATURE + header() + DATA + chunk(b"tEXt") + DATA + END,
        SIGNATURE + header() + chunk(b"ABCD") + DATA + END,
        SIGNATURE + header() + chunk(b"IDAT", b"not zlib") + END,
        SIGNATURE + header() + chunk(b"IDAT", zlib.compress(ROWS[:-1])) + END,
        SIGNATURE + header() + chunk(b"IDAT", zlib.compress(ROWS + b"x")) + END,
        SIGNATURE + header() + chunk(b"IDAT", zlib.compress(ROWS)[:-2]) + END,
        SIGNATURE + header() + chunk(b"IDAT", zlib.compress(ROWS) + b"x") + END,
        SIGNATURE + header() + chunk(b"IDAT", zlib.compress(b"\x05" * 14)) + END,
        SIGNATURE + header(color=3) + DATA + END,
        SIGNATURE + header(color=5) + DATA + END,
        SIGNATURE + header(depth=4) + DATA + END,
        SIGNATURE + header(interlace=1) + DATA + END,
        SIGNATURE + header(width=0) + DATA + END,
        SIGNATURE + header(width=MAX_SIDE + 1) + DATA + END,
    ],
)
def test_what_is_not_a_whole_picture_is_refused(content):
    assert not is_whole_png(content)


def test_a_small_file_that_decodes_to_too_much_is_refused_early(monkeypatch):
    bomb = chunk(b"IDAT", zlib.compress(b"\x00" * 50_000_000))
    decoded = []
    real = zlib.decompressobj

    class Decoder:
        def __init__(self):
            self.inner = real()

        def decompress(self, *args):
            piece = self.inner.decompress(*args)
            decoded.append(len(piece))
            return piece

        def __getattr__(self, name):
            return getattr(self.inner, name)

    monkeypatch.setattr("automatio_client.png.zlib.decompressobj", Decoder)

    assert not is_whole_png(SIGNATURE + header() + bomb + END)
    assert sum(decoded) <= 65536
