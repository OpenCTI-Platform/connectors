from unittest.mock import MagicMock

import pytest
from qradar import QRadarConnector

HASHES = {
    "MD5": "b4f6ed37b0af6222fcb281f01506ce8d",
    "SHA-1": "0a7c030ba42e04b4798c62151b73f31947632e37",
    "SHA-256": "0094c9465c7e996fad0b14db7e2b23132e8f1e114b22c98e0e265122a7507822",
    "SHA-512": "a" * 128,
}
EXPECTED_TYPES = {
    "MD5": "file-md5",
    "SHA-1": "file-sha1",
    "SHA-256": "file-sha256",
    "SHA-512": "file-sha512",
}


@pytest.fixture
def connector():
    connector = QRadarConnector.__new__(QRadarConnector)
    connector.helper = MagicMock()
    return connector


def _indicator(pattern):
    return {
        "id": "indicator--33333333-3333-4333-8333-333333333333",
        "type": "indicator",
        "pattern_type": "stix",
        "pattern": pattern,
    }


@pytest.mark.parametrize(
    "algo, quoted",
    [
        ("MD5", True),
        ("MD5", False),
        ("SHA-1", True),
        ("SHA-256", True),
        ("SHA-512", True),
    ],
)
def test_file_hash_indicator_is_processed(connector, algo, quoted):
    # Hyphenated keys are only valid STIX when quoted; MD5 works both ways.
    key = f"'{algo}'" if quoted else algo
    pattern = f"[file:hashes.{key} = '{HASHES[algo]}']"

    result = connector._process_indicator(_indicator(pattern))

    assert [(r["type"], r["value"]) for r in result] == [
        (EXPECTED_TYPES[algo], HASHES[algo])
    ]


def test_non_hash_indicator_is_still_processed(connector):
    result = connector._process_indicator(
        _indicator("[ipv4-addr:value = '198.51.100.42']")
    )

    assert [(r["type"], r["value"]) for r in result] == [("ipv4-addr", "198.51.100.42")]
