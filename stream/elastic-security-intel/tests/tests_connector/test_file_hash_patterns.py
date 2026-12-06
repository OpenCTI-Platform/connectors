"""Tests for file hash extraction from STIX patterns in ``_convert_to_ecs_threat``."""

import pytest
from elastic_security_intel_connector.api_handler import ElasticApiHandler

OPENCTI_ID = "indicator--22222222-2222-4222-8222-222222222222"
HASHES = {
    "md5": "b4f6ed37b0af6222fcb281f01506ce8d",
    "sha1": "0a7c030ba42e04b4798c62151b73f31947632e37",
    "sha256": "0094c9465c7e996fad0b14db7e2b23132e8f1e114b22c98e0e265122a7507822",
    "sha512": "a" * 128,
}


@pytest.fixture
def handler(helper, config):
    return ElasticApiHandler(helper, config)


def _indicator(pattern):
    return {
        "id": OPENCTI_ID,
        "type": "indicator",
        "pattern_type": "stix",
        "pattern": pattern,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "id": OPENCTI_ID
            }
        },
    }


@pytest.mark.parametrize(
    "key, algo",
    [
        ("MD5", "md5"),
        ("'MD5'", "md5"),
        ("SHA1", "sha1"),
        ("'SHA1'", "sha1"),
        ("'SHA-1'", "sha1"),
        ("SHA256", "sha256"),
        ("'SHA256'", "sha256"),
        ("'SHA-256'", "sha256"),
        ("SHA512", "sha512"),
        ("'SHA512'", "sha512"),
        ("'SHA-512'", "sha512"),
    ],
)
def test_file_hash_pattern_is_extracted(handler, key, algo):
    pattern = f"[file:hashes.{key} = '{HASHES[algo]}']"

    doc = handler._convert_to_ecs_threat(_indicator(pattern))

    indicator = doc["threat"]["indicator"]
    assert indicator["type"] == "file"
    assert indicator["file"]["hash"] == {algo: HASHES[algo]}
    assert doc["related"]["hash"] == [HASHES[algo]]


def test_file_hash_pattern_with_several_hashes(handler):
    pattern = (
        f"[file:hashes.'MD5' = '{HASHES['md5']}' "
        f"OR file:hashes.'SHA-256' = '{HASHES['sha256']}']"
    )

    doc = handler._convert_to_ecs_threat(_indicator(pattern))

    assert doc["threat"]["indicator"]["file"]["hash"] == {
        "md5": HASHES["md5"],
        "sha256": HASHES["sha256"],
    }
