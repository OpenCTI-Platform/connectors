"""Parsing of a CPE 2.3 formatted string, including escaped colons."""

from unittest.mock import MagicMock

import pytest
from cpe.connector import CPEConnector

ESCAPED_COLON_CPE = (
    r"cpe:2.3:a:bepopapp:like4like\:get_instagram_likes:2.1.5:*:*:*:*:android:*:*"
)


def _connector() -> CPEConnector:
    """Build a CPEConnector with every external dependency mocked."""
    config = MagicMock()
    config.cpe.base_url = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    config.cpe.api_key.get_secret_value.return_value = "api-key"
    return CPEConnector(config=config, helper=MagicMock())


class TestSplitCpe:
    def test_splits_on_every_separator(self):
        assert CPEConnector._split_cpe(
            "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"
        ) == [
            "cpe",
            "2.3",
            "a",
            "apache",
            "http_server",
            "2.4.1",
            "*",
            "*",
            "*",
            "*",
            "*",
            "*",
            "*",
        ]

    def test_does_not_split_on_an_escaped_colon(self):
        fields = CPEConnector._split_cpe(ESCAPED_COLON_CPE)

        assert len(fields) == 13
        assert fields[4] == r"like4like\:get_instagram_likes"
        assert fields[5] == "2.1.5"

    def test_escaped_backslash_before_a_separator_still_splits(self):
        fields = CPEConnector._split_cpe(r"cpe:2.3:a:vendor:prod\\:1.0:*:*:*:*:*:*:*")

        assert fields[4] == "prod\\\\"
        assert fields[5] == "1.0"


class TestUnescapeCpeField:
    @pytest.mark.parametrize(
        "field, expected",
        [
            ("plain", "plain"),
            (r"like4like\:get", "like4like:get"),
            (r"a\\b", "a\\b"),
            (r"1.0\-beta", "1.0-beta"),
            ("", ""),
        ],
    )
    def test_removes_escapes(self, field, expected):
        assert CPEConnector._unescape_cpe_field(field) == expected


class TestGetCpeInfos:
    def test_plain_cpe(self):
        connector = _connector()

        infos = connector._get_cpe_infos(
            "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"
        )

        assert infos == {
            "is_hardware": False,
            "vendor": "apache",
            "name": "http server",
            "version": "2.4.1",
            "language": "",
        }
        connector.helper.log_error.assert_not_called()

    def test_escaped_colon_keeps_the_fields_aligned(self):
        """A colon escaped in the product must not shift version and language."""
        connector = _connector()

        infos = connector._get_cpe_infos(ESCAPED_COLON_CPE)

        assert infos["vendor"] == "bepopapp"
        assert infos["name"] == "like4like:get instagram likes"
        assert infos["version"] == "2.1.5"
        assert infos["language"] == ""
        connector.helper.log_error.assert_not_called()

    def test_hardware_cpe(self):
        infos = _connector()._get_cpe_infos("cpe:2.3:h:cisco:router:1.0:*:*:*:*:*:*:*")

        assert infos["is_hardware"] is True

    def test_language_is_standardized(self):
        connector = _connector()

        infos = connector._get_cpe_infos(
            "cpe:2.3:a:vendor:product:1.0:*:*:es-es:*:*:*:*"
        )

        assert infos["language"] == "es-ES"
        connector.helper.log_error.assert_not_called()

    def test_invalid_language_is_logged_and_left_empty(self):
        connector = _connector()

        infos = connector._get_cpe_infos(
            "cpe:2.3:a:vendor:product:1.0:*:*:not a language:*:*:*:*"
        )

        assert infos["language"] == ""
        connector.helper.log_error.assert_called_once()


class TestJsonToStixEscapedColon:
    def test_software_keeps_the_version_of_a_product_with_an_escaped_colon(self):
        connector = _connector()
        page = {
            "resultsPerPage": 1,
            "products": [
                {
                    "cpe": {
                        "cpeName": ESCAPED_COLON_CPE,
                        "deprecated": False,
                        "titles": [
                            {"lang": "en", "title": "Like4Like: Get Instagram Likes"}
                        ],
                    }
                }
            ],
        }

        objects = connector._json_to_stix(page)

        assert len(objects) == 1
        assert objects[0].cpe == ESCAPED_COLON_CPE
        assert objects[0].vendor == "bepopapp"
        assert objects[0].version == "2.1.5"
        connector.helper.log_error.assert_not_called()
