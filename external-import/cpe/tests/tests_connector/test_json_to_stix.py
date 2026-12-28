"""Conversion of a NVD CPE API page into STIX Software objects."""

from unittest.mock import MagicMock

from cpe.connector import CPEConnector


def _connector() -> CPEConnector:
    """Build a CPEConnector with every external dependency mocked."""
    config = MagicMock()
    config.cpe.base_url = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    config.cpe.api_key.get_secret_value.return_value = "api-key"
    config.connector.duration_period.total_seconds.return_value = 3600
    return CPEConnector(config=config, helper=MagicMock())


def _product(cpe_name: str, title: str, deprecated: bool = False) -> dict:
    return {
        "cpe": {
            "cpeName": cpe_name,
            "deprecated": deprecated,
            "titles": [{"lang": "en", "title": title}],
        }
    }


PRODUCTS = [
    _product("cpe:2.3:a:vendor:alpha:1.0:*:*:*:*:*:*:*", "Vendor Alpha 1.0"),
    _product("cpe:2.3:a:vendor:beta:2.0:*:*:*:*:*:*:*", "Vendor Beta 2.0"),
    _product("cpe:2.3:a:vendor:gamma:3.0:*:*:*:*:*:*:*", "Vendor Gamma 3.0"),
]


class TestJsonToStix:
    def test_converts_every_product_when_counts_match(self):
        connector = _connector()

        objects = connector._json_to_stix(
            {"resultsPerPage": 3, "totalResults": 3, "products": PRODUCTS}
        )

        assert [obj.cpe for obj in objects] == [
            product["cpe"]["cpeName"] for product in PRODUCTS
        ]
        connector.helper.connector_logger.warning.assert_not_called()

    def test_results_per_page_greater_than_products(self):
        """NVD can announce more records than it returns on the last page (#8767)."""
        connector = _connector()

        objects = connector._json_to_stix(
            {"resultsPerPage": 8, "totalResults": 8, "products": PRODUCTS}
        )

        assert [obj.name for obj in objects] == [
            "Vendor Alpha 1.0",
            "Vendor Beta 2.0",
            "Vendor Gamma 3.0",
        ]
        connector.helper.connector_logger.warning.assert_called_once()
        meta = connector.helper.connector_logger.warning.call_args.args[1]
        assert meta == {"results_per_page": 8, "products": 3}

    def test_page_without_products(self):
        connector = _connector()

        assert connector._json_to_stix({"resultsPerPage": 0, "products": []}) == []
        connector.helper.connector_logger.warning.assert_not_called()

    def test_skips_deprecated_and_hardware_cpes(self):
        connector = _connector()
        products = [
            _product("cpe:2.3:h:vendor:router:1.0:*:*:*:*:*:*:*", "Router"),
            _product("cpe:2.3:a:vendor:old:1.0:*:*:*:*:*:*:*", "Old", deprecated=True),
            PRODUCTS[0],
        ]

        objects = connector._json_to_stix({"resultsPerPage": 3, "products": products})

        assert [obj.name for obj in objects] == ["Vendor Alpha 1.0"]
