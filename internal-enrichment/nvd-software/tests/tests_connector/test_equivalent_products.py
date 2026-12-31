"""Tests of the products that NVD has under several names."""

import pytest
from conftest import (
    build_cve,
    build_match,
    build_message,
    build_processor,
    build_record,
)
from connector.equivalent_products import (
    SAME_PRODUCTS,
    SAME_PRODUCTS_SINCE,
    get_equivalents,
)
from connector.product_resolver import resolve_products
from nvd_client import Product

ALL = ":*:*:*:*:*:*:*"


def labels(products):
    return [product.label for product in products]


def test_a_product_should_be_in_one_group_only():
    names = [name for group in SAME_PRODUCTS for name in group]
    names += SAME_PRODUCTS_SINCE
    assert len(names) == len(set(names))
    assert all(name.count(":") == 1 and name == name.lower() for name in names)


@pytest.mark.parametrize(
    "vendor, product, version, expected",
    [
        ("f5", "nginx", None, ["f5:nginx_open_source"]),
        ("f5", "nginx_open_source", "1.25", ["f5:nginx"]),
        (
            "mysql",
            "mysql",
            None,
            ["oracle:mysql", "oracle:mysql_server"],
        ),
        ("apache", "http_server", None, []),
        ("microsoft", "edge", None, ["microsoft:edge_chromium"]),
        ("microsoft", "edge", "120.0.1", ["microsoft:edge_chromium"]),
        ("microsoft", "edge", "44.18362", []),  # before Chromium
        ("microsoft", "edge_chromium", "120.0.1", ["microsoft:edge"]),
        ("microsoft", "edge_chromium", None, []),  # not the versions before Chromium
    ],
)
def test_get_equivalents(vendor, product, version, expected):
    assert labels(get_equivalents(Product("a", vendor, product), version)) == expected


def test_the_same_software_with_two_vendors_should_not_be_ambiguous():
    records = [build_record("redis:redis:7.0.0"), build_record("redislabs:redis:5.0.0")]
    resolution = resolve_products(records, "Redis", None)
    assert labels(resolution.products) == ["redis:redis", "redislabs:redis"]
    # Another vendor remains ambiguous
    records.append(build_record("other:redis:1"))
    assert resolve_products(records, "Redis", None).ambiguous


@pytest.mark.parametrize(
    "software",
    [
        {"name": "SharePoint Server 2016", "vendor": "Microsoft"},
        {"name": "x", "cpe": f"cpe:2.3:a:microsoft:sharepoint_server:2016{ALL}"},
    ],
)
def test_all_the_names_should_be_searched_with_the_same_version(software):
    processor = build_processor()
    records = [
        build_record("microsoft:sharepoint_server:2016"),
        build_record("microsoft:sharepoint_enterprise_server:2016"),
    ]
    processor.client.search_cpes.return_value = records
    processor.client.get_cpes.return_value = records[:1]
    names = {
        "sharepoint_server": "CVE-2024-38094",
        "sharepoint_enterprise_server": "CVE-2019-0604",
    }
    processor.client.get_cves_by_version.side_effect = lambda cpe, since: [
        build_cve(
            names[cpe.product.product],
            build_match(f"microsoft:{cpe.product.product}:2016"),
        )
    ]
    data = processor.collect(build_message(**software))
    assert [cpe.name for cpe in data.target.cpes] == [
        f"cpe:2.3:a:microsoft:{name}:2016{ALL}" for name in names
    ]
    assert {cve.id for cve in data.cves} == set(names.values())


def test_a_version_known_with_another_name_should_not_be_a_branch():
    processor = build_processor()
    dictionary = {
        "cpe:2.3:a:oracle:mysql": ["oracle:mysql:8.4.1", "oracle:mysql:8.4.2"],
        "cpe:2.3:a:oracle:mysql_server": ["oracle:mysql_server:8.4"],
    }
    processor.client.get_cpes.side_effect = lambda match_string: [
        build_record(cpe) for cpe in dictionary.get(match_string, [])
    ]
    data = processor.collect(
        build_message(name="x", cpe=f"cpe:2.3:a:oracle:mysql:8.4{ALL}")
    )
    assert data.target.branch_versions == []
    assert [record.cpe.version for record in data.target.records] == ["8.4"]
    processor.client.get_cves_by_product.assert_not_called()
    assert processor.warnings == []


def test_a_branch_can_be_known_with_another_name_only():
    processor = build_processor()
    dictionary = {
        "mysql": [build_record("oracle:mysql:5.7.1")],
        "mysql_server": [
            build_record("oracle:mysql_server:8.4.0"),
            build_record("oracle:mysql_server:8.4.2"),
        ],
    }
    processor.client.get_cpes.side_effect = lambda match_string: (
        []
        if match_string.endswith(ALL)
        else (
            dictionary.get(match_string.rsplit(":", 1)[1], [])
            if "oracle" in match_string
            else []
        )
    )
    processor.client.get_cves_by_product.side_effect = lambda product, since: (
        [build_cve("CVE-1", build_match("oracle:mysql_server:8.4.2"))]
        if product.product == "mysql_server"
        else []
    )
    data = processor.collect(
        build_message(name="x", cpe=f"cpe:2.3:a:oracle:mysql:8.4{ALL}")
    )
    assert data.target.branch_versions == ["8.4.0", "8.4.2"]
    assert [cve.id for cve in data.cves] == ["CVE-1"]
