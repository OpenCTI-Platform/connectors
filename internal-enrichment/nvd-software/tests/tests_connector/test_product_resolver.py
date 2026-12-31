"""Tests of the product resolution."""

import pytest
from conftest import build_record
from connector.product_resolver import resolve_products, split_trailing_version


def labels(products):
    return [product.label for product in products]


@pytest.mark.parametrize(
    "name, vendor",
    [
        ("Microsoft SharePoint", None),
        ("SharePoint", "Microsoft"),
        ("SharePoint", "Microsoft Corporation"),
    ],
)
def test_a_generic_name_should_give_the_family_of_the_vendor(
    sharepoint_records, name, vendor
):
    resolution = resolve_products(sharepoint_records, name, vendor)
    assert not resolution.is_exact
    assert labels(resolution.products) == [
        "microsoft:sharepoint_foundation",
        "microsoft:sharepoint_server",
        "microsoft:office_sharepoint_server",
    ]


@pytest.mark.parametrize(
    "name", ["SharePoint Server", "microsoft sharepoint_server", "sharepoint_server"]
)
def test_an_exact_name_should_give_one_product(sharepoint_records, name):
    resolution = resolve_products(sharepoint_records, name, None)
    assert resolution.is_exact
    assert labels(resolution.products) == ["microsoft:sharepoint_server"]


def test_another_vendor_should_be_refused(sharepoint_records):
    assert not resolve_products(sharepoint_records, "SharePoint", "Oracle").products


def test_a_name_shared_by_several_vendors_should_be_ambiguous():
    records = [build_record("one:portal:1"), build_record("two:portal:1")]
    resolution = resolve_products(records, "Portal", None)
    assert resolution.products == []
    assert labels(resolution.ambiguous) == ["one:portal", "two:portal"]
    assert labels(resolve_products(records, "Portal", "Two").products) == ["two:portal"]


def test_a_product_with_only_deprecated_entries_should_be_ignored():
    records = [build_record("v:tool:1", deprecated=True)]
    assert not resolve_products(records, "Tool", None).products


def test_the_vendor_in_the_name_should_win_over_an_exact_name():
    records = [
        build_record("microsoft:office_word:2016"),
        build_record("other:microsoft_word:1"),
    ]
    resolution = resolve_products(records, "Microsoft Word", None)
    assert labels(resolution.products) == ["microsoft:office_word"]


def test_symbols_should_be_kept():
    records = [build_record("v:notepad\\+\\+:1"), build_record("v:notepad:1")]
    assert labels(resolve_products(records, "Notepad++", "V").products) == [
        "v:notepad++"
    ]


@pytest.mark.parametrize(
    "name, expected",
    [
        ("SharePoint Server 2019", ("SharePoint Server", "2019")),
        ("SharePoint Server 2013 SP1", ("SharePoint Server", "2013 SP1")),
        ("apache http_server v2.4.49", ("apache http_server", "2.4.49")),
        ("SharePoint", ("SharePoint", None)),
        ("7-Zip", ("7-Zip", None)),
    ],
)
def test_split_trailing_version(name, expected):
    assert split_trailing_version(name) == expected
