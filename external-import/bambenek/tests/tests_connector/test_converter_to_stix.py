from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from bambenek_connector.converter_to_stix import ConverterToStix

REF_URL = "http://osint.bambenekconsulting.com/manual/yoba.txt"
FETCH_DATE = datetime(2026, 12, 21)

DGA_COLLECTIONS = ["c2_dga", "c2_dga_high_conf"]

MALFORMED_ROWS = [
    pytest.param(
        f"yoba_fanclub_11_1.jpg,{{ioc}},Domain used by yoba,2026-12-21,{REF_URL}",
        "unexpected extra columns",
        id="extra-leading-column",
    ),
    pytest.param(
        "yoba_fanclub_11_1.jpg,{ioc},Domain used by yoba,2026-12-21",
        "invalid fetch date",
        id="extra-leading-column-without-url",
    ),
    pytest.param("{ioc},Domain used by yoba", "missing fetch date", id="two-columns"),
    pytest.param("{ioc}", "missing fetch date", id="one-column"),
    pytest.param(
        f"{{ioc}},Domain used by yoba,not-a-date,{REF_URL}",
        "invalid fetch date",
        id="unparseable-date",
    ),
    pytest.param(
        f"{{ioc}},Domain used by yoba,,{REF_URL}",
        "invalid fetch date",
        id="empty-date",
    ),
    pytest.param(
        f"{{ioc}},Domain used by yoba,{'9' * 30},{REF_URL}",
        "invalid fetch date",
        id="overflowing-date",
    ),
]


@pytest.fixture
def logger() -> Mock:
    return Mock(spec=["debug", "info", "warning", "error"])


@pytest.fixture
def converter(logger: Mock) -> ConverterToStix:
    return ConverterToStix(SimpleNamespace(connector_logger=logger))


@pytest.mark.parametrize("collection", DGA_COLLECTIONS)
@pytest.mark.parametrize(
    ("row", "label"),
    [
        pytest.param(
            f"bad.example,Domain used by yoba,2026-12-21,{REF_URL}",
            "yoba",
            id="four-columns",
        ),
        pytest.param(
            "bad.example,Domain used by yoba,2026-12-21", "yoba", id="three-columns"
        ),
        pytest.param(
            "bad.example,Domain used by yoba,2026-12-21,", "yoba", id="empty-url"
        ),
        pytest.param(
            f"bad.example,Domain used by yoba,2026-12-21,{REF_URL},",
            "yoba",
            id="trailing-comma",
        ),
        pytest.param(
            f'bad.example,"Domain used by yoba, variant 2",2026-12-21,{REF_URL}',
            "yoba, variant 2",
            id="quoted-comma",
        ),
    ],
)
def test_valid_domain_row_is_converted(
    converter: ConverterToStix, logger: Mock, collection: str, row: str, label: str
) -> None:
    indicator, observable, relationship = converter.convert_collection_to_stix(
        collection, [row]
    )

    assert indicator.type == "indicator"
    assert indicator.pattern == "[domain-name:value = 'bad.example']"
    assert indicator.labels == [label, collection]
    assert indicator.valid_from == FETCH_DATE
    assert observable.type == "domain-name"
    assert observable.value == "bad.example"
    assert relationship.relationship_type == "based-on"
    assert relationship.source_ref == indicator.id
    assert relationship.target_ref == observable.id
    logger.warning.assert_not_called()


@pytest.mark.parametrize("collection", DGA_COLLECTIONS)
@pytest.mark.parametrize(("malformed_row", "reason"), MALFORMED_ROWS)
def test_malformed_domain_row_is_skipped(
    converter: ConverterToStix,
    logger: Mock,
    collection: str,
    malformed_row: str,
    reason: str,
) -> None:
    stix_objects = converter.convert_collection_to_stix(
        collection,
        [
            f"before.example,Domain used by yoba,2026-12-21,{REF_URL}",
            malformed_row.format(ioc="silver-eagle-runs-698.dedyn.io"),
            f"after.example,Domain used by yoba,2026-12-21,{REF_URL}",
        ],
    )

    assert [obj.type for obj in stix_objects] == [
        "indicator",
        "domain-name",
        "relationship",
    ] * 2
    assert [obj.value for obj in stix_objects if obj.type == "domain-name"] == [
        "before.example",
        "after.example",
    ]
    logger.warning.assert_called_once()
    meta = logger.warning.call_args.kwargs["meta"]
    assert meta["collection"] == collection
    assert meta["reason"] == reason


@pytest.mark.parametrize(("malformed_row", "reason"), MALFORMED_ROWS)
def test_malformed_ip_row_is_skipped(
    converter: ConverterToStix, logger: Mock, malformed_row: str, reason: str
) -> None:
    stix_objects = converter.convert_collection_to_stix(
        "c2_ip",
        [
            f"192.0.2.1,IP used by yoba,2026-12-21,{REF_URL}",
            malformed_row.format(ioc="192.0.2.2"),
            "192.0.2.3,IP used by yoba,2026-12-21",
        ],
    )

    assert [obj.value for obj in stix_objects if obj.type == "ipv4-addr"] == [
        "192.0.2.1",
        "192.0.2.3",
    ]
    logger.warning.assert_called_once()
    assert logger.warning.call_args.kwargs["meta"]["reason"] == reason
