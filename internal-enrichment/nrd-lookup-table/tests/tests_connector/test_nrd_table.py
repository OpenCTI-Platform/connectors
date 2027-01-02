"""Tests of the table lookup and of the download logic."""

import pytest
from conftest import FakeServer, make_table
from nrd_table import NrdTables, in_table, load_table, registered_domain


def three_tables(in_7: str, in_30: str, in_60: str) -> FakeServer:
    return FakeServer(
        {7: make_table(in_7), 30: make_table(in_30), 60: make_table(in_60)}
    )


def bin_downloads(server: FakeServer) -> int:
    return sum(url.endswith(".bin") for url in server.requests)


def test_table_lists_its_domain_only():
    table = load_table(make_table("fresh-shop.com"))

    assert in_table("fresh-shop.com", table)
    assert not in_table("old-company.com", table)


@pytest.mark.parametrize(
    "name, expected",
    [
        ("fresh-shop.com", "fresh-shop.com"),
        ("Login.Fresh-Shop.com.", "fresh-shop.com"),
        ("a.b.example.co.uk", "example.co.uk"),
        ("co.uk", ""),
        ("printer.local", ""),
        ("10.1.2.3", ""),
        ("localhost", ""),
    ],
)
def test_registered_domain(name, expected):
    assert registered_domain(name) == expected


@pytest.mark.parametrize(
    "listed, expected",
    [
        (("a.com", "a.com", "a.com"), 7),
        (("b.com", "a.com", "a.com"), 30),
        (("a.com", "b.com", "a.com"), 60),
        (("a.com", "a.com", "b.com"), None),
    ],
)
def test_window_is_the_narrowest_that_lists_the_domain(listed, expected):
    assert NrdTables(fetch=three_tables(*listed)).window("a.com") == expected


def test_files_are_downloaded_once_until_they_change():
    server = three_tables("a.com", "a.com", "a.com")
    tables = NrdTables(fetch=server)

    tables.window("a.com")
    tables.window("a.com")
    tables._due = 0
    tables.window("a.com")

    assert bin_downloads(server) == 3

    server.tables[7] = make_table("b.com")
    tables._due = 0
    tables.window("a.com")

    assert bin_downloads(server) == 4


def test_previous_copy_is_used_when_a_refresh_fails():
    server = three_tables("a.com", "a.com", "a.com")
    tables = NrdTables(fetch=server)
    tables.window("a.com")

    server.fail = True
    tables._due = 0

    assert tables.window("a.com") == 7
    assert str(tables.error) == "unreachable"


def test_the_three_files_are_replaced_together():
    server = three_tables("old.com", "old.com", "old.com")
    unreachable = set()

    def fetch(url: str) -> bytes:
        if url.rsplit("/", 1)[1] in unreachable:
            raise OSError("unreachable")
        return server(url)

    tables = NrdTables(fetch=fetch)
    tables.window("old.com")
    server.tables = three_tables("new.com", "new.com", "new.com").tables
    unreachable.add("NRDS-60d.bin")
    tables._due = 0

    assert tables.window("old.com") == 7
    assert tables.window("new.com") is None

    unreachable.clear()
    tables._due = 0

    assert tables.window("new.com") == 7
    assert tables.error is None
    assert bin_downloads(server) == 6


def test_failure_without_a_copy_is_not_retried_at_once():
    server = three_tables("a.com", "a.com", "a.com")
    server.fail = True
    tables = NrdTables(fetch=server)

    with pytest.raises(OSError):
        tables.window("a.com")
    requests = len(server.requests)
    with pytest.raises(OSError):
        tables.window("a.com")

    assert len(server.requests) == requests


def test_checksum_mismatch_is_rejected():
    server = three_tables("a.com", "a.com", "a.com")

    def tampered(url: str) -> bytes:
        data = server(url)
        return data + b"x" if url.endswith(".bin") else data

    with pytest.raises(ValueError, match="checksum"):
        NrdTables(fetch=tampered).window("a.com")


@pytest.mark.parametrize("change", [lambda raw: raw[:-1], lambda raw: raw + b"x"])
def test_table_of_the_wrong_length_does_not_replace_the_copy(change):
    server = three_tables("a.com", "a.com", "a.com")
    tables = NrdTables(fetch=server)
    tables.window("a.com")

    server.tables[7] = change(make_table("b.com"))
    tables._due = 0

    assert tables.window("a.com") == 7
    assert isinstance(tables.error, ValueError)
