"""Tests for the resource loading of the PDF rendering."""

import http.server
import threading
from pathlib import Path

import pytest
from export_report_pdf.connector import Connector, ResourcesOnlyURLFetcher
from export_report_pdf.settings import ConnectorSettings


@pytest.fixture(name="resources")
def fixture_resources(tmp_path: Path) -> Path:
    resources = tmp_path / "resources"
    resources.mkdir()
    (resources / "font.otf").write_bytes(b"font")
    return resources


@pytest.fixture(name="outside_file")
def fixture_outside_file(tmp_path: Path) -> Path:
    outside_file = tmp_path / "outside.txt"
    outside_file.write_bytes(b"outside")
    return outside_file


@pytest.fixture(name="connector")
def fixture_connector(mock_config, mocked_helper) -> Connector:
    return Connector(config=ConnectorSettings(), helper=mocked_helper)


def test_fetcher_loads_bundled_resources_and_data_urls(resources: Path) -> None:
    fetcher = ResourcesOnlyURLFetcher(str(resources))
    assert fetcher.fetch((resources / "font.otf").as_uri()).read() == b"font"
    assert fetcher.fetch("data:text/plain;base64,aGk=").read() == b"hi"


def test_fetcher_refuses_file_outside_resources(
    resources: Path, outside_file: Path
) -> None:
    fetcher = ResourcesOnlyURLFetcher(str(resources))
    with pytest.raises(ValueError):
        fetcher.fetch(outside_file.as_uri())


def test_fetcher_refuses_traversal_and_symlink(
    resources: Path, outside_file: Path
) -> None:
    fetcher = ResourcesOnlyURLFetcher(str(resources))
    with pytest.raises(ValueError):
        fetcher.fetch(f"{resources.as_uri()}/../{outside_file.name}")
    with pytest.raises(ValueError):
        fetcher.fetch(f"{resources.as_uri()}/%2e%2e/{outside_file.name}")
    (resources / "link").symlink_to(outside_file)
    with pytest.raises(ValueError):
        fetcher.fetch((resources / "link").as_uri())


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:1/x",
        "https://example.com/x",
        "ftp://example.com/x",
        "file://remote.example/etc/hostname",
    ],
)
def test_fetcher_refuses_other_locations(resources: Path, url: str) -> None:
    with pytest.raises(ValueError):
        ResourcesOnlyURLFetcher(str(resources)).fetch(url)


def test_render_pdf_is_self_contained(connector: Connector) -> None:
    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        pdf = connector._render_pdf(
            f'<html><body><img src="http://127.0.0.1:{server.server_port}/logo.png">'
            "</body></html>"
        )
    finally:
        server.shutdown()
    assert pdf.startswith(b"%PDF")
    assert hits == []
