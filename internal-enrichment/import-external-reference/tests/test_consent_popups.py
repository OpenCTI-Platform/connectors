import asyncio
from unittest.mock import MagicMock

from connector_fixtures import main_module

_HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
}


def _serve(local_server, path, html):
    local_server.routes[path] = (200, _HTML_HEADERS, html.encode())


def _fetch_through_worker(connector, url):
    """Run the whole browser worker path for `url`: returns (html, error)."""
    connector.helper.connector_logger = MagicMock()

    async def scenario():
        result, error = None, None
        try:
            await connector._init_async()
            result = await connector._fetch_with_browser(url)
        except Exception as err:
            error = err
        finally:
            # `_cleanup` needs the queue `_init_async` creates: when init failed
            # before that, keep the real error instead of an AttributeError.
            if connector.task_queue is not None:
                try:
                    await connector._cleanup()
                except Exception as cleanup_err:
                    if error is None:
                        error = cleanup_err
        return result, error

    result, error = asyncio.run(scenario())
    assert error is None
    html, _ = result
    return html


def _requested_paths(local_server):
    return [path for _, path in local_server.requests]


def test_page_without_consent_popup_is_not_clicked(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test #6327:
        - a page with no consent popup, an article link "FABRIC TOKYO" and a
          button "OK" that would leave the page
        - nothing MUST be clicked, and the page read MUST be the requested one
    """
    _serve(
        local_server,
        "/183917",
        "<title>start page</title>"
        '<a href="/181610">FABRIC TOKYO</a>'
        "<button onclick=\"location.href='/clicked-ok'\">OK</button>",
    )
    _serve(local_server, "/181610", "<title>other article</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/183917")

    assert "start page" in html
    assert "other article" not in html
    assert "/181610" not in _requested_paths(local_server)
    assert "/clicked-ok" not in _requested_paths(local_server)


def test_onetrust_banner_is_answered_with_reject_all(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that autoconsent runs in the worker's pages:
        - a page with a OneTrust banner offering "Accept All" and "Reject All"
        - "Reject All" MUST be clicked, "Accept All" MUST NOT, and the page
          read MUST be the article without the banner
    """
    _serve(
        local_server,
        "/article",
        "<title>article</title>"
        '<div id="onetrust-banner-sdk"><p>We use cookies.</p>'
        '<button id="onetrust-accept-btn-handler" onclick="fetch(\'/accepted\')">'
        "Accept All</button>"
        '<button id="onetrust-reject-all-handler" '
        "onclick=\"fetch('/rejected'); this.parentElement.remove()\">"
        "Reject All</button></div>"
        "<p>Article text</p>",
    )
    _serve(local_server, "/accepted", "")
    _serve(local_server, "/rejected", "")

    html = _fetch_through_worker(connector, "http://allowed.test/article")

    assert "/rejected" in _requested_paths(local_server)
    assert "/accepted" not in _requested_paths(local_server)
    assert "Article text" in html
    assert "onetrust-banner-sdk" not in html


def test_missing_autoconsent_is_logged_and_pages_still_load(
    chromium, local_server, fake_internet, connector, monkeypatch
):
    """
    Test that a connector run without `npm ci`:
        - MUST log a WARNING naming the missing script
        - MUST still import the page, its consent popup left as is
    """
    missing = "/nonexistent/autoconsent.standalone.js"
    monkeypatch.setattr(main_module, "AUTOCONSENT_SCRIPT", missing)
    _serve(
        local_server,
        "/article",
        '<title>article</title><div id="onetrust-banner-sdk">We use cookies.</div>'
        "<p>Article text</p>",
    )

    html = _fetch_through_worker(connector, "http://allowed.test/article")

    assert "Article text" in html
    assert "onetrust-banner-sdk" in html
    warnings = connector.helper.connector_logger.warning.call_args_list
    assert any(
        call.kwargs.get("meta") == {"path": missing}
        and call.args[0].startswith("autoconsent is not installed")
        for call in warnings
    )
