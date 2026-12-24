import asyncio
from unittest.mock import MagicMock

import pytest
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


_BANNER_STYLE = (
    "position: fixed; bottom: 0; left: 0; right: 0; z-index: 99999; "
    "background: #fff; padding: 16px; border-top: 1px solid #000"
)
_BANNER_TEXT = (
    "We use cookies to improve your experience. "
    "By continuing you agree to our use of cookies."
)


def _fixed_banner(buttons_html):
    return (
        f'<div id="cookie-notice" style="{_BANNER_STYLE}">'
        f"<p>{_BANNER_TEXT}</p>{buttons_html}</div>"
    )


def test_rfc_octi_0033_tst_001_page_without_consent_popup_is_not_clicked(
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


@pytest.mark.parametrize("label", ["OK", "Accept"])
def test_rfc_octi_0033_tst_005_ok_link_in_unknown_banner_is_not_clicked(
    chromium, autoconsent, local_server, fake_internet, connector, label
):
    """
    Test #6327:
        - a fixed banner of an unknown consent platform whose only control is a
          link "OK" or "Accept" that leaves the page
        - the link MUST NOT be clicked: the page read MUST be the start page and
          the banner MUST still be there, with no navigation blocked (the guard
          would hide a click)
    """
    _serve(
        local_server,
        "/start",
        "<title>start page</title>"
        + _fixed_banner(f'<a href="/other">{label}</a>')
        + "<p>Article text</p>",
    )
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/start")

    assert "/other" not in _requested_paths(local_server)
    assert "start page" in html
    assert "other page" not in html
    assert "cookie-notice" in html
    connector.helper.connector_logger.warning.assert_not_called()


def test_accept_only_consent_wall_is_left_visible(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that a consent wall offering only "Accept all":
        - MUST NOT be accepted: nothing is requested and the wall stays in the page
    """
    _serve(
        local_server,
        "/wall",
        "<title>wall</title>"
        + _fixed_banner("<button onclick=\"fetch('/accepted')\">Accept all</button>")
        + "<p>Article text</p>",
    )
    _serve(local_server, "/accepted", "")

    html = _fetch_through_worker(connector, "http://allowed.test/wall")

    assert "/accepted" not in _requested_paths(local_server)
    assert "cookie-notice" in html


def test_unknown_banner_is_answered_with_reject(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that the heuristic still runs in reject mode:
        - an unknown fixed banner offering "Reject all" and "Accept all"
        - "Reject all" MUST be clicked, "Accept all" MUST NOT
    """
    _serve(
        local_server,
        "/unknown",
        "<title>unknown</title>"
        + _fixed_banner(
            "<button onclick=\"fetch('/accepted')\">Accept all</button>"
            "<button onclick=\"fetch('/rejected'); "
            "document.getElementById('cookie-notice').remove()\">Reject all</button>"
        )
        + "<p>Article text</p>",
    )
    _serve(local_server, "/accepted", "")
    _serve(local_server, "/rejected", "")

    html = _fetch_through_worker(connector, "http://allowed.test/unknown")

    assert "/rejected" in _requested_paths(local_server)
    assert "/accepted" not in _requested_paths(local_server)
    assert "cookie-notice" not in html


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


def test_rfc_octi_0033_tst_006_consent_link_that_leaves_the_page_is_blocked(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test #6327:
        - /r redirects to /start, whose consent banner offers "Reject all" as a
          link to another page
        - the navigation MUST be refused: the page read MUST be /start, and one
          WARNING MUST name both URLs
    """
    local_server.routes["/r"] = (302, {"Location": "/start"}, b"")
    _serve(
        local_server,
        "/start",
        "<title>start page</title>"
        + _fixed_banner('<a href="/other">Reject all</a>')
        + "<p>Article text</p>",
    )
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/r")

    assert "start page" in html
    assert "other page" not in html
    warnings = [
        call
        for call in connector.helper.connector_logger.warning.call_args_list
        if call.args[0].startswith("Blocked a navigation")
    ]
    assert [call.kwargs["meta"] for call in warnings] == [
        {
            "start_url": "http://allowed.test/start",
            "blocked_url": "http://allowed.test/other",
        }
    ]


def test_rfc_octi_0033_tst_006_consent_link_after_www_redirect_is_blocked(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test #6327:
        - allowed.test redirects to www.allowed.test, whose consent banner offers
          "Reject all" as a link to another page
        - the guard MUST still be armed (same site): the navigation MUST be
          refused and one WARNING MUST name both URLs
    """
    local_server.routes["/r"] = (
        302,
        {"Location": "http://www.allowed.test/start"},
        b"",
    )
    _serve(
        local_server,
        "/start",
        "<title>start page</title>"
        + _fixed_banner('<a href="/other">Reject all</a>')
        + "<p>Article text</p>",
    )
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/r")

    assert "start page" in html
    assert "other page" not in html
    warnings = [
        call
        for call in connector.helper.connector_logger.warning.call_args_list
        if call.args[0].startswith("Blocked a navigation")
    ]
    assert [call.kwargs["meta"] for call in warnings] == [
        {
            "start_url": "http://www.allowed.test/start",
            "blocked_url": "http://www.allowed.test/other",
        }
    ]


def test_site_redirect_without_consent_popup_is_followed(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that a JavaScript redirect on a page with no consent popup:
        - MUST be followed, with no warning
    """
    _serve(
        local_server,
        "/start",
        "<title>start page</title>"
        "<script>setTimeout(() => location.href = '/other', 300)</script>",
    )
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/start")

    assert "other page" in html
    connector.helper.connector_logger.warning.assert_not_called()


def test_http_redirect_is_followed(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that an HTTP redirect of the site:
        - MUST be followed, with no warning
    """
    local_server.routes["/start"] = (302, {"Location": "/other"}, b"")
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/start")

    assert "other page" in html
    connector.helper.connector_logger.warning.assert_not_called()


def test_consent_popup_of_another_host_is_answered(
    chromium, autoconsent, local_server, fake_internet, connector
):
    """
    Test that a page the site sent us to on another host (a consent interstitial):
        - is not guarded: the navigation its consent answer makes MUST be followed
    """
    local_server.routes["/r"] = (
        302,
        {"Location": "http://other-allowed.test/start"},
        b"",
    )
    _serve(
        local_server,
        "/start",
        "<title>interstitial</title>"
        + _fixed_banner('<a href="/other">Reject all</a>')
        + "<p>Article text</p>",
    )
    _serve(local_server, "/other", "<title>other page</title>")

    html = _fetch_through_worker(connector, "http://allowed.test/r")

    assert "other page" in html
    connector.helper.connector_logger.warning.assert_not_called()


# (lifecycle, findCmpAttempts, done in the main frame, done in a subframe)
_DONE_CHECK_CASES = [
    ("nothingDetected", 1, True, True),
    ("done", 1, True, True),
    ("optOutFailed", 1, True, True),
    ("runningOptOut", 5, False, False),
    ("openPopupDetected", 5, False, False),
    ("cmpDetected", 5, False, False),
    ("started", 1, False, True),
    ("started", 2, True, True),
]


def test_consent_done_check_follows_autoconsent_lifecycle(chromium):
    """
    Test the done-check against a fake autoconsent state, in the main frame and
    in a subframe.
    """
    fake_state = (
        "([l, a]) => { window.autoconsentStandalone = { instance: "
        "{ state: { lifecycle: l, findCmpAttempts: a } } }; }"
    )

    async def scenario():
        async with main_module.async_playwright() as p:
            browser = await p.chromium.launch()
            page = await browser.new_page()
            await page.set_content('<iframe srcdoc="<p>frame</p>"></iframe>')
            await page.wait_for_function("window.frames.length === 1")
            subframe = page.frames[1]
            results = []
            for lifecycle, attempts, _, _ in _DONE_CHECK_CASES:
                row = []
                for frame in (page.main_frame, subframe):
                    await frame.evaluate(fake_state, [lifecycle, attempts])
                    row.append(
                        await frame.evaluate(main_module._AUTOCONSENT_DONE_SCRIPT)
                    )
                results.append(tuple(row))
            await browser.close()
            return results

    assert asyncio.run(scenario()) == [case[2:] for case in _DONE_CHECK_CASES]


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
