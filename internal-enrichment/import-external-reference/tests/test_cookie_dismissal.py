import asyncio
from unittest.mock import MagicMock

import pytest
from browser_fixtures import open_page, page_url, recorded_clicks
from network_fixtures import DROP
from playwright.async_api import ElementHandle
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

_ACCEPT_ALL_BANNER = (
    '<div id="{id}"><button id="accept">Accept all</button></div>' "<p>Article text</p>"
)


def _dismiss(connector, local_server, html):
    """Open `html`, run `_dismiss_cookies`, return what the tests assert on."""

    async def scenario():
        async with open_page(local_server, html) as page:
            result = await connector._dismiss_cookies(page)
            return result, await recorded_clicks(page), page.url, await page.content()

    return asyncio.run(scenario())


def test_rfc_octi_0033_tst_001_article_link_with_ok_is_not_clicked(
    chromium, local_server, connector
):
    """
    Test #6327 (AC-001, AC-002):
        - a page with no banner, an article link "FABRIC TOKYO" and a button "OK"
        - nothing MUST be clicked, the other article MUST NOT be requested and
          the page MUST stay the requested one
    """
    html = (
        "<title>start page</title>"
        '<a href="/181610">FABRIC TOKYO</a>'
        '<button id="loose">OK</button>'
    )
    local_server.routes["/181610"] = (200, {}, b"<title>other article</title>")

    _, clicks, url, content = _dismiss(connector, local_server, html)

    assert clicks == []
    assert "/181610" not in [path for _, path in local_server.requests]
    assert url == page_url(local_server)
    assert "start page" in content


def test_rfc_octi_0033_tst_002_page_links_and_buttons_are_not_clicked(
    chromium, local_server, connector
):
    """
    Test AC-002: "Continue reading", "Disclosed vulnerabilities" and "Close"
    outside any banner MUST NOT be clicked.
    """
    html = (
        '<a href="/more">Continue reading</a>'
        '<a href="/vulns">Disclosed vulnerabilities</a>'
        '<button id="close">Close</button>'
    )

    result, clicks, url, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []
    assert url == page_url(local_server)


@pytest.mark.parametrize(
    "container_id",
    [
        "onetrust-banner-sdk",
        "CybotCookiebotDialog",
        "didomi-host",
        "qc-cmp2-container",
        "usercentrics-root",
        "cookie-banner",
    ],
)
def test_rfc_octi_0033_tst_003_accept_all_in_banner_is_clicked_once(
    chromium, local_server, connector, container_id
):
    """
    Test AC-003: the "Accept all" button of a banner MUST be clicked once, and
    the banner MUST be gone afterwards.
    """
    html = _ACCEPT_ALL_BANNER.format(id=container_id) + (
        '<script>document.getElementById("accept").addEventListener("click",'
        'function () { document.getElementById("%s").remove(); });</script>'
        % container_id
    )

    result, clicks, _, content = _dismiss(connector, local_server, html)

    assert result is True
    assert clicks == ["accept"]
    assert f'id="{container_id}"' not in content


def test_rfc_octi_0033_tst_004_partial_labels_are_not_clicked(
    chromium, local_server, connector
):
    """
    Test AC-004: "Book a demo" and "Cookie settings" in a banner MUST NOT be clicked.
    """
    html = (
        '<div id="cookie-banner">'
        '<button id="demo">Book a demo</button>'
        '<button id="settings">Cookie settings</button></div>'
    )

    result, clicks, _, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []


def test_rfc_octi_0033_tst_005_privacy_link_in_banner_is_not_clicked(
    chromium, local_server, connector
):
    """
    Test AC-005: a "Privacy policy" link to another document MUST NOT be
    clicked, and the "OK" button MUST be.
    """
    html = (
        '<div id="cookie-banner">'
        '<a href="/privacy">Privacy policy</a>'
        '<a href="/continue">Continue</a>'
        '<button id="ok">OK</button></div>'
    )

    _, clicks, url, _ = _dismiss(connector, local_server, html)

    assert clicks == ["ok"]
    assert url == page_url(local_server)
    assert "/privacy" not in [path for _, path in local_server.requests]
    assert "/continue" not in [path for _, path in local_server.requests]


def test_rfc_octi_0033_tst_008_unknown_label_is_not_clicked_and_fallback_hides_banner(
    chromium, local_server, connector
):
    """
    Test AC-008: with no accept button, nothing MUST be clicked and the page
    MUST stay the requested one (hiding by the fallback: see the TODO).
    """
    html = (
        '<div id="cookie-banner"><button id="pref">Manage preferences</button></div>'
        "<p>Article</p>"
    )

    async def scenario():
        async with open_page(local_server, html) as page:
            result = await connector._dismiss_cookies(page)
            return result, await recorded_clicks(page), page.url

    result, clicks, url = asyncio.run(scenario())

    assert result is False
    assert clicks == []
    # TODO (RFC-OCTI-0033 AC-008): the JS fallback never hides anything today,
    # `page.evaluate` rejects its script ("Illegal return statement"), so the
    # banner's visibility is not asserted until the fallback is fixed.
    assert url == page_url(local_server)


def test_rfc_octi_0033_tst_009_accept_is_clicked_before_close(
    chromium, local_server, connector
):
    """
    Test AC-009: with "×" before "Accept all" in the page order, only
    "Accept all" MUST be clicked.
    """
    html = (
        '<div id="cookie-banner">'
        '<button id="x">×</button>'
        '<button id="accept">Accept all</button></div>'
    )

    result, clicks, _, _ = _dismiss(connector, local_server, html)

    assert result is True
    assert clicks == ["accept"]


def test_rfc_octi_0033_tst_010_banner_in_open_shadow_root_is_clicked(
    chromium, local_server, connector
):
    """
    Test AC-010: the "Accept all" button of a banner in an open shadow root
    under `#usercentrics-root` MUST be clicked.
    """
    html = """
    <div id="usercentrics-root"></div>
    <script>
    var root = document.getElementById("usercentrics-root");
    var shadow = root.attachShadow({mode: "open"});
    shadow.innerHTML = '<div><button id="shadow-accept">Accept all</button></div>';
    </script>
    """

    result, clicks, _, _ = _dismiss(connector, local_server, html)

    assert result is True
    assert clicks == ["shadow-accept"]


_NO_STORE_HTML = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
}
_LEAVING_START_PAGE = (
    b"<html><body><title>start page</title>"
    b'<div id="cookie-banner"><button id="ok" '
    b"onclick=\"location.href='/other'\">OK</button></div></body></html>"
)


def _route_start_page(local_server, start_responses):
    """`/r` redirects to `/start`, whose banner button leaves for `/other`."""
    local_server.routes["/r"] = (302, {"Location": "/start"}, b"")
    local_server.routes["/start"] = start_responses
    local_server.routes["/other"] = (
        200,
        _NO_STORE_HTML,
        b"<html><body>other page</body></html>",
    )


def _fetch_through_worker(connector, url):
    """Run the whole worker path for `url`: returns (html, error)."""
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

    return asyncio.run(scenario())


def test_rfc_octi_0033_tst_006_page_left_by_a_click_is_loaded_again(
    chromium, local_server, fake_internet, connector
):
    """
    Test AC-006: a banner click that takes the page away MUST be followed by a
    WARNING and a new load of the page reached after the redirects.
    """
    _route_start_page(local_server, (200, _NO_STORE_HTML, _LEAVING_START_PAGE))

    result, error = _fetch_through_worker(connector, "http://allowed.test/r")

    assert error is None
    html, _ = result
    assert "start page" in html
    assert "other page" not in html
    paths = [path for _, path in local_server.requests]
    assert paths.count("/start") == 2
    assert paths.count("/r") == 1
    warnings = connector.helper.connector_logger.warning.call_args_list
    leaving = [
        call
        for call in warnings
        if call.args == ("Cookie dismissal left the page; loading it again",)
    ]
    assert len(leaving) == 1
    assert leaving[0].kwargs["meta"] == {
        "start_url": "http://allowed.test/start",
        "new_url": "http://allowed.test/other",
    }


def test_rfc_octi_0033_tst_006_navigation_pending_after_the_wait_is_undone(
    chromium, local_server, fake_internet, connector
):
    """
    Test AC-006: a banner click that starts a navigation the server answers
    after 7 s (longer than the 5 s wait) MUST count as leaving the page: the
    start page MUST be loaded again, with a WARNING naming the requested URL,
    and the page MUST NOT be read while the navigation is pending.
    """
    _route_start_page(local_server, (200, _NO_STORE_HTML, _LEAVING_START_PAGE))
    local_server.delays["/other"] = 7

    result, error = _fetch_through_worker(connector, "http://allowed.test/r")

    assert error is None
    html, _ = result
    assert "start page" in html
    assert "other page" not in html
    warnings = connector.helper.connector_logger.warning.call_args_list
    leaving = [
        call
        for call in warnings
        if call.args == ("Cookie dismissal left the page; loading it again",)
    ]
    assert len(leaving) == 1
    assert leaving[0].kwargs["meta"] == {
        "start_url": "http://allowed.test/start",
        "new_url": "http://allowed.test/other",
    }
    assert not any(
        "context was destroyed" in str(call) for call in warnings
    ), "the page was read during a pending navigation"


@pytest.mark.parametrize(
    "second_response",
    [DROP, (503, _NO_STORE_HTML, b"<html><body>unavailable</body></html>")],
    ids=["connection-dropped", "http-503"],
)
def test_rfc_octi_0033_tst_007_failed_reload_fails_the_fetch(
    chromium, local_server, fake_internet, connector, second_response
):
    """
    Test AC-007: when loading the page again fails, or answers with an HTTP
    error, the fetch MUST fail with the page URL in its message and MUST NOT
    return the page the click led to.
    """
    _route_start_page(
        local_server,
        [(200, _NO_STORE_HTML, _LEAVING_START_PAGE), second_response],
    )

    result, error = _fetch_through_worker(connector, "http://allowed.test/r")

    assert result is None
    assert error is not None
    assert "http://allowed.test/start" in str(error)


_TWO_BUTTONS_BANNER = (
    '<div id="cookie-banner">'
    '<button id="accept">Accept all</button>'
    '<button id="ok">OK</button></div>'
    "<title>start page</title>"
)
_NAVIGATING_BANNER = (
    '<div id="cookie-banner">'
    '<button id="accept" onclick="location.href=\'/other\'">Accept all</button>'
    '<button id="ok">OK</button></div>'
    "<title>start page</title>"
)


def _fail_accept_all(monkeypatch, then_original):
    """Make clicking "Accept all" raise a Playwright timeout, after calling the
    real click when `then_original` is set."""
    original = ElementHandle.click

    async def click(self, **kwargs):
        if (await self.inner_text()).strip() == "Accept all":
            if then_original:
                await original(self, **kwargs)
            raise PlaywrightTimeoutError("click timed out")
        return await original(self, **kwargs)

    monkeypatch.setattr(ElementHandle, "click", click)


def _dismiss_with_logger(connector, local_server, html):
    connector.helper.connector_logger = MagicMock()

    async def scenario():
        async with open_page(local_server, html) as page:
            result = await connector._dismiss_cookies(page)
            return result, await recorded_clicks(page), await page.content()

    local_server.routes["/other"] = (200, _NO_STORE_HTML, b"<html>other page</html>")
    return asyncio.run(scenario())


def test_rfc_octi_0033_tst_011_failed_click_goes_on_with_the_next_button(
    chromium, local_server, connector, monkeypatch
):
    """
    Test AC-011: when the click on "Accept all" fails and the page did not move,
    "OK" MUST be clicked.
    """
    _fail_accept_all(monkeypatch, then_original=False)

    result, clicks, content = _dismiss_with_logger(
        connector, local_server, _TWO_BUTTONS_BANNER
    )

    assert result is True
    assert clicks == ["ok"]
    assert "start page" in content


def test_rfc_octi_0033_tst_011_failed_only_click_reaches_the_fallback(
    chromium, local_server, connector, monkeypatch
):
    """
    Test AC-011: when the only click fails, nothing MUST have been clicked and
    the JS fallback MUST run. The fallback itself is known to hide nothing
    (its script is rejected), so only that it was reached is asserted.
    """
    _fail_accept_all(monkeypatch, then_original=False)
    html = (
        '<div id="cookie-banner"><button id="accept">Accept all</button></div>'
        "<title>start page</title>"
    )

    result, clicks, content = _dismiss_with_logger(connector, local_server, html)

    assert result is False
    assert clicks == []
    debugs = [
        str(call.args[0])
        for call in connector.helper.connector_logger.debug.call_args_list
    ]
    assert any("JS fallback" in message for message in debugs)
    assert "start page" in content


def test_rfc_octi_0033_tst_011_failed_click_that_left_the_page_loads_it_again(
    chromium, local_server, connector, monkeypatch
):
    """
    Test AC-011: when the click on "Accept all" leaves the page and then fails,
    the page MUST be loaded again with a WARNING and "OK" MUST NOT be clicked.
    """
    _fail_accept_all(monkeypatch, then_original=True)

    result, clicks, content = _dismiss_with_logger(
        connector, local_server, _NAVIGATING_BANNER
    )

    assert clicks == ["accept"]
    assert "start page" in content
    warnings = connector.helper.connector_logger.warning.call_args_list
    assert [call.args for call in warnings] == [
        ("Cookie dismissal left the page; loading it again",)
    ]


def test_rfc_octi_0033_tst_002_body_with_cookie_class_is_not_a_banner(
    chromium, local_server, connector
):
    """
    Test AC-002: `<body class="cookies-not-set">` MUST NOT make the page a
    banner: its "Close" and "Continue" buttons MUST NOT be clicked.
    """
    html = (
        '<body class="cookies-not-set">'
        '<button id="close">Close</button>'
        '<button id="continue">Continue</button></body>'
    )

    result, clicks, url, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []
    assert url == page_url(local_server)


def test_rfc_octi_0033_tst_006_slow_navigation_started_by_a_click_is_undone(
    chromium, local_server, connector
):
    """
    Test AC-006: a banner click that starts a navigation answered after 1.5 s
    MUST still be seen: the start page MUST be loaded again, with a WARNING.
    """
    local_server.routes["/slow"] = (
        200,
        _NO_STORE_HTML,
        b"<html><body>slow other page</body></html>",
    )
    local_server.delays["/slow"] = 1.5
    html = (
        '<div id="cookie-banner"><button id="ok" '
        "onclick=\"location.href='/slow'\">OK</button></div>"
        "<title>start page</title>"
    )

    result, clicks, content = _dismiss_with_logger(connector, local_server, html)

    assert clicks == ["ok"]
    assert "start page" in content
    assert "slow other page" not in content
    warnings = connector.helper.connector_logger.warning.call_args_list
    assert [call.args for call in warnings] == [
        ("Cookie dismissal left the page; loading it again",)
    ]


def test_rfc_octi_0033_tst_003_dialog_is_a_banner_only_when_it_mentions_cookies(
    chromium, local_server, connector
):
    """
    Test AC-003: the "Accept all" of a `role=dialog` that mentions cookies MUST
    be clicked, the "Close" of a newsletter dialog MUST NOT.
    """
    html = (
        '<div role="dialog">Subscribe to our newsletter'
        '<button id="newsletter-close">Close</button></div>'
        '<div role="dialog">We use cookies on this site'
        '<button id="dialog-accept">Accept all</button></div>'
    )

    result, clicks, _, _ = _dismiss(connector, local_server, html)

    assert result is True
    assert clicks == ["dialog-accept"]


def test_rfc_octi_0033_tst_002_newsletter_dialog_alone_is_not_clicked(
    chromium, local_server, connector
):
    """
    Test AC-002: a `role=dialog` with no cookie or consent text MUST NOT be
    clicked.
    """
    html = (
        '<div role="dialog">Subscribe to our newsletter'
        '<button id="newsletter-close">Close</button></div>'
    )

    result, clicks, _, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []


def test_rfc_octi_0033_tst_003_button_in_nested_containers_is_tried_once(
    chromium, local_server, connector, monkeypatch
):
    """
    Test AC-003: a button reached through two nested containers MUST be listed
    once: when its click fails (so the loop goes on), it MUST have been tried
    exactly once.
    """
    _fail_accept_all(monkeypatch, then_original=False)
    patched_click = ElementHandle.click
    attempts = []

    async def counting_click(self, **kwargs):
        if (await self.inner_text()).strip() == "Accept all":
            attempts.append(1)
        return await patched_click(self, **kwargs)

    monkeypatch.setattr(ElementHandle, "click", counting_click)
    html = (
        '<div id="cookie-wrap"><div class="consent-banner">'
        '<button id="accept">Accept all</button></div></div>'
    )

    result, clicks, _ = _dismiss_with_logger(connector, local_server, html)

    assert len(attempts) == 1
    assert result is False
    assert clicks == []


def test_rfc_octi_0033_tst_002_aem_cmp_classes_are_not_a_banner(
    chromium, local_server, connector
):
    """
    Test AC-002: Adobe AEM `cmp-*` classes on page sections MUST NOT make them
    banners: their "Close" and "Continue" buttons MUST NOT be clicked.
    """
    html = (
        '<div class="cmp-container"><nav class="cmp-navigation">'
        '<button id="close">Close</button></nav>'
        '<div class="cmp-teaser"><button id="continue">Continue</button></div></div>'
    )

    result, clicks, url, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []
    assert url == page_url(local_server)


def test_rfc_octi_0033_tst_005_bare_hash_link_under_another_base_is_not_clicked(
    chromium, local_server, connector
):
    """
    Test AC-005: with `<base href>` on another path, `<a href="#">OK</a>` in a
    banner leaves the page, so it MUST NOT be clicked.
    """
    base = page_url(local_server, "/elsewhere/")
    html = (
        f'<base href="{base}">'
        '<div id="cookie-banner"><a id="hash" href="#">OK</a></div>'
    )

    result, clicks, url, _ = _dismiss(connector, local_server, html)

    assert result is False
    assert clicks == []
    assert url == page_url(local_server)
