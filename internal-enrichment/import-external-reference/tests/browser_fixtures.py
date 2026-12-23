import contextlib
import json
import os
import subprocess
import sys

import pytest
from playwright.async_api import async_playwright

#: Stores every click in sessionStorage["clicks"] (a JSON list of the id, or
#: else the text, of the real target, shadow DOM included), from a capturing
#: document listener, so that it survives a navigation of the same origin.
CLICK_RECORDER_SCRIPT = """
<script>
document.addEventListener("click", function (e) {
  var target = e.composedPath()[0];
  var label = (target.id || target.textContent || "").trim();
  var clicks = JSON.parse(sessionStorage.getItem("clicks") || "[]");
  clicks.push(label);
  sessionStorage.setItem("clicks", JSON.stringify(clicks));
}, true);
</script>
"""

_HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
}


@pytest.fixture(scope="session")
def chromium():
    """Make sure the Chromium headless shell is installed (no-op when it is).

    Fails, never skips, when the browser cannot be installed.
    """
    try:
        subprocess.run(
            [sys.executable, "-m", "playwright", "install", "chromium", "--only-shell"],
            check=True,
        )
    except (subprocess.CalledProcessError, OSError) as err:
        raise RuntimeError(
            "Cannot install the Playwright Chromium headless shell, which the "
            "browser tests need: run `python -m playwright install chromium "
            "--only-shell` and check its output"
        ) from err


_SRC = os.path.join(os.path.dirname(__file__), "..", "src")


@pytest.fixture(scope="session")
def autoconsent():
    """Make sure autoconsent is installed in `src/node_modules`, with `npm ci`
    from the lockfile when it is missing.

    Fails, never skips, when it cannot be installed.
    """
    script = os.path.join(
        _SRC,
        "node_modules",
        "@duckduckgo",
        "autoconsent",
        "dist",
        "autoconsent.standalone.js",
    )
    if os.path.isfile(script):
        return
    try:
        subprocess.run(["npm", "ci", "--ignore-scripts"], cwd=_SRC, check=True)
    except (subprocess.CalledProcessError, OSError) as err:
        raise RuntimeError(
            "Cannot install autoconsent, which the browser tests need: run "
            "`npm ci` in the connector's src folder and check its output"
        ) from err


def page_url(local_server, path="/start"):
    """URL of `path` on `local_server`, for the browser."""
    return f"http://127.0.0.1:{local_server.server_address[1]}{path}"


@contextlib.asynccontextmanager
async def open_page(local_server, html, path="/start"):
    """Serve `html` at `path` and open it in a headless Chromium, with no proxy.

    The page is served with `Cache-Control: no-store` and with the click
    recorder (`CLICK_RECORDER_SCRIPT`) prepended. Yields the Playwright page,
    already on `page_url(local_server, path)`. The browser and Playwright are
    closed on exit.
    """
    local_server.routes[path] = (
        200,
        _HTML_HEADERS,
        (CLICK_RECORDER_SCRIPT + html).encode(),
    )
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            headless=True, args=["--no-proxy-server"]
        )
        try:
            context = await browser.new_context()
            page = await context.new_page()
            await page.goto(page_url(local_server, path))
            yield page
        finally:
            await browser.close()


async def recorded_clicks(page):
    """The clicks recorded by `CLICK_RECORDER_SCRIPT` in this page's origin."""
    raw = await page.evaluate("sessionStorage.getItem('clicks')")
    return json.loads(raw) if raw else []
