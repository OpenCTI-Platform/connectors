import asyncio
import datetime
import io
import os
import re
import signal
import ssl
import sys
import threading
import traceback
import unicodedata
import urllib.parse
import urllib.request
from asyncio import Queue
from typing import Dict

from cachetools import TTLCache
from fetch_proxy import LocalFetchProxy
from markdownify import markdownify
from pdfminer.converter import HTMLConverter
from pdfminer.layout import LAParams
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdfpage import PDFPage
from playwright.async_api import BrowserContext, Page, async_playwright
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings
from url_policy import build_checked_opener, check_url, usable_proxies

_URL_RE = re.compile(r"^https?://", re.IGNORECASE)

# Maximum time (in seconds) `_on_message` waits for one import. pycti handles one
# message at a time, so a hung import would block every later one. It is above the
# 180 s fetch deadline, so the more specific fetch timeout errors come first.
IMPORT_TIMEOUT = 300

# DuckDuckGo autoconsent, an npm dependency (package.json): detects cookie and
# consent popups and answers them with rules for each consent platform, in
# place of matching buttons by their label. `npm ci` in `src` installs it, as
# both Docker images do.
AUTOCONSENT_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "node_modules",
    "@duckduckgo",
    "autoconsent",
    "dist",
    "autoconsent.standalone.js",
)
# How long to wait for autoconsent to finish with a popup it found.
AUTOCONSENT_TIMEOUT_MS = 10_000
# Evaluated in each frame: true when autoconsent is done there. It is done when its
# lifecycle (`instance.state.lifecycle`) is final, or when it is not answering a popup
# and, in the main frame, has started a second search (`findCmpAttempts` is incremented
# at the start of an attempt; the heuristic runs on every second search; a frame has no
# heuristic, so it only has to be idle). `cmpDetected` is not done: autoconsent is still
# waiting for the popup to open (the timeout bounds it if it never does).
_AUTOCONSENT_DONE_SCRIPT = """() => {
  const standalone = window.autoconsentStandalone;
  if (!standalone) return true;
  const { lifecycle, findCmpAttempts } = standalone.instance.state;
  if (["nothingDetected", "done", "optOutSucceeded", "optOutFailed"].includes(lifecycle)) return true;
  if (["cmpDetected", "openPopupDetected", "runningOptOut", "runningOptIn"].includes(lifecycle)) return false;
  return window.top !== window || findCmpAttempts >= 2;
}"""
# The standalone build logs this to the console when it finds an open popup
# (standalone/content.ts, `logMessage`). Evaluating `autoconsentStandalone.messages`
# from the route handler instead hangs while a navigation is pending.
_AUTOCONSENT_POPUP_LOG = "autoconsent found popup"
# Runs right after autoconsent's script, in the same init script (Playwright does
# not order two init scripts, and this one does nothing if it runs first). The
# standalone build hard-codes `heuristicMode: "tier2"`, which accepts popups that
# only offer "accept"; 'reject' makes the heuristic act only on popups that offer a
# way to refuse. It relies on a library internal (`instance.config`, read on every
# detection pass): tests/test_consent_popups.py catches an upgrade that breaks it.
# Later overrides of autoconsent's config go in this script, inside the try.
_AUTOCONSENT_OVERRIDE_SCRIPT = """(() => {
  try {
    const s = window.autoconsentStandalone;
    if (!s) return;
    s.instance.config.heuristicMode = 'reject';
  } catch (e) {}
})();"""


def is_valid_url(url: str) -> bool:
    return bool(_URL_RE.match(url.strip()))


def _site(url: str) -> str:
    """Host of a URL, lowercased, without port or userinfo nor a leading www."""
    return (urllib.parse.urlsplit(url).hostname or "").removeprefix("www.")


class ImportExternalReferenceConnector:
    def __init__(self):
        # ─── Load & sanitize config ─────────────────────────────────────────
        self.config = ConnectorSettings()

        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())

        self.import_as_pdf = self.config.import_external_reference.import_as_pdf
        self.import_as_md = self.config.import_external_reference.import_as_md
        self.import_pdf_as_md = self.config.import_external_reference.import_pdf_as_md
        self.timestamp_files = self.config.import_external_reference.timestamp_files
        self.cache_size = self.config.import_external_reference.cache_size
        self.cache_ttl = self.config.import_external_reference.cache_ttl
        # pycti handles one message at a time and `_on_message` waits for the result,
        # so one worker is enough. The `browser_worker_count` setting is ignored.
        # TODO (#8802): with one import at a time, the queue, the future, the semaphore and
        # the worker loop add nothing. Replace them with a direct async call that
        # loads the page and returns the HTML and the PDF.
        self.worker_count = 1

        # Max download size (in bytes)
        self.max_download_size = self.config.import_external_reference.max_download_size

        if not isinstance(self.cache_size, int) or self.cache_size <= 0:
            raise ValueError(
                f"cache_size must be a positive integer (got {self.cache_size!r})"
            )
        if not isinstance(self.cache_ttl, (int, float)) or self.cache_ttl <= 0:
            raise ValueError(f"cache_ttl must be positive (got {self.cache_ttl!r})")
        if not isinstance(self.max_download_size, int) or self.max_download_size <= 0:
            raise ValueError(
                f"max_download_size must be a positive integer (got {self.max_download_size!r})"
            )

        for flag_name in (
            "import_as_pdf",
            "import_as_md",
            "import_pdf_as_md",
            "timestamp_files",
        ):
            val = getattr(self, flag_name)
            if not isinstance(val, bool):
                raise ValueError(f"{flag_name!r} must be a boolean (got {val!r})")

        # Thread-safe size+time cache
        self._download_cache = TTLCache(maxsize=self.cache_size, ttl=self.cache_ttl)
        self._cache_lock = threading.Lock()

        # Limit concurrent fetches to worker count
        self._semaphore = asyncio.Semaphore(self.worker_count)

        # Upstream proxy settings (HTTP_PROXY, HTTPS_PROXY, NO_PROXY), honoured by
        # direct downloads and by the browser's local proxy alike.
        env_proxies = urllib.request.getproxies_environment()
        self._proxies = usable_proxies(env_proxies)
        for scheme in ("http", "https"):
            if env_proxies.get(scheme) and scheme not in self._proxies:
                self.helper.connector_logger.warning(
                    "Ignoring a proxy setting: only http://, https:// and "
                    "socks4(a)/socks5(h):// proxies are supported, so this "
                    "traffic goes direct.",
                    meta={"scheme": scheme},
                )

        # Direct downloads go through an opener that checks each destination
        self._checked_opener = build_checked_opener(
            ssl.create_default_context(), self._proxies
        )

        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36 Edg/137.0.0.0",
            "Accept-Language": "en-US,en;q=0.9",
            "Sec-Ch-Ua": '"Microsoft Edge";v="137", "Chromium";v="137", "Not/A)Brand";v="24"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
        }

        self.helper.connector_logger.info(
            f"Config → import_as_pdf={self.import_as_pdf}, "
            f"import_as_md={self.import_as_md}, "
            f"import_pdf_as_md={self.import_pdf_as_md}, "
            f"cache_size={self.cache_size}, workers={self.worker_count}"
        )

        # Will be set in start()
        self.browser: BrowserContext = None  # type: ignore
        self.playwright = None
        # Set by `_init_async`
        self.autoconsent_installed = False
        self._autoconsent_init_script = ""
        self._fetch_proxy: LocalFetchProxy = None  # type: ignore
        self.task_queue: Queue = None  # type: ignore
        self.workers = []
        self.loop: asyncio.AbstractEventLoop = None  # type: ignore
        self.stop_event = threading.Event()

    # ────────────────────────────────────────────────────────────────────────────────
    # DOWNLOAD & CACHE
    # ────────────────────────────────────────────────────────────────────────────────
    async def _download_url(self, url: str) -> bytes:
        """Download a URL asynchronously, using a thread-safe cache."""
        loop = asyncio.get_running_loop()

        return await loop.run_in_executor(None, self._download_url_sync, url)

    def _download_url_sync(self, url: str) -> bytes:
        with self._cache_lock:
            if url in self._download_cache:
                self.helper.connector_logger.debug(f"Cache hit: {url}")
                return self._download_cache[url]

        self.helper.connector_logger.debug(f"Cache miss: {url}")
        req = urllib.request.Request(url, headers=self.headers)
        try:
            with self._checked_opener.open(req, timeout=180) as resp:
                length = resp.headers.get("Content-Length")
                if length and int(length) > self.max_download_size:
                    raise ValueError(f"Content-Length {length} exceeds limit")
                data = resp.read(self.max_download_size + 1)
                if not data:
                    raise ValueError("Downloaded data is empty")
                if len(data) > self.max_download_size:
                    raise ValueError("Downloaded data exceeds size limit")
        except Exception as e:
            self.helper.connector_logger.warning(f"Download failed ({url}): {e}")
            raise

        with self._cache_lock:
            self._download_cache[url] = data
        return data

    # ────────────────────────────────────────────────────────────────────────────────
    # PLAYWRIGHT WORKERS
    # ────────────────────────────────────────────────────────────────────────────────
    def _is_allowed_browser_request(self, url: str) -> bool:
        """Tell whether the browser may send a request to `url`.

        data: and blob: URLs never leave the browser. Any other URL must be
        http(s), and its host, when an IP literal, allowed. Names are not looked
        up here: every browser request goes through the local fetch proxy,
        which checks them. This check only fails early, without a DNS lookup.
        """
        if urllib.parse.urlsplit(url).scheme.lower() in ("data", "blob"):
            return True
        try:
            check_url(url)
        except Exception as e:
            self.helper.connector_logger.warning(
                "Browser request refused", meta={"url": url, "error": str(e)}
            )
            return False
        return True

    async def _block_resource(self, route, request):
        # Every browser request goes through the local fetch proxy set up in
        # _init_async, the hops of HTTP 3xx redirects included, which this route
        # never sees. The route only fails early, without a DNS lookup, on
        # non-http(s) schemes and IP literals that are not allowed.
        if not self._is_allowed_browser_request(request.url):
            await route.abort("blockedbyclient")
            return
        # Once the page is loaded (`start_url` set), a consent answer must not take
        # the connector to another page.
        start_url = getattr(request.frame.page, "start_url", None)
        if (
            start_url
            and request.is_navigation_request()
            and request.frame == request.frame.page.main_frame
            and urllib.parse.urldefrag(request.url)[0] != start_url
            and getattr(request.frame.page, "popup_found", False)
        ):
            if not getattr(request.frame.page, "navigation_blocked", False):
                request.frame.page.navigation_blocked = True
                self.helper.connector_logger.warning(
                    "Blocked a navigation away from the requested page",
                    meta={"start_url": start_url, "blocked_url": request.url},
                )
            # abort() would replace the page with an error page; a 204 answer
            # leaves the page as it is.
            await route.fulfill(status=204)
            return
        # Only block media to speed up load; allow CSS/JS so pages render
        if request.resource_type in ("media"):
            await route.abort()
        else:
            await route.continue_()

    async def _wait_for_consent_handling(self, page: Page) -> None:
        """Give autoconsent, injected in every page, time to answer a consent
        popup it found. It only acts on popups that its rules or its consent
        popup detection recognize, never on the rest of the page."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + AUTOCONSENT_TIMEOUT_MS / 1000
        while True:
            done = True
            for frame in page.frames:
                try:
                    left = max(0.1, deadline - loop.time())
                    frame_done = await asyncio.wait_for(
                        frame.evaluate(_AUTOCONSENT_DONE_SCRIPT), timeout=left
                    )
                except Exception:
                    # The main frame reloading or hanging is not done; a subframe
                    # detached or busy is skipped.
                    frame_done = frame != page.main_frame
                done = frame_done and done
            if done:
                return
            if loop.time() >= deadline:
                self.helper.connector_logger.debug(
                    "Consent popup not handled in time",
                    meta={"timeout_ms": AUTOCONSENT_TIMEOUT_MS},
                )
                return
            await asyncio.sleep(0.25)

    async def _browser_worker(self):
        while not self.stop_event.is_set():
            try:
                url, fut = await self.task_queue.get()
                self.helper.connector_logger.debug(f"Dequeued task for: {url}")
                ctx = None
                page = None
                try:
                    ctx = await self.browser.new_context(
                        user_agent=self.headers["User-Agent"],
                        ignore_https_errors=True,
                        viewport={"width": 1280, "height": 800},
                        extra_http_headers=self.headers,
                        # A service worker would answer requests without going
                        # through page.route.
                        service_workers="block",
                    )
                    await ctx.add_init_script("""
                        Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
                        Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
                        Object.defineProperty(navigator, 'platform', { get: () => 'Win32' });
                        Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });
                        window.chrome = { runtime: {}, loadTimes: () =>  { return null; }, csi: () => { return {}; } };
                        """)
                    # Refuses consent when a popup offers it. Popups with no way
                    # to refuse (accept-only walls) stay visible; it never clicks
                    # anything else.
                    if self.autoconsent_installed:
                        await ctx.add_init_script(script=self._autoconsent_init_script)
                    page = await ctx.new_page()

                    status_code = None

                    async def handle_response(response):
                        try:
                            if response.status in (403, 429, 503):
                                text = await response.text()

                                self.helper.connector_logger.info(
                                    f"WAF-style block: {response.status} on {response.url}"
                                )

                                # Normalize content
                                lower_text = text.lower()

                                # General detections
                                if "captcha" in lower_text:
                                    self.helper.connector_logger.info(
                                        "Detected CAPTCHA challenge"
                                    )

                                if (
                                    "cloudflare" in lower_text
                                    or "checking your browser" in text
                                ):
                                    self.helper.connector_logger.info(
                                        "Detected Cloudflare JS challenge"
                                    )

                                if "__cf_bm" not in [
                                    c["name"]
                                    for c in await response.request.context.cookies()
                                ]:
                                    self.helper.connector_logger.info(
                                        "Cloudflare cookie (__cf_bm) not present"
                                    )

                                # Akamai
                                if "_abck" in text or "akamai" in lower_text:
                                    self.helper.connector_logger.info(
                                        "Possible Akamai Bot Manager block detected (_abck cookie or content match)"
                                    )

                                # Imperva
                                if (
                                    "incapsula" in lower_text
                                    or "x-iinfo" in response.headers
                                ):
                                    self.helper.connector_logger.info(
                                        "Possible Imperva/Incapsula block (x-iinfo header or content match)"
                                    )

                                # AWS WAF
                                if (
                                    "aws-waf" in lower_text
                                    or "awsalb"
                                    in response.headers.get("server", "").lower()
                                ):
                                    self.helper.connector_logger.info(
                                        "Possible AWS WAF or ALB layer block"
                                    )

                                # F5
                                if (
                                    "f5" in lower_text
                                    or "big-ip"
                                    in response.headers.get("set-cookie", "").lower()
                                ):
                                    self.helper.connector_logger.info(
                                        "Possible F5 BIG-IP block (cookie or content match)"
                                    )

                                # Fastly
                                if (
                                    "fastly" in lower_text
                                    or "x-served-by" in response.headers
                                    and "fastly"
                                    in response.headers["x-served-by"].lower()
                                ):
                                    self.helper.connector_logger.info(
                                        "Fastly block indicators found"
                                    )

                                # Generic automation block indicators
                                if (
                                    "access denied" in lower_text
                                    or "request blocked" in lower_text
                                ):
                                    self.helper.connector_logger.info(
                                        "Generic access denial or bot detection trigger"
                                    )

                        except Exception as e:
                            self.helper.connector_logger.warning(
                                f"Response diagnostics failed: {e}"
                            )

                    # Add listener before navigation
                    page.on("response", handle_response)
                    # A navigation after autoconsent found a popup is the answer
                    # to it, not a redirect of the site: `_block_resource` refuses it.
                    page.popup_found = False

                    def note_popup(msg):
                        if msg.text.startswith(_AUTOCONSENT_POPUP_LOG):
                            page.popup_found = True

                    page.on("console", note_popup)

                    await page.route("**/*", self._block_resource)
                    try:

                        async def _safe_navigate(page: Page, url: str):
                            resp = await page.goto(url, wait_until="domcontentloaded")
                            # HTTP redirects are followed by now. From here on,
                            # `_block_resource` refuses any navigation to another
                            # page: autoconsent can answer a popup during the wait
                            # below, and a consent link must not take us away.
                            # Not armed when the site sent us to another host (a
                            # consent interstitial): its answer must go through.
                            if _site(page.url) == _site(url):
                                page.start_url = urllib.parse.urldefrag(page.url)[0]
                            await asyncio.sleep(5)
                            await page.wait_for_load_state("load")
                            return resp.status if resp else None

                        status_code = await asyncio.wait_for(
                            asyncio.shield(_safe_navigate(page, url)), timeout=180
                        )

                        # Wait a short time for banners/popups to appear
                        await asyncio.sleep(1.5)
                        await self._wait_for_consent_handling(page)

                    except asyncio.TimeoutError:
                        self.helper.connector_logger.warning(f"Timeout loading {url}")
                        if not fut.done():
                            fut.set_exception(
                                asyncio.TimeoutError(f"Timeout loading {url}")
                            )
                        continue
                    except Exception as e:
                        self.helper.connector_logger.warning(
                            f"Page.goto failed for {url}: {e}"
                        )
                        if not fut.done():
                            fut.set_exception(e)
                        continue

                    html = await page.content()
                    if "<html" not in html.lower():
                        raise RuntimeError("Malformed or empty HTML")

                    pdf_bytes = await page.pdf(
                        format="A4",
                        margin={
                            "top": "10mm",
                            "bottom": "10mm",
                            "left": "15mm",
                            "right": "15mm",
                        },
                        scale=0.9,
                    )
                    if not pdf_bytes.startswith(b"%PDF"):
                        raise RuntimeError("Invalid PDF binary")

                    # skip if no status code or not 200
                    if status_code is not None and status_code != 200:
                        self.helper.connector_logger.warning(
                            f"Navigation failed with status {status_code} for {url}"
                        )
                        if not fut.done():
                            fut.set_result((None, None))
                        continue

                    # TODO: detect login form without information and skip

                    if not fut.done():
                        fut.set_result((html, pdf_bytes))

                except asyncio.CancelledError:
                    self.helper.connector_logger.warning(
                        f"Worker cancelled while processing {url}"
                    )
                    if not fut.done():
                        fut.set_exception(
                            asyncio.CancelledError(f"Worker cancelled for {url}")
                        )
                except Exception as e:
                    self.helper.connector_logger.warning(f"Worker error ({url}): {e}")
                    if not fut.done():
                        fut.set_exception(e)
                finally:
                    if page is not None:
                        await page.close()
                    if ctx is not None:
                        await ctx.close()
                    self.task_queue.task_done()
                    self.helper.connector_logger.info(f"Worker finished for {url}")

            except asyncio.CancelledError:
                break
            except Exception as fatal:
                tb = traceback.format_exception(type(fatal), fatal, fatal.__traceback__)
                self.helper.connector_logger.error(
                    f"Fatal worker error: {fatal}\n{''.join(tb)}"
                )

    async def _cleanup(self):
        # Signal listener to stop
        self.helper.connector_logger.info("Signaling listener to stop…")
        self.stop_event.set()

        # Let pending tasks finish
        self.helper.connector_logger.info("Waiting for pending tasks to finish…")
        await self.task_queue.join()

        # Cancel all workers
        self.helper.connector_logger.info("Cancelling all browser workers…")
        for w in self.workers:
            w.cancel()
        await asyncio.gather(*self.workers, return_exceptions=True)

        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
        if self._fetch_proxy:
            await self._fetch_proxy.close()

    # ────────────────────────────────────────────────────────────────────────────────
    # CORE FETCH
    # ────────────────────────────────────────────────────────────────────────────────
    async def _fetch_with_browser(self, url: str, timeout: int = 180):
        self.helper.connector_logger.debug(f"Queueing fetch task for: {url}")
        await self._semaphore.acquire()
        try:
            fut = asyncio.get_running_loop().create_future()
            await self.task_queue.put((url, fut))
            self.helper.connector_logger.debug(
                f"Task queued for: {url} (queue size: {self.task_queue.qsize()})"
            )
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._semaphore.release()

    # ────────────────────────────────────────────────────────────────────────────────
    # ACTUAL IMPORT LOGIC (ASYNC)
    # ────────────────────────────────────────────────────────────────────────────────
    async def _process_external_reference(self, external_reference: Dict) -> str:
        try:
            self.helper.connector_logger.info("Processing external reference…")
            url = external_reference.get("url", "").strip()
            if not url or not is_valid_url(url):
                raise ValueError(f"Invalid or missing URL: {url!r}")

            is_pdf = url.lower().endswith(".pdf")
            pdf_data = None
            html = None
            pdf_bytes = None

            self.helper.connector_logger.debug(
                f"External reference details: "
                f"id={external_reference.get('id')}, "
                f"url={url}, is_pdf={is_pdf}"
            )

            try:
                # Pre-download PDF if needed
                if is_pdf and (
                    self.import_as_pdf or (self.import_as_md and self.import_pdf_as_md)
                ):
                    pdf_data = await self._download_url(url)
                    if not pdf_data.startswith(b"%PDF"):
                        pdf_data = None
                        raise RuntimeError("Downloaded file is not a valid PDF")

                # For non-PDFs, fetch the page once
                # If PDF download failed, try the URL with the browser
                if not is_pdf and pdf_data is None:
                    html, pdf_bytes = await self._fetch_with_browser(url)

                if html is None and pdf_bytes is None and pdf_data is None:
                    return "Skipped: empty or protected page"

            except asyncio.TimeoutError as err:
                self.helper.connector_logger.warning(f"Fetch timed out for {url}")
                # The deadline of `asyncio.wait_for` raises with no message, and
                # pycti reports the message of the error: add the URL.
                if not str(err):
                    raise asyncio.TimeoutError(f"Timeout fetching {url}") from err
                raise
            except asyncio.CancelledError:
                self.helper.connector_logger.warning(f"Fetch cancelled for {url}")
                raise
            except Exception as e:
                # Playwright navigation/network errors: log the reason, then re-raise
                err_str = str(e)
                if "Page.goto" in err_str or "net::ERR_" in err_str:
                    self.helper.connector_logger.warning(
                        f"Blocked import for {external_reference.get('url')} due to browser navigation error: {err_str}"
                    )
                    raise

                self.helper.connector_logger.warning(f"Fetch failed for {url}: {e}")
                raise

            # Import as PDF
            if self.import_as_pdf:
                self.helper.connector_logger.debug("Beginning PDF import logic")
                try:
                    if is_pdf:
                        # Already downloaded above
                        file_name = self._safe_filename_from_url(url)
                        self.helper.connector_logger.info(
                            f"Attaching file '{file_name}' "
                            f"to {external_reference['id']}"
                        )
                        try:
                            self.helper.api.external_reference.add_file(
                                id=external_reference["id"],
                                file_name=file_name,
                                data=pdf_data,
                                mime_type="application/pdf",
                            )
                        except Exception as api_err:
                            self.helper.connector_logger.error(
                                f"OpenCTI API file attach failed: {api_err}"
                            )
                    else:
                        file_name = self._safe_filename_from_url(url, ".pdf")
                        self.helper.connector_logger.info(
                            f"Attaching file '{file_name}' "
                            f"to {external_reference['id']}"
                        )
                        try:
                            self.helper.api.external_reference.add_file(
                                id=external_reference["id"],
                                file_name=file_name,
                                data=pdf_bytes,
                                mime_type="application/pdf",
                            )
                        except Exception as api_err:
                            self.helper.connector_logger.error(
                                f"OpenCTI API file attach failed: {api_err}"
                            )
                except Exception as e:
                    self.helper.connector_logger.error(f"PDF import failed: {e}")

            # Import as Markdown
            if self.import_as_md:
                self.helper.connector_logger.debug("Beginning Markdown import logic")

                try:
                    if is_pdf and self.import_pdf_as_md:
                        html_context = await self._pdf_to_html(pdf_data)
                        md = self._html_to_markdown(html_context)

                        file_name = os.path.basename(url) + ".md"
                        self.helper.connector_logger.info(
                            f"Attaching file '{file_name}' "
                            f"to {external_reference['id']}"
                        )
                        try:
                            self.helper.api.external_reference.add_file(
                                id=external_reference["id"],
                                file_name=file_name,
                                data=md,
                                mime_type="text/markdown",
                            )
                        except Exception as api_err:
                            self.helper.connector_logger.error(
                                f"OpenCTI API file attach failed: {api_err}"
                            )

                    elif not is_pdf:
                        md = self._html_to_markdown(html)
                        # Fix protocol-relative links
                        md = md.replace("](//", "](https://")
                        file_name = self._safe_filename_from_url(url, ".md")
                        self.helper.connector_logger.info(
                            f"Attaching file '{file_name}' "
                            f"to {external_reference['id']}"
                        )
                        try:
                            self.helper.api.external_reference.add_file(
                                id=external_reference["id"],
                                file_name=file_name,
                                data=md,
                                mime_type="text/markdown",
                            )
                        except Exception as api_err:
                            self.helper.connector_logger.error(
                                f"OpenCTI API file attach failed: {api_err}"
                            )

                except asyncio.TimeoutError:
                    self.helper.connector_logger.warning(
                        f"Markdown import timed out for {url}"
                    )
                except asyncio.CancelledError:
                    self.helper.connector_logger.warning(
                        f"Markdown import cancelled for {url}"
                    )
                except Exception as e:
                    self.helper.connector_logger.error(f"Markdown import failed: {e}")

            return "Import complete."
        except asyncio.TimeoutError:
            self.helper.connector_logger.warning(
                f"Enrichment timed out for {external_reference.get('url')}"
            )
            raise
        except asyncio.CancelledError:
            self.helper.connector_logger.warning(
                f"Enrichment cancelled for {external_reference.get('url')}"
            )
            raise
        except Exception as e:
            self.helper.connector_logger.error(
                f"Enrichment failed for {external_reference.get('url')}: {e}"
            )
            raise

    def _html_to_markdown(self, html: str) -> str:
        return markdownify(html, heading_style="ATX", table_infer_header=True)

    async def _pdf_to_html(self, pdf_bytes: bytes) -> str:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._pdf_to_html_sync, pdf_bytes)

    def _pdf_to_html_sync(self, pdf_bytes: bytes) -> str:
        pdf_stream = io.BytesIO(pdf_bytes)
        html_buf = io.StringIO()
        rsrcmgr = PDFResourceManager(caching=True)
        # codec must be None when the output is a text stream (StringIO)
        device = HTMLConverter(rsrcmgr, html_buf, codec=None, laparams=LAParams())
        interpreter = PDFPageInterpreter(rsrcmgr, device)
        try:
            for page in PDFPage.get_pages(pdf_stream, check_extractable=True):
                interpreter.process_page(page)
        finally:
            device.close()
            pdf_stream.close()
        return html_buf.getvalue()

    # ────────────────────────────────────────────────────────────────────────────────
    # SYNC CALLBACK FOR OPENCTI
    # ────────────────────────────────────────────────────────────────────────────────
    def _on_message(self, data: Dict) -> str:
        """
        This is the *synchronous* callback that OpenCTI invokes in its worker
        thread. We schedule the real async work onto our event loop and wait
        for its result, so that any error reaches pycti.
        """
        self.helper.connector_logger.debug(f"Received raw message: {data}")

        ext_ref = data.get("enrichment_entity", {})

        self.helper.connector_logger.debug(
            f"Received enrichment_entity: {ext_ref if ext_ref else 'None'}"
        )

        self.helper.connector_logger.info(
            f"Dispatching enrichment task for external-reference: "
            f"{ext_ref.get('id')}, url={ext_ref.get('url')}"
        )

        future = asyncio.run_coroutine_threadsafe(
            self._process_external_reference(ext_ref), self.loop
        )
        # Wait for the result: if the import fails, the exception is raised here
        # so pycti can report it on the work in OpenCTI.
        try:
            result = future.result(timeout=IMPORT_TIMEOUT)
        except TimeoutError as err:
            if future.done():
                # The import itself raised a timeout: keep its own message.
                raise
            future.cancel()
            raise TimeoutError(
                f"Import timed out after {IMPORT_TIMEOUT}s for {ext_ref.get('url')}"
            ) from err
        self.helper.connector_logger.info(
            f"Processed reference {ext_ref.get('id')}: {result}"
        )
        return result

    def _safe_filename_from_url(
        self, url: str, suffix: str = "", max_length: int = 255
    ) -> str:
        parsed = urllib.parse.urlparse(url)
        path = parsed.path.rstrip("/")
        path = re.sub(r'[<>:"\\|?*\x00-\x1F\s]+', "_", path)  # sanitize illegal chars
        path = path.rstrip(".-_")

        base = os.path.basename(path)
        if not base:
            base = parsed.netloc or "external-reference"

        # Normalize to avoid Unicode compatibility issues (e.g., accents)
        base = unicodedata.normalize("NFKD", base)
        base = base.encode("ascii", "ignore").decode("ascii")

        if self.timestamp_files:
            ts = datetime.datetime.utcnow().strftime("_%Y%m%d_%H%M%S")
            if suffix and base.endswith(suffix):
                base = base[: -len(suffix)]
            base += ts

        # Ensure suffix is appended (but only once)
        if suffix and not base.endswith(suffix):
            base += suffix

        # Truncate if too long (preserve suffix if present)
        if len(base) > max_length:
            if suffix and base.endswith(suffix):
                base = base[: max_length - len(suffix)] + suffix
            else:
                base = base[:max_length]

        return base

    # ────────────────────────────────────────────────────────────────────────────────
    # START / STOP
    # ────────────────────────────────────────────────────────────────────────────────
    async def _init_async(self):
        """
        Launch Playwright, spin up the browser, set up the queue and workers.
        Does NOT start `listen()`.
        """
        self.helper.connector_logger.info("▶ entering _init_async")
        self.loop = asyncio.get_running_loop()

        # 1) start the local fetch proxy, Playwright and the browser
        # Every browser request goes through the local fetch proxy: page.route
        # alone misses the hops of HTTP redirects.
        self._fetch_proxy = LocalFetchProxy(
            logger=self.helper.connector_logger, upstream_proxies=self._proxies
        )
        proxy_url = await self._fetch_proxy.start()
        pw = await async_playwright().start()
        self.playwright = pw
        self.autoconsent_installed = os.path.isfile(AUTOCONSENT_SCRIPT)
        if self.autoconsent_installed:
            with open(AUTOCONSENT_SCRIPT, encoding="utf-8") as script_file:
                self._autoconsent_init_script = (
                    script_file.read() + "\n" + _AUTOCONSENT_OVERRIDE_SCRIPT
                )
        else:
            self.helper.connector_logger.warning(
                "autoconsent is not installed: consent popups stay in the pages. "
                "Run `npm ci` in the connector's src folder",
                meta={"path": AUTOCONSENT_SCRIPT},
            )
        self.helper.connector_logger.info("▶ launching browser…")
        self.browser = await pw.chromium.launch(
            headless=True,
            proxy={"server": proxy_url},
            args=[
                "--disable-dev-shm-usage",
                "--ignore-certificate-errors",
                "--disable-blink-features=AutomationControlled",  # Disable WebDriver detection for WAF bypass
                # Send all traffic through the proxy. Playwright adds a rule that
                # excludes local addresses unless
                # PLAYWRIGHT_DISABLE_FORCED_CHROMIUM_PROXIED_LOOPBACK is set;
                # Chromium keeps the last value of a repeated switch.
                "--proxy-bypass-list=<-loopback>",
            ],
        )
        self.helper.connector_logger.info("▶ browser launched")

        # 2) task queue and workers
        # Set task queue size to match worker count (prevents over-buffering)
        self.task_queue = Queue(maxsize=self.worker_count)

        self.helper.connector_logger.info("▶ browser workers starting")
        self.workers = [
            asyncio.create_task(self._browser_worker())
            for _ in range(self.worker_count)
        ]
        self.helper.connector_logger.info(
            f"Started {self.worker_count} browser workers"
        )

    def start(self):
        # 1) new loop & set it
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        # 2) bootstrap browser, queue, workers
        loop.run_until_complete(self._init_async())

        # 3) register clean-shutdown on Ctrl-C or SIGTERM
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(
                    sig, lambda: loop.call_soon_threadsafe(loop.stop)
                )
            except NotImplementedError:
                if sys.platform == "win32":
                    # Windows does not support add_signal_handler for most signals
                    pass

        # 4) launch the OpenCTI listen() in its own thread
        def _listen_in_thread():
            self.helper.listen(message_callback=self._on_message)

        t = threading.Thread(target=_listen_in_thread, daemon=True)
        t.start()

        # 5) let the loop run until stopped by signal
        try:
            loop.run_forever()
        finally:
            # this will run when loop.stop() is called
            loop.run_until_complete(self._cleanup())


if __name__ == "__main__":
    try:
        ImportExternalReferenceConnector().start()
    except Exception:
        traceback.print_exc(file=sys.stderr)
        sys.exit(1)
