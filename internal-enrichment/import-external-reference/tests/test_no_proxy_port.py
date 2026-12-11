import urllib.request

import url_policy
from fetch_proxy import LocalFetchProxy

SOCKS = {
    "http": "socks5://proxy.test:1080",
    "https": "socks5://proxy.test:1080",
    "no": "example.org:8443",
}


def _choice(url):
    request = urllib.request.Request(url)
    return url_policy._connection_class(request, SOCKS, "proxied", "direct")


def test_download_honours_a_no_proxy_entry_with_a_port():
    assert _choice("https://example.org:8443/report.pdf") == "direct"
    assert _choice("https://example.org/report.pdf") != "direct"


def test_browser_honours_a_no_proxy_entry_with_a_port():
    proxy = LocalFetchProxy(
        upstream_proxies={
            "https": "http://proxy.test:3128",
            "no": "example.org:8443,[2001:db8::1]:8443",
        }
    )
    assert proxy._upstream_for("https", "example.org", 8443) is None
    assert proxy._upstream_for("https", "example.org", 443) is not None
    assert proxy._upstream_for("https", "2001:db8::1", 8443) is None
