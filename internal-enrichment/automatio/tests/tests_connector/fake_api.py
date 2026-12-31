"""Stands in for `requests`, below the client of the connector."""

import io
import json
from typing import Any

import requests

PNG = b"\x89PNG\r\n\x1a\n" + b"picture"
PICTURE_URL = "https://storage.test/page-screenshots/1.png"


def reply(status: int = 200, body: Any = None, content: bytes | None = None):
    response = requests.Response()
    response.status_code = status
    if content is None:
        response.headers["Content-Type"] = "application/json"
        content = json.dumps(body).encode()
    response._content = content
    response.raw = io.BytesIO(content)  # read by `iter_content()`
    return response


def page(title: Any = "Example Domain", content: Any = "Some text."):
    return reply(
        body={
            "success": True,
            "data": {"url": "https://example.com/", "title": title, "content": content},
            "automatio": {"credits_charged": 1},
        }
    )


def screenshot(url: Any = PICTURE_URL):
    return reply(
        body={"success": True, "data": {"title": "Example", "screenshotUrl": url}}
    )


class FakeApi:
    """Answers the requests and records them, with the headers that would be sent."""

    def __init__(self) -> None:
        self.read: Any = page()
        self.picture: Any = screenshot()
        self.storage: Any = reply(content=PNG)
        self.calls: list[tuple[str, str, Any, dict[str, str]]] = []
        self.options: list[dict[str, Any]] = []

    def request(self, session, method, url, **kwargs):
        headers = {**session.headers, **(kwargs.get("headers") or {})}
        self.calls.append((method, url, kwargs.get("json"), headers))
        self.options.append(kwargs)
        if url.endswith("/web_read_url"):
            answer = self.read
        elif url.endswith("/web_screenshot"):
            answer = self.picture
        else:
            answer = self.storage
        if isinstance(answer, Exception):
            raise answer
        return answer

    @property
    def urls(self) -> list[str]:
        return [url for _, url, _, _ in self.calls]
