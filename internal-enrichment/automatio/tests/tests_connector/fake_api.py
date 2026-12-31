"""Stands in for `requests`, below the client of the connector."""

import base64
import io
import json
from typing import Any

import requests

# A real picture of 3 x 2 pixels, saved by Pillow.
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAMAAAACCAIAAAASFvFNAAAAHElEQVR42mMUqTjBwMDAwMDAxMDA"
    "8LrdnIGBAQAgcQMBIWtGBgAAAABJRU5ErkJggg=="
)
SCREENSHOT_HOST = "ue3kcebnzhso5m0y.public.blob.vercel-storage.com"
PICTURE_URL = f"https://{SCREENSHOT_HOST}/page-screenshots/1.png"


class Body(io.BytesIO):
    """The body of an answer. It counts what is read, as the network would."""

    taken = 0

    def read(self, *args):
        chunk = super().read(*args)
        self.taken += len(chunk)
        return chunk


def reply(status: int = 200, body: Any = None, content: bytes | None = None):
    response = requests.Response()
    response.status_code = status
    if content is None:
        response.headers["Content-Type"] = "application/json"
        content = json.dumps(body).encode()
    response.raw = Body(content)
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
        # A new response each time: a streamed body can be read only once.
        response = requests.Response()
        response.status_code = answer.status_code
        response.headers = answer.headers
        response.raw = answer.raw
        response.raw.seek(0)
        response.raw.close = lambda: None
        return response

    @property
    def urls(self) -> list[str]:
        return [url for _, url, _, _ in self.calls]
