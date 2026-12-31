"""The parts of the Automatio API answers the connector uses."""

from pydantic import BaseModel, ConfigDict


class PageText(BaseModel):
    """`data` of `POST /api/v1/tools/web_read_url`."""

    model_config = ConfigDict(extra="ignore")

    title: str | None = None
    content: str


class PageScreenshot(BaseModel):
    """`data` of `POST /api/v1/tools/web_screenshot`."""

    model_config = ConfigDict(extra="ignore")

    title: str | None = None
    screenshotUrl: str
