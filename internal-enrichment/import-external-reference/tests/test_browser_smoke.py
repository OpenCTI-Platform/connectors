import asyncio

from browser_fixtures import open_page, recorded_clicks


def test_chromium_loads_a_local_page_and_records_clicks(chromium, local_server):
    """
    Test the browser test infrastructure:
        - Chromium MUST load a page served by `local_server`
        - a click MUST be recorded in sessionStorage by the shared script
    """

    async def scenario():
        async with open_page(
            local_server, "<title>smoke</title><button id='go'>Go</button>"
        ) as page:
            assert await page.title() == "smoke"
            await page.click("#go")
            return await recorded_clicks(page)

    assert asyncio.run(scenario()) == ["go"]
    assert "/start" in [path for _, path in local_server.requests]
