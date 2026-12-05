import asyncio

import pytest
from fetch_proxy import _open_tunnel, _Reject, _Upstream


def test_tunnel_handshake_gives_up_when_the_upstream_proxy_stays_silent():
    async def scenario():
        async def silent(reader, writer):
            await reader.read(1024)
            await asyncio.sleep(30)

        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            with pytest.raises(_Reject) as error:
                await _open_tunnel(
                    reader,
                    writer,
                    "example.org:443",
                    _Upstream("127.0.0.1", port, []),
                    0.2,
                )
        finally:
            writer.close()
            server.close()
        return error.value.status

    assert asyncio.run(scenario()) == 502
