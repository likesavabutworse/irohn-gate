"""Failure messages must say why. `str()` of an iroh error is empty."""

import asyncio
import contextlib

import iroh
import pytest

from irohn_gate.client import Tunnel, TunnelError
from irohn_gate.endpoint import bind_endpoint

from .fakes import run


def test_dial_failure_says_why() -> None:
    async def scenario() -> None:
        client = await bind_endpoint(None, [], relay=False, bind_addr="127.0.0.1:0")
        gateway = await bind_endpoint(None, [b"other/1"], relay=False, bind_addr="127.0.0.1:0")
        direct = [a for a in gateway.bound_sockets() if a.startswith("127.")]
        tunnel = Tunnel(client, iroh.EndpointAddr(gateway.id(), None, direct))
        accepting = asyncio.create_task(_refuse(gateway))
        try:
            with pytest.raises(TunnelError) as caught:
                await tunnel.open()
            message = str(caught.value)
            assert "doesn't support any known protocol" in message
            assert "\n" not in message
        finally:
            accepting.cancel()
            await asyncio.gather(accepting, return_exceptions=True)
            await client.close()
            await gateway.close()

    run(scenario())


async def _refuse(endpoint: iroh.Endpoint) -> None:
    incoming = await endpoint.accept_next()
    assert incoming is not None
    with contextlib.suppress(iroh.IrohError):
        await (await incoming.accept()).connect()
