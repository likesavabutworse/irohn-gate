"""A frozen or stale gateway must be replaced, and must not serve while it is stale."""

import asyncio
import gc
from pathlib import Path

import iroh

from irohn_gate.allowlist import AllowlistStore
from irohn_gate.client import Tunnel, serve_local
from irohn_gate.endpoint import bind_endpoint
from irohn_gate.gateway import Gateway
from irohn_gate.proto import ALPN
from irohn_gate.upstream import make_upstream

from .fakes import http_request, port_of, run, start_fake_apiserver

GET = b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"


def v4(endpoint: iroh.Endpoint) -> str:
    return next(a for a in endpoint.bound_sockets() if a.startswith("127."))


class BlackHole:
    """A gateway that accepts connections and never answers, like a frozen process."""

    def __init__(self, endpoint: iroh.Endpoint) -> None:
        self._endpoint: iroh.Endpoint | None = endpoint
        self.address = v4(endpoint)
        self.endpoint_id = endpoint.id()
        self._held: list[iroh.Connection] = []
        self._task: asyncio.Task[None] | None = asyncio.create_task(self._accept(endpoint))

    @classmethod
    async def start(cls, secret: bytes) -> BlackHole:
        return cls(await bind_endpoint(secret, [ALPN], relay=False, bind_addr="127.0.0.1:0"))

    async def _accept(self, endpoint: iroh.Endpoint) -> None:
        while (incoming := await endpoint.accept_next()) is not None:
            self._held.append(await (await incoming.accept()).connect())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        for conn in self._held:
            conn.close(0, b"gone")
        self._held.clear()
        if self._endpoint is not None:
            await self._endpoint.close()
        # close() keeps the UDP socket until the Python object is collected.
        self._endpoint = None
        self._task = None
        gc.collect()


async def rebind(secret: bytes, address: str) -> iroh.Endpoint:
    """Bind the freed UDP port again. The OS can take a moment to release it."""
    for _ in range(40):
        try:
            return await bind_endpoint(secret, [ALPN], relay=False, bind_addr=address)
        except iroh.IrohError:
            await asyncio.sleep(0.1)
    raise TimeoutError(f"could not bind {address}")


def allowlist_for(tmp_path: Path, client_id: str) -> AllowlistStore:
    path = tmp_path / "allow.toml"
    path.write_text(f'[[clients]]\nid = "{client_id}"\nuser = "alice"\ngroups = ["dev"]\n')
    return AllowlistStore(path)


def test_stale_gateway_serves_nothing(tmp_path: Path) -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        client_key = iroh.SecretKey.generate()
        gw_ep = await bind_endpoint(None, [ALPN], relay=False, bind_addr="127.0.0.1:0")
        leading = [True]
        gateway = Gateway(
            gw_ep,
            allowlist_for(tmp_path, str(client_key.public())),
            make_upstream("127.0.0.1", api_port, tls=False),
            fence=lambda: leading[0],
        )
        task = asyncio.create_task(gateway.run())
        client_ep = await bind_endpoint(
            client_key.to_bytes(), [], relay=False, bind_addr="127.0.0.1:0"
        )
        tunnel = Tunnel(client_ep, iroh.EndpointAddr(gw_ep.id(), None, [v4(gw_ep)]))
        server = await serve_local(tunnel, "127.0.0.1", 0)
        port = port_of(server)

        assert (await http_request(port, GET)).startswith(b"HTTP/1.1 200")
        leading[0] = False  # the elector reports a lost lease
        response = await http_request(port, GET)
        assert not response.startswith(b"HTTP/1.1 200")

        server.close()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await client_ep.close()
        await gw_ep.close()
        api.close()

    run(scenario())


def test_heartbeat_replaces_a_gateway_that_stops_answering(tmp_path: Path) -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        gw_key = iroh.SecretKey.generate()
        client_key = iroh.SecretKey.generate()

        hole = await BlackHole.start(gw_key.to_bytes())

        client_ep = await bind_endpoint(
            client_key.to_bytes(), [], relay=False, bind_addr="127.0.0.1:0"
        )
        tunnel = Tunnel(
            client_ep,
            iroh.EndpointAddr(hole.endpoint_id, None, [hole.address]),
            heartbeat_interval=0.3,
            heartbeat_timeout=0.3,
            heartbeat_misses=2,
        )
        tunnel.start()
        server = await serve_local(tunnel, "127.0.0.1", 0)
        port = port_of(server)

        def dropped() -> bool:
            return tunnel.connection is None

        await tunnel.open()  # connects to the black hole
        assert not dropped()
        while not dropped():  # noqa: ASYNC110 - the heartbeat must drop it; no event exists
            await asyncio.sleep(0.1)

        # The same identity comes back as a working gateway at the same address.
        address = hole.address
        await hole.stop()
        real_ep = await rebind(gw_key.to_bytes(), address)
        gateway = Gateway(
            real_ep,
            allowlist_for(tmp_path, str(client_key.public())),
            make_upstream("127.0.0.1", api_port, tls=False),
        )
        real_task = asyncio.create_task(gateway.run())

        assert (await http_request(port, GET)).startswith(b"HTTP/1.1 200")

        server.close()
        await tunnel.stop()
        real_task.cancel()
        await asyncio.gather(real_task, return_exceptions=True)
        await client_ep.close()
        await real_ep.close()
        api.close()

    run(scenario())
