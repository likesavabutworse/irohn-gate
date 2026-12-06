"""Client -> iroh -> gateway -> fake API server, on loopback with relays disabled."""

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import iroh

from irohn_gate.allowlist import AllowlistStore
from irohn_gate.client import Tunnel, serve_local
from irohn_gate.endpoint import bind_endpoint
from irohn_gate.gateway import Gateway
from irohn_gate.proto import ALPN
from irohn_gate.upstream import make_upstream

from .fakes import body_of, http_request, port_of, run, start_fake_apiserver


@dataclass
class Env:
    local_port: int
    allowlist_path: Path
    store: AllowlistStore
    client_id: str


def entry(client_id: str, user: str = "alice", groups: str = '["dev"]') -> str:
    return f'[[clients]]\nid = "{client_id}"\nuser = "{user}"\ngroups = {groups}\n'


@asynccontextmanager
async def environment(tmp_path: Path, *, authorize_client: bool = True) -> AsyncGenerator[Env]:
    api, api_port = await start_fake_apiserver()
    client_secret = iroh.SecretKey.generate()
    client_id = str(client_secret.public())
    allowlist_path = tmp_path / "allow.toml"
    allowlist_path.write_text(entry(client_id) if authorize_client else entry("f" * 64))

    gateway_ep = await bind_endpoint(None, [ALPN], relay=False, bind_addr="127.0.0.1:0")
    holder: list[Gateway] = []
    store = AllowlistStore(allowlist_path, on_removed=lambda ids: holder[0].revoke(ids))
    gateway = Gateway(gateway_ep, store, make_upstream("127.0.0.1", api_port, tls=False))
    holder.append(gateway)
    gateway_task = asyncio.create_task(gateway.run())

    client_ep = await bind_endpoint(
        client_secret.to_bytes(), [], relay=False, bind_addr="127.0.0.1:0"
    )
    direct = [a for a in gateway_ep.bound_sockets() if a.startswith("127.")]
    gateway_addr = iroh.EndpointAddr(gateway_ep.id(), None, direct)
    server = await serve_local(Tunnel(client_ep, gateway_addr), "127.0.0.1", 0)
    try:
        yield Env(port_of(server), allowlist_path, store, client_id)
    finally:
        server.close()
        gateway_task.cancel()
        await asyncio.gather(gateway_task, return_exceptions=True)
        await client_ep.close()
        await gateway_ep.close()
        api.close()


def test_request_through_the_tunnel(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            response = await http_request(
                env.local_port,
                b"GET /echo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer stolen\r\n"
                b"Impersonate-User: root\r\nConnection: close\r\n\r\n",
            )
            assert response.startswith(b"HTTP/1.1 200")
            headers = json.loads(body_of(response))["headers"]
            assert headers["impersonate-user"] == ["alice"]
            assert headers["impersonate-group"] == ["dev"]
            assert "authorization" not in headers

    run(scenario())


def test_unknown_key_gets_a_clear_error(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path, authorize_client=False) as env:
            response = await http_request(
                env.local_port, b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            assert response.startswith(b"HTTP/1.1 502")
            assert b"not in the gateway allowlist" in response

    run(scenario())


def test_removing_a_key_drops_the_open_stream(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            reader, writer = await asyncio.open_connection("127.0.0.1", env.local_port)
            writer.write(b"GET /stream-forever HTTP/1.1\r\nHost: x\r\n\r\n")
            data = b""
            while b"tick" not in data:
                data += await asyncio.wait_for(reader.read(4096), 5)

            env.allowlist_path.write_text(entry("f" * 64))
            assert env.store.reload()

            async def drain() -> None:
                while await reader.read(4096):
                    pass

            # The stream must end within a few seconds of the removal.
            await asyncio.wait_for(drain(), 5)
            writer.close()

            # New connections are denied, and the user is told why.
            response = await http_request(
                env.local_port, b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            assert response.startswith(b"HTTP/1.1 502")
            assert b"allowlist" in response

    run(scenario())
