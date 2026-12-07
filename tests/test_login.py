"""OIDC through the real gateway and iroh, with locally signed tokens and a fake API server."""

import asyncio
import json
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import iroh
import jwt
import pytest

from irohn_gate import gateway as gateway_module
from irohn_gate.allowlist import AllowlistStore
from irohn_gate.client import Tunnel, TunnelError, exchange, serve_local
from irohn_gate.endpoint import bind_endpoint
from irohn_gate.gateway import Gateway
from irohn_gate.oidc import Login, TokenVerifier, issue_certificate, nonce_for, signing_key
from irohn_gate.proto import ALPN, STREAM_ENROLL
from irohn_gate.upstream import make_upstream

from .fakes import body_of, http_request, port_of, run, start_fake_apiserver
from .oidc_fixtures import ISSUER, config, jwks, token

SECRET = b"\x07" * 32
GET = b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
FOREVER = b"GET /stream-forever HTTP/1.1\r\nHost: x\r\n\r\n"


def settings(extra: str = "", groups: str = '["dev"]', ttl: int = 3600) -> str:
    return (
        f'{extra}[oidc]\nissuer = "{ISSUER}"\naudience = "irohn-gate"\n'
        f"allowed_groups = {groups}\ncertificate_ttl_seconds = {ttl}\n"
    )


@dataclass
class Env:
    gateway_addr: iroh.EndpointAddr
    client_ep: iroh.Endpoint
    client_id: str
    allowlist: Path
    store: AllowlistStore
    certificate: Path
    port: int

    async def connect(self) -> iroh.Connection:
        return await self.client_ep.connect(self.gateway_addr, ALPN)

    async def login(self) -> dict[str, object]:
        nonce = nonce_for(self.client_id, str(self.gateway_addr.id()))
        answer = await exchange(await self.connect(), STREAM_ENROLL, token(nonce))
        self.certificate.write_text(str(answer["certificate"]))
        return answer

    def rewrite(self, text: str) -> None:
        self.allowlist.write_text(text)
        self.store.reload()


@asynccontextmanager
async def environment(
    tmp_path: Path, document: str = "", secret: iroh.SecretKey | None = None
) -> AsyncGenerator[Env]:
    api, api_port = await start_fake_apiserver()
    secret = secret or iroh.SecretKey.generate()
    allowlist = tmp_path / "allow.toml"
    allowlist.write_text(document or settings())
    gateway_ep = await bind_endpoint(None, [ALPN], relay=False, bind_addr="127.0.0.1:0")
    holder: list[Gateway] = []

    def recheck() -> None:
        for gateway in holder:
            gateway.recheck()

    store = AllowlistStore(
        allowlist,
        on_removed=lambda ids: holder[0].revoke(ids),
        on_change=recheck,
    )
    gateway = Gateway(
        gateway_ep,
        store,
        make_upstream("127.0.0.1", api_port, tls=False),
        signing_key=signing_key(SECRET),
        verifier=TokenVerifier(fetch=jwks),
    )
    holder.append(gateway)
    task = asyncio.create_task(gateway.run())
    client_ep = await bind_endpoint(secret.to_bytes(), [], relay=False, bind_addr="127.0.0.1:0")
    direct = [a for a in gateway_ep.bound_sockets() if a.startswith("127.")]
    address = iroh.EndpointAddr(gateway_ep.id(), None, direct)
    certificate = tmp_path / "key.cert"
    server = await serve_local(
        Tunnel(client_ep, address, certificate_file=certificate), "127.0.0.1", 0
    )
    try:
        yield Env(
            address,
            client_ep,
            str(secret.public()),
            allowlist,
            store,
            certificate,
            port_of(server),
        )
    finally:
        server.close()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await client_ep.close()
        await gateway_ep.close()
        api.close()


async def headers_seen(env: Env) -> dict[str, list[str]]:
    response = await http_request(env.port, GET)
    assert response.startswith(b"HTTP/1.1 200"), response
    headers = json.loads(body_of(response))["headers"]
    return {str(name): [str(v) for v in values] for name, values in headers.items()}


@dataclass
class Watch:
    reader: asyncio.StreamReader
    # Held on purpose: a collected StreamWriter closes the socket, and the watch with it.
    writer: asyncio.StreamWriter

    async def ends(self, wait: float = 5.0) -> None:
        async def drain() -> None:
            while await self.reader.read(4096):
                pass

        await asyncio.wait_for(drain(), wait)

    async def stays_open(self, wait: float = 0.7) -> None:
        with pytest.raises(TimeoutError):
            await self.ends(wait)


async def open_watch(env: Env) -> Watch:
    reader, writer = await asyncio.open_connection("127.0.0.1", env.port)
    writer.write(FOREVER)
    await asyncio.wait_for(reader.readuntil(b"tick"), 5)
    return Watch(reader, writer)


def test_login_then_requests_carry_the_oidc_identity(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            answer = await env.login()
            assert answer["user"] == "oidc:ann@example.com"
            headers = await headers_seen(env)
            assert headers["impersonate-user"] == ["oidc:ann@example.com"]
            assert headers["impersonate-group"] == ["dev"]

    run(scenario())


def test_unknown_key_without_login_is_refused(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            response = await http_request(env.port, GET)
            assert response.startswith(b"HTTP/1.1 502")
            assert b"no valid login" in response

    run(scenario())


def test_idle_unknown_key_is_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gateway_module, "PENDING_TIMEOUT", 0.5)

    async def scenario() -> None:
        async with environment(tmp_path) as env:
            conn = await env.connect()
            await asyncio.wait_for(conn.closed(), 5)

    run(scenario())


def test_token_for_another_key_is_refused(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            stolen = token(nonce_for("a" * 64, str(env.gateway_addr.id())))
            with pytest.raises(TunnelError, match="not issued for this key"):
                await exchange(await env.connect(), STREAM_ENROLL, stolen)

    run(scenario())


def test_static_entry_wins_over_the_certificate(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            await env.login()
            static = f'[[clients]]\nid = "{env.client_id}"\nuser = "static-user"\n'
            env.rewrite(settings(static))
            assert (await headers_seen(env))["impersonate-user"] == ["static-user"]

    run(scenario())


def test_deny_list_closes_an_open_watch_and_blocks_the_certificate(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            await env.login()
            watch = await open_watch(env)
            await watch.stays_open()
            env.rewrite(settings() + 'deny_subjects = ["ann@example.com"]\n')
            await watch.ends()
            response = await http_request(env.port, GET)
            assert b"deny list" in response

    run(scenario())


def test_expiry_closes_an_open_watch(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path, settings(ttl=60)) as env:
            # A certificate that has 2 seconds left.
            login = Login("user-1", "ann@example.com", ("dev",))
            env.certificate.write_text(
                issue_certificate(
                    signing_key(SECRET),
                    env.client_id,
                    login,
                    config(certificate_ttl_seconds=60),
                    now=time.time() - 58,
                )
            )
            watch = await open_watch(env)
            await watch.stays_open(0.5)
            await watch.ends(8)
            claims = jwt.decode(env.certificate.read_text(), options={"verify_signature": False})
            assert -0.2 < time.time() - claims["exp"] < 2
            assert b"expired" in await http_request(env.port, GET)

    run(scenario())


def test_certificate_survives_a_new_gateway_with_the_same_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        client = iroh.SecretKey.generate()
        async with environment(tmp_path, secret=client) as env:
            await env.login()
        # As after a failover: another gateway instance that shares only the secret.
        async with environment(tmp_path, secret=client) as other:
            assert (await headers_seen(other))["impersonate-user"] == ["oidc:ann@example.com"]


def test_a_shorter_lifetime_applies_to_an_open_watch(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            # Signed in 58 s ago: fine for the 1 h lifetime, 2 s left under a 60 s one.
            login = Login("user-1", "ann@example.com", ("dev",))
            env.certificate.write_text(
                issue_certificate(
                    signing_key(SECRET), env.client_id, login, config(), now=time.time() - 58
                )
            )
            watch = await open_watch(env)
            env.rewrite(settings(ttl=60))
            await watch.stays_open(0.3)
            await watch.ends(8)

    run(scenario())
