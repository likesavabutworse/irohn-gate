"""The HTTP-aware proxy, served over loopback TCP against a fake API server."""

import asyncio
import json
import time
from pathlib import Path

from irohn_gate import metrics
from irohn_gate.proxy import Identity, serve_http
from irohn_gate.streams import AsyncioReader, AsyncioWriter
from irohn_gate.upstream import make_upstream

from .fakes import ACCEPTED, body_of, http_request, port_of, run, start_fake_apiserver

IDENTITY = Identity("alice@example.com", ("readonly", "dev"))


async def start_proxy(
    upstream_port: int, token_file: Path | None = None
) -> tuple[asyncio.Server, int]:
    upstream = make_upstream("127.0.0.1", upstream_port, tls=False, token_file=token_file)

    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await serve_http(AsyncioReader(r), AsyncioWriter(w), IDENTITY, upstream)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, port_of(server)


def test_rewrites_headers_and_forwards_body(tmp_path: Path) -> None:
    token_file = tmp_path / "token"
    token_file.write_text("SA-TOKEN\n")

    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port, token_file)
        request = (
            b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1:8001\r\nAuthorization: Bearer stolen\r\n"
            b"Impersonate-User: system:admin\r\nImpersonate-Group: system:masters\r\n"
            b"Content-Length: 5\r\nConnection: close\r\n\r\nhello"
        )
        response = await http_request(port, request)
        assert response.startswith(b"HTTP/1.1 200")
        seen = json.loads(body_of(response))
        assert seen["body"] == "hello"
        headers = seen["headers"]
        assert headers["impersonate-user"] == ["alice@example.com"]
        assert headers["impersonate-group"] == ["readonly", "dev"]
        assert headers["authorization"] == ["Bearer SA-TOKEN"]
        proxy.close()
        api.close()

    run(scenario())


def test_two_requests_on_one_connection() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        one = b"GET /echo HTTP/1.1\r\nHost: x\r\n\r\n"
        two = b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        response = await http_request(port, one + two)
        assert response.count(b"HTTP/1.1 200") == 2
        proxy.close()
        api.close()

    run(scenario())


def test_streaming_response_is_not_buffered() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        start = time.monotonic()
        data = b""
        while b"one" not in data:
            data += await asyncio.wait_for(reader.read(4096), 5)
        first_chunk_at = time.monotonic() - start
        # The fake server needs about 0.9 s for all chunks. The first must arrive well before.
        assert first_chunk_at < 0.6
        while not data.endswith(b"0\r\n\r\n"):
            data += await asyncio.wait_for(reader.read(4096), 5)
        assert b"three" in data
        writer.close()
        proxy.close()
        api.close()

    run(scenario())


def test_upgrade_relays_raw_bytes_both_ways() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(
            b"POST /upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n"
            b"Upgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n"
        )
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert head.startswith(b"HTTP/1.1 101")
        writer.write(b"ping")
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"PING"
        writer.write(b"again")
        assert await asyncio.wait_for(reader.readexactly(5), 5) == b"AGAIN"
        writer.close()
        proxy.close()
        api.close()

    run(scenario())


def test_refused_upgrade_is_a_normal_response() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        response = await http_request(
            port,
            b"GET /nope HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Connection: close\r\n\r\n",
        )
        assert response.startswith(b"HTTP/1.1 403")
        proxy.close()
        api.close()

    run(scenario())


def test_rejects_non_origin_form_target() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        for method, target in (
            (b"GET", b"http://evil.example/echo"),
            (b"CONNECT", b"evil.example:443"),
        ):
            response = await http_request(
                port, method + b" " + target + b" HTTP/1.1\r\nHost: x\r\n\r\n"
            )
            assert response.startswith(b"HTTP/1.1 400")
        proxy.close()
        api.close()

    run(scenario())


def test_rejects_request_smuggling_framing() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        response = await http_request(
            port,
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /echo HTTP/1.1\r\n\r\n",
        )
        assert response.startswith(b"HTTP/1.1 400")
        assert b"200 OK" not in response
        proxy.close()
        api.close()

    run(scenario())


def test_upstream_down_gives_502() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        api.close()
        await api.wait_closed()
        proxy, port = await start_proxy(api_port)
        response = await http_request(port, b"GET /echo HTTP/1.1\r\nHost: x\r\n\r\n")
        assert response.startswith(b"HTTP/1.1 502")
        proxy.close()

    run(scenario())


def test_large_request_body() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        payload = b"x" * (3 * 1024 * 1024)
        request = (
            b"POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode()
            + payload
        )
        response = await http_request(port, request, wait=20)
        assert json.loads(body_of(response))["body"] == payload.decode()
        proxy.close()
        api.close()

    run(scenario())


def test_chunked_request_body() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        response = await http_request(
            port,
            b"POST /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        assert json.loads(body_of(response))["body"] == "hello world"
        proxy.close()
        api.close()

    run(scenario())


GET_ECHO = b"GET /echo HTTP/1.1\r\nHost: x\r\n\r\n"


def test_gets_reuse_one_upstream_connection() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        accepted = ACCEPTED[0]
        reused = metrics.sample("irohn_gate_upstream_connections_total", reuse="reused")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for _ in range(5):
            writer.write(GET_ECHO)
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert head.startswith(b"HTTP/1.1 200")
            length = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
            await reader.readexactly(length)
        writer.close()
        assert ACCEPTED[0] - accepted == 1
        assert metrics.sample("irohn_gate_upstream_connections_total", reuse="reused") == (
            reused + 4
        )
        proxy.close()
        api.close()

    run(scenario())


def test_stale_pooled_connection_is_retried() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        retries = metrics.sample("irohn_gate_upstream_retries_total")
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for _ in range(3):
            # The fake server drops every second request on a connection without answering.
            writer.write(b"GET /dropsecond HTTP/1.1\r\nHost: x\r\n\r\n")
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert head.startswith(b"HTTP/1.1 403")  # the fake answers unknown paths with 403
        writer.close()
        assert metrics.sample("irohn_gate_upstream_retries_total") >= retries + 1
        proxy.close()
        api.close()

    run(scenario())


def test_writes_do_not_use_the_pool() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        accepted = ACCEPTED[0]
        post = b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
        for _ in range(2):
            assert (await http_request(port, post)).startswith(b"HTTP/1.1 200")
        assert ACCEPTED[0] - accepted == 2
        proxy.close()
        api.close()

    run(scenario())


def test_parallel_gets_all_succeed_and_idle_pool_is_bounded() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        request = GET_ECHO.replace(b"\r\n\r\n", b"\r\nConnection: close\r\n\r\n")
        results = await asyncio.gather(*(http_request(port, request) for _ in range(40)))
        assert all(r.startswith(b"HTTP/1.1 200") for r in results)
        assert metrics.sample("irohn_gate_upstream_idle_connections") <= 64
        proxy.close()
        api.close()

    run(scenario())
