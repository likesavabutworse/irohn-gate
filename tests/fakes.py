"""A fake Kubernetes API server and small HTTP test helpers."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any


async def read_head(reader: asyncio.StreamReader) -> tuple[str, dict[str, list[str]]] | None:
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError, ConnectionError:
        return None
    lines = raw.decode().split("\r\n")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if line:
            name, _, value = line.partition(":")
            headers.setdefault(name.strip().lower(), []).append(value.strip())
    return lines[0], headers


# Upstream connections accepted by the fake API server, to check connection reuse.
ACCEPTED = [0]


async def fake_apiserver_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    ACCEPTED[0] += 1
    served = 0
    try:
        while (head := await read_head(reader)) is not None:
            served += 1
            line, headers = head
            _, path, _ = line.split(" ", 2)
            if path == "/dropsecond" and served > 1:
                return  # closes without answering, as a server that timed out an idle connection
            if "chunked" in headers.get("transfer-encoding", [""])[0]:
                body = b""
                while (size := int((await reader.readline()).strip() or b"0", 16)) > 0:
                    body += await reader.readexactly(size)
                    await reader.readexactly(2)
                await reader.readline()
            else:
                length = int(headers.get("content-length", ["0"])[0])
                body = await reader.readexactly(length) if length else b""
            if path == "/echo":
                payload = json.dumps({"line": line, "headers": headers, "body": body.decode()})
                data = payload.encode()
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(data)}\r\n\r\n".encode()
                    + data
                )
            elif path == "/stream":
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                for chunk in (b"one\n", b"two\n", b"three\n"):
                    writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                    await writer.drain()
                    await asyncio.sleep(0.3)
                writer.write(b"0\r\n\r\n")
            elif path == "/stream-forever":
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                while True:
                    writer.write(b"5\r\ntick\n\r\n")
                    await writer.drain()
                    await asyncio.sleep(0.1)
            elif path == "/upgrade" and "upgrade" in headers:
                writer.write(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                    b"Upgrade: spdy/3.1\r\n\r\n"
                )
                await writer.drain()
                while data := await reader.read(4096):
                    writer.write(data.upper())
                    await writer.drain()
                return
            else:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
    except ConnectionError, asyncio.IncompleteReadError:
        pass
    finally:
        writer.close()


def port_of(server: asyncio.Server) -> int:
    return int(server.sockets[0].getsockname()[1])


async def start_fake_apiserver() -> tuple[asyncio.Server, int]:
    server = await asyncio.start_server(fake_apiserver_handler, "127.0.0.1", 0)
    return server, port_of(server)


async def http_request(
    port: int,
    request: bytes,
    *,
    until: Callable[[bytes], bool] | None = None,
    wait: float = 5.0,
) -> bytes:
    """Send raw bytes and read until `until(data)` is true or the server closes."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(request)
    await writer.drain()
    data = b""

    async def collect() -> None:
        nonlocal data
        while chunk := await reader.read(65536):
            data += chunk
            if until is not None and until(data):
                return

    try:
        await asyncio.wait_for(collect(), wait)
    finally:
        writer.close()
    return data


def run[T](coro: Awaitable[T], timeout: float = 30.0) -> T:
    async def wrapper() -> T:
        return await asyncio.wait_for(coro, timeout)

    return asyncio.run(wrapper())


def body_of(response: bytes) -> bytes:
    return response.split(b"\r\n\r\n", 1)[1]


async def start_fake_lease_api(
    require_token: str | None = None,
) -> tuple[asyncio.Server, int, dict[str, dict[str, Any]]]:
    """A fake coordination.k8s.io Lease API with resourceVersion conflict checks.

    With `require_token`, requests without that bearer token get 401, like a real API server.
    """
    store: dict[str, dict[str, Any]] = {}
    counter = [0]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await read_head(reader)
            if head is None:
                return
            line, headers = head
            method, path, _ = line.split(" ", 2)
            length = int(headers.get("content-length", ["0"])[0])
            raw = await reader.readexactly(length) if length else b""
            body = json.loads(raw) if raw else {}
            status, payload = 404, {"kind": "Status", "code": 404}
            name = path.rsplit("/", 1)[-1]
            if require_token is not None and headers.get("authorization") != [
                f"Bearer {require_token}"
            ]:
                status, payload = 401, {"kind": "Status", "code": 401}
            elif method == "GET" and name in store:
                status, payload = 200, store[name]
            elif method == "POST" and path.endswith("/leases"):
                name = body["metadata"]["name"]
                if name in store:
                    status, payload = 409, {"kind": "Status", "code": 409}
                else:
                    counter[0] += 1
                    body["metadata"]["resourceVersion"] = str(counter[0])
                    store[name] = body
                    status, payload = 201, body
            elif method == "PUT" and name in store:
                if (
                    body["metadata"].get("resourceVersion")
                    != store[name]["metadata"]["resourceVersion"]
                ):
                    status, payload = 409, {"kind": "Status", "code": 409}
                else:
                    counter[0] += 1
                    body["metadata"]["resourceVersion"] = str(counter[0])
                    store[name] = body
                    status, payload = 200, body
            data = json.dumps(payload).encode()
            writer.write(
                f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode()
                + data
            )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, port_of(server), store
