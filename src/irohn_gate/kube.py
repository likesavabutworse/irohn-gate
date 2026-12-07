"""Minimal Kubernetes API client for the gateway's own calls (leader election).

This talks to the API server as the gateway service account. It does not go through the
impersonation proxy.
"""

import asyncio
import json
from dataclasses import dataclass
from typing import Any

import h11

from .proxy import MAX_HEAD_BYTES, READ_SIZE, Upstream
from .streams import TransportError

REQUEST_TIMEOUT = 5.0


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: dict[str, Any]


class KubeClient:
    def __init__(self, upstream: Upstream) -> None:
        self._upstream = upstream

    async def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Response:
        return await asyncio.wait_for(self._request(method, path, body), REQUEST_TIMEOUT)

    async def _request(self, method: str, path: str, body: dict[str, Any] | None) -> Response:
        payload = json.dumps(body).encode() if body is not None else b""
        headers = [
            (b"host", self._upstream.host_header),
            (b"accept", b"application/json"),
            (b"connection", b"close"),
            (b"content-length", str(len(payload)).encode()),
        ]
        if body is not None:
            headers.append((b"content-type", b"application/json"))
        token = self._upstream.token()
        if token:
            headers.append((b"authorization", b"Bearer " + token.encode()))

        reader, writer = await self._upstream.connect()
        conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEAD_BYTES)
        try:
            events: list[h11.Event] = [h11.Request(method=method, target=path, headers=headers)]
            if payload:
                events.append(h11.Data(data=payload))
            events.append(h11.EndOfMessage())
            for event in events:
                await writer.write(conn.send(event) or b"")
            status = 0
            chunks: list[bytes] = []
            while True:
                event = conn.next_event()
                if isinstance(event, h11.Response):
                    status = event.status_code
                elif isinstance(event, h11.Data):
                    chunks.append(bytes(event.data))
                elif isinstance(event, h11.EndOfMessage):
                    break
                elif isinstance(event, type):  # NEED_DATA or PAUSED
                    data = await reader.read(READ_SIZE)
                    if data == b"" and conn.their_state is h11.SEND_BODY:
                        raise TransportError("API server closed the connection early")
                    conn.receive_data(data)
                elif isinstance(event, h11.ConnectionClosed):
                    raise TransportError("API server closed the connection early")
        except h11.ProtocolError as exc:
            raise TransportError(f"bad response from the API server: {exc}") from exc
        finally:
            await writer.abort()
        raw = b"".join(chunks)
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError as exc:
            raise TransportError(f"API server sent invalid JSON (status {status})") from exc
        return Response(status, parsed if isinstance(parsed, dict) else {})
