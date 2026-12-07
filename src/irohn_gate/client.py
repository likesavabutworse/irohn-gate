"""Client: local loopback listener that tunnels each TCP connection over iroh to the gateway."""

import asyncio
import contextlib
import logging

import iroh

from .proto import ALPN, CLOSE_MESSAGES, STREAM_HTTP, STREAM_PING
from .streams import (
    AsyncioReader,
    AsyncioWriter,
    IrohReader,
    IrohWriter,
    TransportError,
    bridge,
    describe,
    wrap_bi,
)

log = logging.getLogger(__name__)

DIAL_TIMEOUT = 8.0


class TunnelError(Exception):
    """The tunnel is not usable. The message is shown to the kubectl user."""


class Tunnel:
    """One shared iroh connection to the gateway. It redials when the connection is gone."""

    def __init__(
        self,
        endpoint: iroh.Endpoint,
        gateway: iroh.EndpointAddr,
        *,
        heartbeat_interval: float = 3.0,
        heartbeat_timeout: float = 3.0,
        heartbeat_misses: int = 2,
    ) -> None:
        self._endpoint = endpoint
        self._gateway = gateway
        self._conn: iroh.Connection | None = None
        self._lock = asyncio.Lock()
        self._hb = (heartbeat_interval, heartbeat_timeout, heartbeat_misses)
        self._hb_task: asyncio.Task[None] | None = None

    def start(self) -> None:
        """Start the heartbeat. QUIC alone takes about 30 s to notice a frozen gateway."""
        if self._hb_task is None:
            self._hb_task = asyncio.create_task(self._heartbeat())

    async def stop(self) -> None:
        if self._hb_task is not None:
            self._hb_task.cancel()
            await asyncio.gather(self._hb_task, return_exceptions=True)
            self._hb_task = None

    async def _ping(self) -> bool:
        try:
            conn = self._conn
            if conn is None:
                return True
            reader, writer = wrap_bi(await conn.open_bi())
            await writer.write(STREAM_PING)
            await writer.finish()
            return await reader.read(1) == STREAM_PING
        except TransportError, iroh.IrohError:
            return False

    async def _heartbeat(self) -> None:
        interval, timeout, max_misses = self._hb
        misses = 0
        while True:
            await asyncio.sleep(interval)
            try:
                alive = await asyncio.wait_for(self._ping(), timeout)
            except TimeoutError:
                alive = False
            misses = 0 if alive else misses + 1
            if misses >= max_misses:
                log.warning("gateway is not answering, dropping the connection")
                if self._conn is not None:
                    self._conn.close(0, b"heartbeat")
                self._conn = None
                misses = 0

    @property
    def connection(self) -> iroh.Connection | None:
        return self._conn

    def close_reason(self) -> str | None:
        """Why the gateway closed the connection, as a readable message."""
        conn = self._conn
        if conn is None:
            return None
        reason = conn.close_reason()
        if reason is None:
            return None
        for code, message in CLOSE_MESSAGES.items():
            if f"code {code})" in reason:
                return message
        return reason

    async def _dial(self) -> iroh.Connection:
        try:
            return await asyncio.wait_for(self._endpoint.connect(self._gateway, ALPN), DIAL_TIMEOUT)
        except (iroh.IrohError, TimeoutError) as exc:
            raise TunnelError(f"cannot reach the gateway: {describe(exc)}") from exc

    async def _connection(self, *, fresh: bool = False) -> iroh.Connection:
        async with self._lock:
            if fresh or self._conn is None or self._conn.close_reason() is not None:
                self._conn = await self._dial()
            return self._conn

    async def open(self) -> tuple[IrohReader, IrohWriter]:
        """Open a stream. Redial once if the shared connection turns out to be dead."""
        conn = await self._connection()
        try:
            return await self._open_http(conn)
        except iroh.IrohError, TransportError:
            pass
        conn = await self._connection(fresh=True)
        try:
            return await self._open_http(conn)
        except (iroh.IrohError, TransportError) as exc:
            raise TunnelError(
                self.close_reason() or f"cannot open a stream: {describe(exc)}"
            ) from exc

    @staticmethod
    async def _open_http(conn: iroh.Connection) -> tuple[IrohReader, IrohWriter]:
        reader, writer = wrap_bi(await conn.open_bi())
        await writer.write(STREAM_HTTP)
        return reader, writer


def _error_response(message: str) -> bytes:
    body = f"irohn-gate: {message}\n".encode()
    head = (
        f"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    )
    return head.encode() + body


async def handle_local(
    tunnel: Tunnel, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    local_r, local_w = AsyncioReader(reader), AsyncioWriter(writer)
    try:
        try:
            remote_r, remote_w = await tunnel.open()
        except TunnelError as exc:
            log.warning("%s", exc)
            await local_w.write(_error_response(str(exc)))
            await local_w.close()
            return
        sent = _CountingWriter(local_w)
        await bridge(local_r, sent, remote_r, remote_w)
        if sent.count == 0:
            # The gateway closed the stream before answering. Say why instead of a bare EOF.
            reason = tunnel.close_reason() or "the gateway closed the connection"
            log.warning("%s", reason)
            with contextlib.suppress(TransportError):
                await local_w.write(_error_response(reason))
    except TransportError as exc:
        log.info("local connection ended: %s", exc)
    finally:
        await local_w.close()


class _CountingWriter:
    """Counts bytes written to the local client, to tell an empty reply from a normal one."""

    def __init__(self, inner: AsyncioWriter) -> None:
        self._inner = inner
        self.count = 0

    def is_closing(self) -> bool:
        return self._inner.is_closing()

    async def write(self, data: bytes) -> None:
        self.count += len(data)
        await self._inner.write(data)

    async def finish(self) -> None:
        await self._inner.finish()

    async def close(self) -> None:
        await self._inner.close()

    async def abort(self) -> None:
        # Before the first byte, keep the socket so handle_local can still send an explanation.
        if self.count:
            await self._inner.abort()


async def serve_local(tunnel: Tunnel, host: str, port: int) -> asyncio.Server:
    """Listen on loopback only. Anyone on this machine who can reach the port gets your access."""
    return await asyncio.start_server(lambda r, w: handle_local(tunnel, r, w), host=host, port=port)
