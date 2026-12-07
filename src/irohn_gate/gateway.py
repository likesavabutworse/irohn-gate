"""In-cluster gateway: accept iroh connections, authorize by EndpointId, proxy to the API server."""

import asyncio
import logging
from collections import defaultdict
from collections.abc import Callable, Coroutine

import iroh

from . import metrics
from .allowlist import AllowlistStore
from .proto import (
    ALPN,
    CLOSE_REVOKED,
    CLOSE_SHUTDOWN,
    CLOSE_UNAUTHORIZED,
    STREAM_HTTP,
    STREAM_PING,
)
from .proxy import Upstream, serve_http, serve_passthrough
from .streams import TransportError, describe, wrap_bi

log = logging.getLogger(__name__)

STREAM_KIND_TIMEOUT = 10.0


class Gateway:
    def __init__(
        self,
        endpoint: iroh.Endpoint,
        allowlist: AllowlistStore,
        upstream: Upstream,
        fence: Callable[[], bool] = lambda: True,
        access_log: bool = False,
    ):
        self._access_log = access_log
        # fence() is False when this process may no longer be the leader. Then it serves nothing.
        self._fence = fence
        self._endpoint = endpoint
        self._allowlist = allowlist
        self._upstream = upstream
        self._conns: defaultdict[str, set[iroh.Connection]] = defaultdict(set)
        self._tasks: set[asyncio.Task[None]] = set()

    def revoke(self, client_ids: set[str]) -> None:
        """Close every open connection of the given keys. Called when the allowlist changes."""
        for client_id in client_ids:
            for conn in list(self._conns.get(client_id, ())):
                log.warning("revoking connection of %s", client_id[:8])
                metrics.REVOCATIONS.inc()
                conn.close(CLOSE_REVOKED, b"revoked")

    def _spawn(self, coro: Coroutine[None, None, None]) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def run(self) -> None:
        """Accept connections until the endpoint closes."""
        log.info("gateway listening, endpoint id %s", self._endpoint.id())
        watcher = asyncio.create_task(self._allowlist.watch())
        try:
            while (incoming := await self._endpoint.accept_next()) is not None:
                self._spawn(self._handle_incoming(incoming))
        finally:
            watcher.cancel()
            for conns in self._conns.values():
                for conn in list(conns):
                    conn.close(CLOSE_SHUTDOWN, b"shutdown")
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(watcher, *self._tasks, return_exceptions=True)

    async def _handle_incoming(self, incoming: iroh.Incoming) -> None:
        try:
            conn = await (await incoming.accept()).connect()
        except iroh.IrohError as exc:
            log.info("handshake failed: %s", describe(exc))
            return
        peer = str(conn.remote_id())
        entry = self._allowlist.lookup(peer)
        if conn.alpn() != ALPN or entry is None:
            log.warning("rejected peer %s", peer[:8])
            metrics.CONNECTIONS.labels("rejected").inc()
            conn.close(CLOSE_UNAUTHORIZED, b"unauthorized")
            return
        log.info("peer %s connected", peer[:8])
        metrics.CONNECTIONS.labels("accepted").inc()
        metrics.CONNECTIONS_ACTIVE.labels(entry.label).inc()
        self._conns[peer].add(conn)
        try:
            while True:
                try:
                    bi = await conn.accept_bi()
                except iroh.IrohError:
                    break
                self._spawn(self._handle_stream(peer, bi))
        finally:
            self._conns[peer].discard(conn)
            metrics.CONNECTIONS_ACTIVE.labels(entry.label).dec()
            log.info("peer %s disconnected", peer[:8])

    async def _handle_stream(self, peer: str, bi: iroh.BiStream) -> None:
        reader, writer = wrap_bi(bi)
        if not self._fence():
            metrics.STREAMS.labels("fenced").inc()
            await writer.abort()
            return
        try:
            kind = await asyncio.wait_for(reader.read(1), STREAM_KIND_TIMEOUT)
        except TransportError, TimeoutError:
            await writer.abort()
            return
        if kind == STREAM_PING:
            metrics.STREAMS.labels("ping").inc()
            metrics.HEARTBEATS.inc()
            await writer.write(STREAM_PING)
            await writer.finish()
            return
        if kind != STREAM_HTTP:
            metrics.STREAMS.labels("invalid").inc()
            await writer.abort()
            return
        # Look the key up again: the allowlist can change while the connection stays open.
        entry = self._allowlist.lookup(peer)
        if entry is None:
            await writer.abort()
            return
        metrics.STREAMS.labels("http").inc()
        metrics.STREAMS_ACTIVE.labels(entry.label).inc()
        try:
            if entry.identity is None:
                await serve_passthrough(
                    reader,
                    writer,
                    self._upstream,
                    client_label=entry.label,
                    access_log=self._access_log,
                )
            else:
                await serve_http(
                    reader,
                    writer,
                    entry.identity,
                    self._upstream,
                    client_label=entry.label,
                    access_log=self._access_log,
                )
        finally:
            metrics.STREAMS_ACTIVE.labels(entry.label).dec()
