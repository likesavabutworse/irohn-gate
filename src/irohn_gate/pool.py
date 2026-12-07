"""Idle keep-alive connections to the API server.

Without reuse, every request costs a new TCP connection (and a TLS handshake). Closed sockets
sit in TIME_WAIT, so the request rate hits the ephemeral port limit: about 470 requests per
second on Linux defaults, whatever the CPU.

Only plain GET and HEAD requests use the pool, so a stale connection can be retried safely.
"""

import asyncio
from dataclasses import dataclass

import h11

from . import metrics
from .streams import Reader, Writer


@dataclass(eq=False, slots=True)
class Idle:
    reader: Reader
    writer: Writer
    conn: h11.Connection
    timer: asyncio.TimerHandle | None = None


class UpstreamPool:
    def __init__(self, max_idle: int = 64, idle_timeout: float = 30.0) -> None:
        self._max_idle = max_idle
        self._idle_timeout = idle_timeout
        self._idle: list[Idle] = []
        self._closing: set[asyncio.Task[None]] = set()

    def __len__(self) -> int:
        return len(self._idle)

    def take(self) -> Idle | None:
        """Return the most recently used idle connection that is still open."""
        while self._idle:
            entry = self._idle.pop()
            self._forget(entry)
            if not entry.reader.at_eof() and not entry.writer.is_closing():
                return entry
            self._drop(entry)
        return None

    def put(self, reader: Reader, writer: Writer, conn: h11.Connection) -> None:
        entry = Idle(reader, writer, conn)
        if len(self._idle) >= self._max_idle:
            self._drop(entry)
            return
        entry.timer = asyncio.get_running_loop().call_later(self._idle_timeout, self._expire, entry)
        self._idle.append(entry)
        metrics.UPSTREAM_IDLE.set(len(self._idle))

    def _forget(self, entry: Idle) -> None:
        if entry.timer is not None:
            entry.timer.cancel()
            entry.timer = None
        metrics.UPSTREAM_IDLE.set(len(self._idle))

    def _expire(self, entry: Idle) -> None:
        if entry in self._idle:
            self._idle.remove(entry)
            metrics.UPSTREAM_IDLE.set(len(self._idle))
            self._drop(entry)

    def _drop(self, entry: Idle) -> None:
        task = asyncio.get_running_loop().create_task(entry.writer.abort())
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)

    async def close(self) -> None:
        for entry in list(self._idle):
            self._forget(entry)
            await entry.writer.abort()
        self._idle.clear()
        metrics.UPSTREAM_IDLE.set(0)
