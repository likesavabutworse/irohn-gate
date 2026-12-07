"""Byte-stream adapters, so the proxy does not care if bytes come from iroh, TCP or TLS."""

import asyncio
import contextlib
import ssl
from collections.abc import Callable
from typing import Protocol

import iroh


class TransportError(Exception):
    """A stream failed or was reset. The message is safe to log."""


def describe(exc: BaseException) -> str:
    """One line that says why. `str()` of an iroh error is empty; the text is in `message()`."""
    text = exc.message() if isinstance(exc, iroh.IrohError) else str(exc)
    return " ".join(text.split()) or type(exc).__name__


class Reader(Protocol):
    async def read(self, n: int) -> bytes:
        """Return up to n bytes. Return b"" at end of stream."""
        ...

    def at_eof(self) -> bool:
        """True if the peer closed and nothing is left to read."""
        ...


class Writer(Protocol):
    async def write(self, data: bytes) -> None: ...

    def is_closing(self) -> bool: ...

    async def finish(self) -> None:
        """Half-close: tell the peer that no more bytes follow. Best effort."""
        ...

    async def close(self) -> None:
        """Graceful full close. Queued bytes are still delivered."""
        ...

    async def abort(self) -> None:
        """Drop the stream now. Queued bytes may be lost."""
        ...


async def read_all(reader: Reader, limit: int) -> bytes:
    """Read to end of stream. Fail rather than buffer more than `limit` bytes."""
    data = b""
    while chunk := await reader.read(65536):
        data += chunk
        if len(data) > limit:
            raise TransportError("message too large")
    return data


class IrohReader:
    def __init__(self, stream: iroh.RecvStream) -> None:
        self._stream = stream

    async def read(self, n: int) -> bytes:
        try:
            return await self._stream.read(n)
        except iroh.IrohError as exc:
            raise TransportError(f"iroh read failed: {describe(exc)}") from exc

    def at_eof(self) -> bool:
        return False

    async def stop(self) -> None:
        with contextlib.suppress(iroh.IrohError):
            await self._stream.stop(0)


class IrohWriter:
    def __init__(self, stream: iroh.SendStream, reader: IrohReader | None = None) -> None:
        self._stream = stream
        self._reader = reader

    async def write(self, data: bytes) -> None:
        try:
            await self._stream.write_all(data)
        except iroh.IrohError as exc:
            raise TransportError(f"iroh write failed: {describe(exc)}") from exc

    def is_closing(self) -> bool:
        return False

    async def finish(self) -> None:
        with contextlib.suppress(iroh.IrohError):
            await self._stream.finish()

    async def close(self) -> None:
        await self.finish()

    async def abort(self) -> None:
        with contextlib.suppress(iroh.IrohError):
            await self._stream.reset(0)
        if self._reader is not None:
            await self._reader.stop()


def wrap_bi(bi: iroh.BiStream) -> tuple[IrohReader, IrohWriter]:
    reader = IrohReader(bi.recv())
    return reader, IrohWriter(bi.send(), reader)


class AsyncioReader:
    def __init__(self, reader: asyncio.StreamReader) -> None:
        self._reader = reader

    async def read(self, n: int) -> bytes:
        try:
            return await self._reader.read(n)
        except OSError as exc:  # ConnectionError and ssl.SSLError are OSError subclasses
            raise TransportError(f"socket read failed: {exc}") from exc

    def at_eof(self) -> bool:
        return self._reader.at_eof()


class AsyncioWriter:
    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self._writer = writer

    async def write(self, data: bytes) -> None:
        try:
            self._writer.write(data)
            await self._writer.drain()
        except OSError as exc:
            raise TransportError(f"socket write failed: {exc}") from exc

    def is_closing(self) -> bool:
        return self._writer.is_closing()

    async def finish(self) -> None:
        # TLS transports cannot half-close. Closing is the only way to signal EOF there.
        try:
            if self._writer.can_write_eof():
                self._writer.write_eof()
            else:
                await self.close()
        except OSError:
            pass

    async def close(self) -> None:
        self._writer.close()
        with contextlib.suppress(OSError, ssl.SSLError):
            await self._writer.wait_closed()

    async def abort(self) -> None:
        transport = self._writer.transport
        transport.abort()


async def _pipe(reader: Reader, writer: Writer, on_bytes: Callable[[int], None] | None) -> None:
    while data := await reader.read(65536):
        await writer.write(data)
        if on_bytes is not None:
            on_bytes(len(data))
    await writer.finish()


async def bridge(
    ar: Reader,
    aw: Writer,
    br: Reader,
    bw: Writer,
    *,
    on_a_to_b: Callable[[int], None] | None = None,
    on_b_to_a: Callable[[int], None] | None = None,
) -> None:
    """Copy bytes both ways until both sides reach EOF. On an error, drop both sides."""
    forward = asyncio.create_task(_pipe(ar, bw, on_a_to_b))
    backward = asyncio.create_task(_pipe(br, aw, on_b_to_a))
    try:
        await asyncio.gather(forward, backward)
    except TransportError:
        await asyncio.gather(aw.abort(), bw.abort())
    finally:
        for task in (forward, backward):
            task.cancel()
        await asyncio.gather(forward, backward, return_exceptions=True)
