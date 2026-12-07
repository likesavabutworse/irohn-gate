"""Connection to the Kubernetes API server."""

import asyncio
import ssl
import time
from pathlib import Path

from .pool import UpstreamPool
from .proxy import Connector, Upstream
from .streams import AsyncioReader, AsyncioWriter

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
CONNECT_TIMEOUT = 10.0
TOKEN_CACHE_SECONDS = 5.0


def make_upstream(
    host: str,
    port: int,
    *,
    tls: bool = True,
    ca_file: Path | None = None,
    token_file: Path | None = None,
    server_name: str | None = None,
) -> Upstream:
    """Build the fixed upstream. The service account token is re-read on each request."""
    name = server_name or host
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None) if tls else None

    async def connect() -> tuple[AsyncioReader, AsyncioWriter]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host, port, ssl=context, server_hostname=name if context else None
            ),
            CONNECT_TIMEOUT,
        )
        return AsyncioReader(reader), AsyncioWriter(writer)

    async def raw_connect() -> tuple[AsyncioReader, AsyncioWriter]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), CONNECT_TIMEOUT
        )
        return AsyncioReader(reader), AsyncioWriter(writer)

    cached: list[tuple[float, str]] = []

    def token() -> str:
        # Re-read every few seconds: bound service account tokens rotate, but not that fast.
        if token_file is None:
            return ""
        now = time.monotonic()
        if not cached or now - cached[0][0] > TOKEN_CACHE_SECONDS:
            cached[:] = [(now, token_file.read_text().strip())]
        return cached[0][1]

    connector: Connector = connect
    default_port = 443 if tls else 80
    host_header = name if port == default_port else f"{name}:{port}"
    return Upstream(
        connect=connector,
        host_header=host_header.encode(),
        token=token,
        pool=UpstreamPool(),
        raw_connect=raw_connect,
    )
