"""Connection to the Kubernetes API server."""

import asyncio
import ssl
from pathlib import Path

from .proxy import Connector, Upstream
from .streams import AsyncioReader, AsyncioWriter

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
CONNECT_TIMEOUT = 10.0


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

    def token() -> str:
        return token_file.read_text().strip() if token_file else ""

    connector: Connector = connect
    default_port = 443 if tls else 80
    host_header = name if port == default_port else f"{name}:{port}"
    return Upstream(connect=connector, host_header=host_header.encode(), token=token)
