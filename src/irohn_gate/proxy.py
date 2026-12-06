"""HTTP-aware proxy for one client connection.

The client side is an iroh stream that carries raw HTTP/1.1. For each request this module:
  1. strips every credential the client sent and every impersonation header,
  2. adds the gateway token and the Impersonate-* headers for the authorized identity,
  3. sends the request to the fixed upstream on a fresh connection,
  4. relays the response with no buffering (watch, logs -f),
  5. after "101 Switching Protocols" (exec, attach, port-forward) relays raw bytes both ways.

h11 parses and re-serializes both sides. The proxy never forwards bytes it has not parsed,
except after an upgrade the upstream accepted. That blocks request smuggling.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import h11

from .streams import Reader, TransportError, Writer, bridge

log = logging.getLogger(__name__)

MAX_HEAD_BYTES = 64 * 1024
READ_SIZE = 65536
# kube-apiserver accepts a bearer token in this WebSocket subprotocol. Strip it so a client
# token can never be used in place of the gateway token.
_WS_BEARER_PREFIX = b"base64url.bearer.authorization.k8s.io."

type HeaderList = list[tuple[bytes, bytes]]
type Connector = Callable[[], Awaitable[tuple[Reader, Writer]]]


@dataclass(frozen=True, slots=True)
class Identity:
    user: str
    groups: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Upstream:
    """The only place requests can go. The client cannot change it."""

    connect: Connector
    host_header: bytes
    token: Callable[[], str]


def rewrite_request_headers(
    headers: HeaderList, identity: Identity, host: bytes, token: str
) -> HeaderList:
    out: HeaderList = []
    for name, value in headers:
        lowered = name.lower()
        if lowered in (b"authorization", b"host", b"proxy-authorization"):
            continue
        if lowered.startswith((b"impersonate-", b"x-remote-")):
            continue
        if lowered == b"sec-websocket-protocol":
            kept = [
                p.strip()
                for p in value.split(b",")
                if p.strip() and not p.strip().startswith(_WS_BEARER_PREFIX)
            ]
            if not kept:
                continue
            value = b", ".join(kept)
        out.append((name, value))
    out.append((b"host", host))
    if token:  # empty only in plain-HTTP test setups; the CLI requires a token file with TLS
        out.append((b"authorization", b"Bearer " + token.encode()))
    out.append((b"impersonate-user", identity.user.encode()))
    out.extend((b"impersonate-group", group.encode()) for group in identity.groups)
    return out


async def _next_event(conn: h11.Connection, reader: Reader) -> h11.Event | type[h11.PAUSED]:
    while True:
        event = conn.next_event()
        if not isinstance(event, type):
            return event
        if event is h11.PAUSED:
            return event
        # NEED_DATA. An empty read tells h11 that the peer closed.
        conn.receive_data(await reader.read(READ_SIZE))


async def _send(conn: h11.Connection, writer: Writer, event: h11.Event) -> None:
    data = conn.send(event)
    if data is not None and data != b"":
        await writer.write(data)


async def _reject(client: h11.Connection, writer: Writer, status: int, message: str) -> None:
    body = message.encode() + b"\n"
    headers = [
        (b"content-type", b"text/plain; charset=utf-8"),
        (b"content-length", str(len(body)).encode()),
        (b"connection", b"close"),
    ]
    try:
        await _send(client, writer, h11.Response(status_code=status, headers=headers))
        await _send(client, writer, h11.Data(data=body))
        await _send(client, writer, h11.EndOfMessage())
    except h11.ProtocolError:
        # The parser is in an error state, so h11 will not serialize. Write a minimal reply.
        head = (
            f"HTTP/1.1 {status} Error\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        )
        await writer.write(head.encode() + body)


async def _pump_request(
    client: h11.Connection, cr: Reader, upstream: h11.Connection, uw: Writer
) -> None:
    while True:
        event = await _next_event(client, cr)
        if event is h11.PAUSED or isinstance(event, h11.ConnectionClosed):
            raise TransportError("client left before the request was complete")
        if isinstance(event, h11.Data):
            await _send(upstream, uw, h11.Data(data=bytes(event.data)))
        elif isinstance(event, h11.EndOfMessage):
            await _send(upstream, uw, h11.EndOfMessage(headers=event.headers))
            return


async def _pump_response(
    upstream: h11.Connection, ur: Reader, client: h11.Connection, cw: Writer
) -> bool:
    """Relay the response. Return True if the upstream accepted a protocol switch."""
    while True:
        event = await _next_event(upstream, ur)
        if isinstance(event, h11.InformationalResponse):
            await _send(
                client,
                cw,
                h11.InformationalResponse(
                    status_code=event.status_code, headers=event.headers, reason=event.reason
                ),
            )
            if event.status_code == 101:
                return True
        elif isinstance(event, h11.Response):
            await _send(
                client,
                cw,
                h11.Response(
                    status_code=event.status_code, headers=event.headers, reason=event.reason
                ),
            )
        elif isinstance(event, h11.Data):
            await _send(client, cw, h11.Data(data=bytes(event.data)))
        elif isinstance(event, h11.EndOfMessage):
            await _send(client, cw, h11.EndOfMessage(headers=event.headers))
            return False
        else:
            raise TransportError("upstream closed before the response was complete")


async def _relay(
    client: h11.Connection,
    cr: Reader,
    cw: Writer,
    upstream: h11.Connection,
    ur: Reader,
    uw: Writer,
) -> bool:
    """Run one request/response exchange. Return True if the client connection can be reused."""
    t_req = asyncio.create_task(_pump_request(client, cr, upstream, uw))
    t_resp = asyncio.create_task(_pump_response(upstream, ur, client, cw))
    pending = {t_req, t_resp}
    try:
        while t_resp in pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            if t_req in done:
                t_req.result()
        switched = t_resp.result()
    finally:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    if switched:
        if not t_req.done():
            raise TransportError("upgrade accepted before the request body was complete")
        # Bytes the client sent right after its request head belong to the upgraded stream.
        client_tail, _ = client.trailing_data
        upstream_tail, _ = upstream.trailing_data
        if upstream_tail:
            await cw.write(upstream_tail)
        if client_tail:
            await uw.write(client_tail)
        await bridge(cr, cw, ur, uw)
        return False
    # If the response ended before the request body was read, the connection state is unclear.
    return t_req.done() and client.our_state is h11.DONE and client.their_state is h11.DONE


async def _serve_one(
    client: h11.Connection,
    cr: Reader,
    cw: Writer,
    identity: Identity,
    upstream_cfg: Upstream,
) -> bool:
    try:
        event = await _next_event(client, cr)
    except h11.RemoteProtocolError as exc:
        log.info("bad request from client: %s", exc)
        await _reject(client, cw, 400, "bad request")
        return False
    if not isinstance(event, h11.Request):
        return False
    # Only origin-form targets. This also rejects CONNECT and absolute-form proxy requests.
    if not event.target.startswith(b"/"):
        await _reject(client, cw, 400, "only origin-form request targets are accepted")
        return False

    names = {name for name, _ in event.headers}
    if b"content-length" in names and b"transfer-encoding" in names:
        # RFC 9112 6.1: conflicting framing is how request smuggling works. h11 accepts it.
        await _reject(client, cw, 400, "both Content-Length and Transfer-Encoding are set")
        return False

    headers = rewrite_request_headers(
        list(event.headers), identity, upstream_cfg.host_header, upstream_cfg.token()
    )
    try:
        ur, uw = await upstream_cfg.connect()
    except (TransportError, OSError, TimeoutError) as exc:
        log.warning("upstream connect failed: %s", exc)
        await _reject(client, cw, 502, "gateway could not reach the Kubernetes API server")
        return False

    upstream = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEAD_BYTES)
    try:
        await _send(
            upstream, uw, h11.Request(method=event.method, target=event.target, headers=headers)
        )
        return await _relay(client, cr, cw, upstream, ur, uw)
    except h11.RemoteProtocolError as exc:
        log.warning("protocol error: %s", exc)
        return False
    finally:
        await uw.abort()


async def serve_http(cr: Reader, cw: Writer, identity: Identity, upstream: Upstream) -> None:
    """Serve HTTP/1.1 requests from one client stream until it closes."""
    client = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEAD_BYTES)
    try:
        while await _serve_one(client, cr, cw, identity, upstream):
            client.start_next_cycle()
    except (TransportError, h11.LocalProtocolError) as exc:
        log.info("stream ended: %s", exc)
        await cw.abort()
        return
    await cw.close()
