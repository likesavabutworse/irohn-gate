"""HTTP-aware proxy for one client connection.

The client side is an iroh stream that carries raw HTTP/1.1. For each request this module:
  1. strips every credential the client sent and every impersonation header,
  2. adds the gateway token and the Impersonate-* headers for the authorized identity,
  3. sends the request to the fixed upstream (a pooled keep-alive connection for plain GET/HEAD),
  4. relays the response with no buffering (watch, logs -f),
  5. after "101 Switching Protocols" (exec, attach, port-forward) relays raw bytes both ways.

h11 parses and re-serializes both sides. The proxy never forwards bytes it has not parsed,
except after an upgrade the upstream accepted. That blocks request smuggling.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import h11

from . import metrics
from .pool import UpstreamPool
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


@dataclass(slots=True)
class Exchange:
    """One proxied request, for metrics and the access log."""

    client: str
    method: str
    path: str
    started: float = field(default_factory=time.monotonic)
    status: int = 0
    up: int = 0
    down: int = 0


@dataclass(frozen=True, slots=True)
class Upstream:
    """The only place requests can go. The client cannot change it."""

    connect: Connector
    host_header: bytes
    token: Callable[[], str]
    pool: UpstreamPool | None = None
    # No TLS from the gateway: for passthrough, where the client runs TLS end to end.
    raw_connect: Connector | None = None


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
    client: h11.Connection, cr: Reader, upstream: h11.Connection, uw: Writer, exch: Exchange
) -> None:
    while True:
        event = await _next_event(client, cr)
        if event is h11.PAUSED or isinstance(event, h11.ConnectionClosed):
            raise TransportError("client left before the request was complete")
        if isinstance(event, h11.Data):
            exch.up += len(event.data)
            await _send(upstream, uw, h11.Data(data=bytes(event.data)))
        elif isinstance(event, h11.EndOfMessage):
            await _send(upstream, uw, h11.EndOfMessage(headers=event.headers))
            return


async def _pump_response(
    upstream: h11.Connection, ur: Reader, client: h11.Connection, cw: Writer, exch: Exchange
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
                exch.status = 101
                return True
        elif isinstance(event, h11.Response):
            exch.status = event.status_code
            metrics.REQUEST_SECONDS.observe(time.monotonic() - exch.started)
            await _send(
                client,
                cw,
                h11.Response(
                    status_code=event.status_code, headers=event.headers, reason=event.reason
                ),
            )
        elif isinstance(event, h11.Data):
            exch.down += len(event.data)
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
    exch: Exchange,
) -> bool:
    """Run one request/response exchange. Return True if the client connection can be reused."""
    t_req = asyncio.create_task(_pump_request(client, cr, upstream, uw, exch))
    t_resp = asyncio.create_task(_pump_response(upstream, ur, client, cw, exch))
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
        metrics.UPGRADES.labels(exch.client).inc()
        metrics.UPGRADES_ACTIVE.inc()
        try:
            await bridge(
                cr,
                cw,
                ur,
                uw,
                on_a_to_b=lambda n: setattr(exch, "up", exch.up + n),
                on_b_to_a=lambda n: setattr(exch, "down", exch.down + n),
            )
        finally:
            metrics.UPGRADES_ACTIVE.dec()
        return False
    # If the response ended before the request body was read, the connection state is unclear.
    return t_req.done() and client.our_state is h11.DONE and client.their_state is h11.DONE


async def _serve_one(
    client: h11.Connection,
    cr: Reader,
    cw: Writer,
    identity: Identity,
    upstream_cfg: Upstream,
    label: str,
    access_log: bool,
) -> bool:
    try:
        event = await _next_event(client, cr)
    except h11.RemoteProtocolError as exc:
        log.info("bad request from client: %s", exc)
        metrics.REJECTED.labels("bad_request").inc()
        await _reject(client, cw, 400, "bad request")
        return False
    if not isinstance(event, h11.Request):
        return False
    # Only origin-form targets. This also rejects CONNECT and absolute-form proxy requests.
    if not event.target.startswith(b"/"):
        metrics.REJECTED.labels("non_origin_target").inc()
        await _reject(client, cw, 400, "only origin-form request targets are accepted")
        return False

    names = {name for name, _ in event.headers}
    if b"content-length" in names and b"transfer-encoding" in names:
        # RFC 9112 6.1: conflicting framing is how request smuggling works. h11 accepts it.
        metrics.REJECTED.labels("ambiguous_framing").inc()
        await _reject(client, cw, 400, "both Content-Length and Transfer-Encoding are set")
        return False

    headers = rewrite_request_headers(
        list(event.headers), identity, upstream_cfg.host_header, upstream_cfg.token()
    )
    path = event.target.split(b"?", 1)[0].decode("latin-1")
    exch = Exchange(label, event.method.decode("latin-1"), path)
    if upstream_cfg.pool is not None and _poolable(event, names):
        try:
            return await _serve_pooled(client, cr, cw, event, headers, upstream_cfg, exch)
        finally:
            _record(exch, access_log)
    try:
        ur, uw = await upstream_cfg.connect()
    except (TransportError, OSError, TimeoutError) as exc:
        log.warning("upstream connect failed: %s", exc)
        metrics.UPSTREAM_ERRORS.inc()
        metrics.REJECTED.labels("upstream_unreachable").inc()
        await _reject(client, cw, 502, "gateway could not reach the Kubernetes API server")
        return False

    metrics.UPSTREAM_CONNECTIONS.labels("new").inc()
    upstream = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEAD_BYTES)
    try:
        await _send(
            upstream, uw, h11.Request(method=event.method, target=event.target, headers=headers)
        )
        return await _relay(client, cr, cw, upstream, ur, uw, exch)
    except h11.RemoteProtocolError as exc:
        log.warning("protocol error: %s", exc)
        return False
    finally:
        await uw.abort()
        _record(exch, access_log)


def _poolable(request: h11.Request, names: set[bytes]) -> bool:
    """Plain GET or HEAD: no body and no upgrade. Safe to retry on a stale connection."""
    if request.method not in (b"GET", b"HEAD"):
        return False
    return not names & {b"content-length", b"transfer-encoding", b"upgrade", b"expect"}


async def _serve_pooled(
    client: h11.Connection,
    cr: Reader,
    cw: Writer,
    request: h11.Request,
    headers: HeaderList,
    cfg: Upstream,
    exch: Exchange,
) -> bool:
    """Proxy one bodyless request over a pooled connection. Return True to keep the client open."""
    pool = cfg.pool
    if pool is None:
        raise TransportError("no pool")
    try:
        end = await _next_event(client, cr)
    except h11.RemoteProtocolError:
        return False
    if not isinstance(end, h11.EndOfMessage):
        return False

    for attempt in (0, 1):
        entry = pool.take() if attempt == 0 else None
        reused = entry is not None
        try:
            if entry is not None:
                ur, uw, upstream = entry.reader, entry.writer, entry.conn
            else:
                ur, uw = await cfg.connect()
                upstream = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEAD_BYTES)
        except (TransportError, OSError, TimeoutError) as exc:
            log.warning("upstream connect failed: %s", exc)
            metrics.UPSTREAM_ERRORS.inc()
            metrics.REJECTED.labels("upstream_unreachable").inc()
            await _reject(client, cw, 502, "gateway could not reach the Kubernetes API server")
            return False
        metrics.UPSTREAM_CONNECTIONS.labels("reused" if reused else "new").inc()
        try:
            await _send(
                upstream,
                uw,
                h11.Request(method=request.method, target=request.target, headers=headers),
            )
            await _send(upstream, uw, h11.EndOfMessage())
            switched = await _pump_response(upstream, ur, client, cw, exch)
        except (TransportError, h11.ProtocolError) as exc:
            await uw.abort()
            if reused and exch.status == 0 and exch.down == 0:
                # The server closed the idle connection. Nothing reached the client yet.
                metrics.UPSTREAM_RETRIES.inc()
                continue
            log.info("upstream exchange failed: %s", exc)
            return False
        if switched:
            await uw.abort()
            return False
        if (
            upstream.our_state is h11.DONE
            and upstream.their_state is h11.DONE
            and not upstream.trailing_data[0]
        ):
            upstream.start_next_cycle()
            pool.put(ur, uw, upstream)
        else:
            await uw.abort()
        return client.our_state is h11.DONE and client.their_state is h11.DONE
    return False


def _record(exch: Exchange, access_log: bool) -> None:
    code = f"{exch.status // 100}xx" if exch.status else "none"
    metrics.REQUESTS.labels(exch.client, code).inc()
    metrics.BYTES.labels(exch.client, "to_upstream").inc(exch.up)
    metrics.BYTES.labels(exch.client, "to_client").inc(exch.down)
    if access_log:
        seconds = time.monotonic() - exch.started
        log.info(
            "access client=%s method=%s path=%s status=%d seconds=%.3f up=%d down=%d",
            exch.client,
            exch.method,
            exch.path,
            exch.status,
            seconds,
            exch.up,
            exch.down,
            extra={
                "client": exch.client,
                "method": exch.method,
                "path": exch.path,
                "status": exch.status,
                "seconds": round(seconds, 3),
                "bytes_up": exch.up,
                "bytes_down": exch.down,
            },
        )


async def serve_http(
    cr: Reader,
    cw: Writer,
    identity: Identity,
    upstream: Upstream,
    *,
    client_label: str = "unknown",
    access_log: bool = False,
) -> None:
    """Serve HTTP/1.1 requests from one client stream until it closes."""
    client = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEAD_BYTES)
    try:
        while await _serve_one(client, cr, cw, identity, upstream, client_label, access_log):
            client.start_next_cycle()
    except (TransportError, h11.LocalProtocolError) as exc:
        log.info("stream ended: %s", exc)
        await cw.abort()
        return
    await cw.close()


async def serve_passthrough(
    cr: Reader, cw: Writer, upstream_cfg: Upstream, *, client_label: str, access_log: bool
) -> None:
    """Copy one client connection to the fixed upstream without reading or changing it."""
    exch = Exchange(client_label, "PASSTHROUGH", "-")
    try:
        if upstream_cfg.raw_connect is None:
            raise TransportError("passthrough is not configured")
        ur, uw = await upstream_cfg.raw_connect()
    except (TransportError, OSError, TimeoutError) as exc:
        log.warning("upstream connect failed: %s", exc)
        metrics.UPSTREAM_ERRORS.inc()
        await cw.abort()
        return
    metrics.UPSTREAM_CONNECTIONS.labels("new").inc()
    try:
        await bridge(
            cr,
            cw,
            ur,
            uw,
            on_a_to_b=lambda n: setattr(exch, "up", exch.up + n),
            on_b_to_a=lambda n: setattr(exch, "down", exch.down + n),
        )
    finally:
        await uw.abort()
        metrics.BYTES.labels(client_label, "to_upstream").inc(exch.up)
        metrics.BYTES.labels(client_label, "to_client").inc(exch.down)
        if access_log:
            log.info(
                "passthrough client=%s seconds=%.3f up=%d down=%d",
                client_label,
                time.monotonic() - exch.started,
                exch.up,
                exch.down,
            )
