"""In-cluster gateway: accept iroh connections, authorize by EndpointId, proxy to the API server."""

import asyncio
import json
import logging
import time
from collections import defaultdict
from collections.abc import Callable, Coroutine

import iroh

from . import metrics
from .allowlist import AllowlistStore, ClientEntry
from .oidc import (
    OidcError,
    ProviderError,
    Session,
    TokenVerifier,
    check_certificate,
    issue_certificate,
    nonce_for,
)
from .proto import (
    ALPN,
    CLOSE_DENIED,
    CLOSE_EXPIRED,
    CLOSE_REVOKED,
    CLOSE_SHUTDOWN,
    CLOSE_UNAUTHORIZED,
    MAX_LOGIN_MESSAGE,
    STREAM_CERTIFICATE,
    STREAM_ENROLL,
    STREAM_HTTP,
    STREAM_PING,
)
from .proxy import Upstream, serve_http, serve_passthrough
from .streams import IrohReader, IrohWriter, TransportError, describe, read_all, wrap_bi

log = logging.getLogger(__name__)

STREAM_KIND_TIMEOUT = 10.0
# Limits for keys that are not (yet) authorized. They exist only with OIDC enabled.
PENDING_TIMEOUT = 10.0
MAX_PENDING = 64
MAX_PENDING_STREAMS = 4


class Peer:
    """One connection and what authorizes it."""

    def __init__(self, conn: iroh.Connection, client_id: str) -> None:
        self.conn = conn
        self.id = client_id
        self.authorized: ClientEntry | None = None
        self.certificate: str | None = None
        self.expiry: asyncio.TimerHandle | None = None
        self.pending_streams = 0


class Gateway:
    def __init__(
        self,
        endpoint: iroh.Endpoint,
        allowlist: AllowlistStore,
        upstream: Upstream,
        fence: Callable[[], bool] = lambda: True,
        access_log: bool = False,
        signing_key: bytes | None = None,
        verifier: TokenVerifier | None = None,
    ):
        self._signing_key = signing_key
        self._verifier = verifier or TokenVerifier()
        self._peers: set[Peer] = set()
        self._pending = 0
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

    def recheck(self) -> None:
        """Close certificate sessions that the new settings no longer allow as they were."""
        for peer in list(self._peers):
            if peer.certificate is None or peer.authorized is None:
                continue
            if self._allowlist.lookup(peer.id) is not None:
                continue
            session = self._session(peer)
            if session is None or session.identity != peer.authorized.identity:
                log.warning("closing the login of %s: settings changed", peer.id[:8])
                metrics.REVOCATIONS.inc()
                peer.conn.close(CLOSE_DENIED, b"denied")
            else:
                self._expire_at(peer, session.expires)  # the lifetime may have changed

    def _entry(self, peer: Peer) -> ClientEntry | None:
        """Who this connection is right now. A static entry wins over a certificate."""
        if static := self._allowlist.lookup(peer.id):
            return static
        session = self._session(peer)
        return None if session is None else ClientEntry(peer.id, session.identity, "oidc")

    def _session(self, peer: Peer) -> Session | None:
        config = self._allowlist.oidc
        if peer.certificate is None or config is None or self._signing_key is None:
            return None
        try:
            return check_certificate(self._signing_key, peer.certificate, peer.id, config)
        except OidcError:
            return None

    def _expire_at(self, peer: Peer, expires: int) -> None:
        """An open watch or exec must not outlive the login."""
        if peer.expiry is not None:
            peer.expiry.cancel()
        peer.expiry = asyncio.get_running_loop().call_later(
            max(0.0, expires - time.time()), peer.conn.close, CLOSE_EXPIRED, b"expired"
        )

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
        client_id = str(conn.remote_id())
        static = self._allowlist.lookup(client_id)
        can_log_in = self._allowlist.oidc is not None and self._signing_key is not None
        if conn.alpn() != ALPN or (
            static is None and (not can_log_in or self._pending >= MAX_PENDING)
        ):
            log.warning("rejected peer %s", client_id[:8])
            metrics.CONNECTIONS.labels("rejected").inc()
            conn.close(CLOSE_UNAUTHORIZED, b"unauthorized")
            return
        peer = Peer(conn, client_id)
        self._peers.add(peer)
        self._conns[client_id].add(conn)
        deadline = None
        if static is None:
            self._pending += 1
            deadline = asyncio.get_running_loop().call_later(PENDING_TIMEOUT, self._drop, peer)
        else:
            self._admit(peer, static)
        try:
            while True:
                try:
                    bi = await conn.accept_bi()
                except iroh.IrohError:
                    break
                self._spawn(self._handle_stream(peer, bi))
        finally:
            if deadline is not None:
                deadline.cancel()
                self._pending -= 1
            if peer.expiry is not None:
                peer.expiry.cancel()
            self._peers.discard(peer)
            self._conns[client_id].discard(conn)
            if peer.authorized is not None:
                metrics.CONNECTIONS_ACTIVE.labels(peer.authorized.label).dec()
            elif static is None:
                metrics.CONNECTIONS.labels("rejected").inc()
            log.info("peer %s disconnected", client_id[:8])

    def _admit(self, peer: Peer, entry: ClientEntry) -> None:
        if peer.authorized is None:
            log.info("peer %s connected", peer.id[:8])
            metrics.CONNECTIONS.labels("accepted").inc()
            metrics.CONNECTIONS_ACTIVE.labels(entry.label).inc()
            peer.authorized = entry

    def _drop(self, peer: Peer) -> None:
        if peer.authorized is None:
            peer.conn.close(CLOSE_UNAUTHORIZED, b"unauthorized")

    async def _handle_stream(self, peer: Peer, bi: iroh.BiStream) -> None:
        reader, writer = wrap_bi(bi)
        if not self._fence():
            metrics.STREAMS.labels("fenced").inc()
            await writer.abort()
            return
        if peer.authorized is None:
            peer.pending_streams += 1
            if peer.pending_streams > MAX_PENDING_STREAMS:
                self._drop(peer)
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
        if kind in (STREAM_ENROLL, STREAM_CERTIFICATE):
            await self._login(peer, kind, reader, writer)
            return
        if kind != STREAM_HTTP:
            metrics.STREAMS.labels("invalid").inc()
            await writer.abort()
            return
        # Check again: the allowlist can change, or a certificate expire, on an open connection.
        entry = self._entry(peer)
        if entry is None:
            expired = peer.certificate is not None
            peer.conn.close(
                CLOSE_EXPIRED if expired else CLOSE_UNAUTHORIZED,
                b"expired" if expired else b"unauthorized",
            )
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

    async def _login(self, peer: Peer, kind: bytes, reader: IrohReader, writer: IrohWriter) -> None:
        try:
            message = await asyncio.wait_for(
                read_all(reader, MAX_LOGIN_MESSAGE), STREAM_KIND_TIMEOUT
            )
            if kind == STREAM_ENROLL:
                answer = await self._enroll(peer, message.decode("ascii", "replace"))
            else:
                answer = self._present(peer, message.decode("ascii", "replace"))
            await writer.write(json.dumps(answer).encode())
            await writer.finish()
        except TransportError, TimeoutError:
            await writer.abort()

    async def _enroll(self, peer: Peer, token: str) -> dict[str, object]:
        config = self._allowlist.oidc
        if config is None or self._signing_key is None:
            return {"error": "this gateway does not accept OIDC logins"}
        nonce = nonce_for(peer.id, str(self._endpoint.id()))
        try:
            login = await self._verifier.verify(token, config, nonce)
        except OidcError as exc:
            log.warning("login of %s refused: %s", peer.id[:8], exc)
            metrics.ENROLLMENTS.labels("refused").inc()
            return {"error": str(exc)}
        except ProviderError as exc:
            log.error("identity provider failed: %s", exc)
            metrics.ENROLLMENTS.labels("provider_error").inc()
            return {"error": "the gateway could not reach the identity provider"}
        certificate = issue_certificate(self._signing_key, peer.id, login, config)
        session = check_certificate(self._signing_key, certificate, peer.id, config)
        log.info("login of %s as %s", peer.id[:8], session.identity.user)
        metrics.ENROLLMENTS.labels("ok").inc()
        return {
            "certificate": certificate,
            "user": session.identity.user,
            "groups": list(session.identity.groups),
            "expires": session.expires,
        }

    def _present(self, peer: Peer, certificate: str) -> dict[str, object]:
        if static := self._allowlist.lookup(peer.id):
            self._admit(peer, static)
            return {"ok": True}
        config = self._allowlist.oidc
        if config is None or self._signing_key is None:
            return {"error": "this gateway does not accept OIDC logins"}
        try:
            session = check_certificate(self._signing_key, certificate, peer.id, config)
        except OidcError as exc:
            return {"error": str(exc)}
        peer.certificate = certificate
        self._admit(peer, ClientEntry(peer.id, session.identity, "oidc"))
        self._expire_at(peer, session.expires)
        return {"ok": True}
