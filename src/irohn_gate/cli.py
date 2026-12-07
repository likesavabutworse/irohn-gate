"""Command line: keygen, id, gateway, login, connect, kubeconfig."""

import argparse
import asyncio
import contextlib
import gc
import logging
import os
import signal
import socket
import sys
import time
import webbrowser
from collections.abc import Coroutine
from pathlib import Path
from typing import TextIO

import iroh
from pythonjsonlogger.json import JsonFormatter

from . import metrics
from .allowlist import AllowlistError, AllowlistStore
from .client import DIAL_TIMEOUT, Tunnel, TunnelError, exchange, serve_local
from .endpoint import bind_endpoint
from .gateway import Gateway
from .keys import endpoint_id_of, generate_key_file, load_secret_bytes
from .kube import KubeLeaseClient
from .kubeconfig import default_source, kubeconfig, passthrough_kubeconfig
from .leader import LeaderElector, LeaseConfig
from .login import fetch_id_token
from .oidc import ProviderError, TokenVerifier, nonce_for, signing_key
from .proto import ALPN, STREAM_ENROLL
from .streams import describe
from .upstream import SA_DIR, make_upstream

DEFAULT_LISTEN = "127.0.0.1:8001"
log = logging.getLogger(__name__)


def _add_gateway_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--gateway", required=True, help="gateway EndpointId (64 hex characters)")
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument(
        "--cert-file", type=Path, help="login certificate; default: <key-file>.cert"
    )
    parser.add_argument("--direct-addr", action="append", default=[], metavar="IP:PORT")
    relay = parser.add_mutually_exclusive_group()
    relay.add_argument("--no-relay", action="store_true")
    relay.add_argument(
        "--relay-url", help="the gateway's own relay; use only that, and no n0 service"
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="irohn-gate", description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--log-format", choices=("text", "json"), default="text")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="create a secret key file and print its EndpointId")
    keygen.add_argument("--out", type=Path, required=True)

    ident = sub.add_parser("id", help="print the EndpointId of a key file")
    ident.add_argument("--key-file", type=Path, required=True)

    gateway = sub.add_parser("gateway", help="run the in-cluster gateway")
    gateway.add_argument("--key-file", type=Path, required=True)
    gateway.add_argument("--allowlist", type=Path, required=True)
    gateway.add_argument("--upstream-host", default="kubernetes.default.svc")
    gateway.add_argument("--upstream-port", type=int, default=443)
    gateway.add_argument("--no-tls", action="store_true", help="plain HTTP upstream, for tests")
    gateway.add_argument("--ca-file", type=Path, default=SA_DIR / "ca.crt")
    gateway.add_argument("--token-file", type=Path, default=SA_DIR / "token")
    gateway_relay = gateway.add_mutually_exclusive_group()
    gateway_relay.add_argument("--no-relay", action="store_true")
    gateway_relay.add_argument(
        "--relay-url", help="use only this relay, and no n0 service; clients need the same"
    )
    gateway.add_argument("--bind-addr", help="UDP address to bind, for example 0.0.0.0:0")
    gateway.add_argument(
        "--leader-elect",
        action="store_true",
        help="run several replicas with one key; only the Lease holder opens the endpoint",
    )
    gateway.add_argument(
        "--metrics-addr", help="serve /metrics, /healthz and /readyz here, for example 0.0.0.0:9090"
    )
    gateway.add_argument(
        "--access-log", action="store_true", help="log one line per request (client, method, path)"
    )
    gateway.add_argument("--lease-name", default="irohn-gate")
    gateway.add_argument("--lease-namespace", help="default: the pod namespace")
    gateway.add_argument("--identity", help="lease holder name; default: the host name")
    gateway.add_argument("--lease-duration", type=float, default=15.0)
    gateway.add_argument("--renew-deadline", type=float, default=10.0)
    gateway.add_argument("--retry-period", type=float, default=2.0)

    connect = sub.add_parser("connect", help="listen on loopback and tunnel to a gateway")
    _add_gateway_options(connect)
    connect.add_argument("--listen", default=DEFAULT_LISTEN)

    login = sub.add_parser("login", help="sign in with OIDC and save a certificate for this key")
    _add_gateway_options(login)
    login.add_argument("--issuer", required=True, help="the issuer URL, as the gateway has it")
    login.add_argument("--client-id", required=True, help="the gateway's audience")
    login.add_argument("--scope", default="openid email")
    login.add_argument("--callback-port", type=int, default=0, help="default: any free port")
    login.add_argument("--no-browser", action="store_true", help="only print the URL")
    login.add_argument("--allow-http-issuer", action="store_true", help="for local tests only")

    kube = sub.add_parser("kubeconfig", help="print a kubeconfig for the local listener")
    kube.add_argument("--listen", default=DEFAULT_LISTEN)
    kube.add_argument("--name", default="irohn-gate")
    kube.add_argument(
        "--passthrough",
        action="store_true",
        help="keep your own Kubernetes credentials, copied from an existing kubeconfig context",
    )
    kube.add_argument(
        "--from", dest="source", type=Path, help="default: $KUBECONFIG or ~/.kube/config"
    )
    kube.add_argument("--context", help="context to copy; default: the current context")
    return parser


def configure_logging(fmt: str, verbose: bool, stream: TextIO | None = None) -> None:
    """Log to stderr. JSON suits log pipelines: one object per line, extra fields kept."""
    handler = logging.StreamHandler(stream or sys.stderr)
    if fmt == "json":
        handler.setFormatter(
            JsonFormatter(
                "%(asctime)s %(levelname)s %(name)s %(message)s",
                rename_fields={"asctime": "time", "levelname": "level", "name": "logger"},
            )
        )
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO, handlers=[handler], force=True
    )


async def _run_gateway(args: argparse.Namespace) -> None:
    secret = load_secret_bytes(args.key_file)
    upstream = make_upstream(
        args.upstream_host,
        args.upstream_port,
        tls=not args.no_tls,
        ca_file=None if args.no_tls else args.ca_file,
        token_file=None if args.no_tls else args.token_file,
    )
    # The store revokes through the running gateway, which changes with each leadership term.
    running: list[Gateway] = []

    def revoke(ids: set[str]) -> None:
        for gateway in running:
            gateway.revoke(ids)

    def recheck() -> None:
        for gateway in running:
            gateway.recheck()

    store = AllowlistStore(args.allowlist, on_removed=revoke, on_change=recheck)
    verifier = TokenVerifier()
    # A log record, not print: in JSON mode every line on both streams must be JSON.
    gateway_id = endpoint_id_of(secret)
    log.info("gateway endpoint id %s", gateway_id, extra={"endpoint_id": gateway_id})

    elector: LeaderElector | None = None
    lease_client: KubeLeaseClient | None = None
    if args.leader_elect:
        namespace = args.lease_namespace or (SA_DIR / "namespace").read_text().strip()
        lease_client = KubeLeaseClient(
            args.upstream_host,
            args.upstream_port,
            tls=not args.no_tls,
            ca_file=None if args.no_tls else args.ca_file,
            token_file=None if args.no_tls else args.token_file,
        )
        elector = LeaderElector(
            lease_client,
            LeaseConfig(
                name=args.lease_name,
                namespace=namespace,
                identity=args.identity or socket.gethostname(),
                lease_duration=args.lease_duration,
                renew_deadline=args.renew_deadline,
                retry_period=args.retry_period,
            ),
        )

    async def serve() -> None:
        endpoint = await bind_endpoint(
            secret,
            [ALPN],
            relay=not args.no_relay,
            bind_addr=args.bind_addr,
            relay_url=args.relay_url,
        )
        gateway = Gateway(
            endpoint,
            store,
            upstream,
            fence=elector.holds_lease if elector else lambda: True,
            access_log=args.access_log,
            signing_key=signing_key(secret),
            verifier=verifier,
        )
        running.append(gateway)
        try:
            await gateway.run()
        finally:
            running.remove(gateway)
            await endpoint.close()
            # Endpoint.close() does not release the UDP socket. The socket goes when the Python
            # object is collected. Without this, a second leadership term cannot reuse a fixed
            # --bind-addr.
            del gateway, endpoint
            gc.collect()

    if elector is None:
        metrics.LEADER.set(1)
    helpers: list[asyncio.Task[None]] = []
    metrics_server: asyncio.Server | None = None
    if args.metrics_addr:
        host, _, port = args.metrics_addr.rpartition(":")
        metrics_server = await metrics.serve_metrics(host, int(port))
        helpers.append(asyncio.create_task(metrics.monitor_loop_lag()))
    try:
        if elector is None:
            await serve()
        else:
            await elector.run(serve)
    finally:
        for task in helpers:
            task.cancel()
        if metrics_server is not None:
            metrics_server.close()
        if lease_client is not None:
            await lease_client.close()


def _certificate_file(args: argparse.Namespace) -> Path:
    key_file = Path(args.key_file)
    return Path(args.cert_file or key_file.with_name(key_file.name + ".cert"))


async def _client_endpoint(args: argparse.Namespace) -> tuple[iroh.Endpoint, iroh.EndpointAddr]:
    secret = load_secret_bytes(args.key_file)
    endpoint = await bind_endpoint(secret, [], relay=not args.no_relay, relay_url=args.relay_url)
    gateway = iroh.EndpointAddr(
        iroh.EndpointId.from_string(args.gateway), args.relay_url, list(args.direct_addr)
    )
    return endpoint, gateway


async def _run_login(args: argparse.Namespace) -> None:
    client_id = endpoint_id_of(load_secret_bytes(args.key_file))

    def open_url(url: str) -> None:
        print(f"sign in at:\n{url}", flush=True)
        if not args.no_browser:
            webbrowser.open(url)

    token = await fetch_id_token(
        args.issuer,
        args.client_id,
        nonce_for(client_id, args.gateway),
        open_url,
        scope=args.scope,
        port=args.callback_port,
        allow_http=args.allow_http_issuer,
    )
    endpoint, gateway = await _client_endpoint(args)
    try:
        conn = await asyncio.wait_for(endpoint.connect(gateway, ALPN), DIAL_TIMEOUT)
        answer = await asyncio.wait_for(exchange(conn, STREAM_ENROLL, token), 30)
    except iroh.IrohError as exc:
        raise TunnelError(f"cannot reach the gateway: {describe(exc)}") from exc
    finally:
        await endpoint.close()
    path = _certificate_file(args)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(f"{answer['certificate']}\n")
    until = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(float(str(answer["expires"]))))
    groups = answer["groups"]
    print(f"signed in as {answer['user']} (groups {groups}) until {until}")


async def _run_connect(args: argparse.Namespace) -> None:
    host, _, port = args.listen.rpartition(":")
    endpoint, gateway_addr = await _client_endpoint(args)
    tunnel = Tunnel(endpoint, gateway_addr, certificate_file=_certificate_file(args))
    tunnel.start()
    server = await serve_local(tunnel, host, int(port))
    print(f"client endpoint id: {endpoint.id()}", flush=True)
    print(f"listening on http://{args.listen}", flush=True)
    try:
        await server.serve_forever()
    finally:
        server.close()
        await tunnel.stop()
        await endpoint.close()


def _run(coro: Coroutine[None, None, None]) -> None:
    async def main() -> None:
        task = asyncio.create_task(coro)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, task.cancel)
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(main())


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    configure_logging(args.log_format, args.verbose)
    try:
        match args.command:
            case "keygen":
                print(generate_key_file(args.out))
            case "id":
                print(endpoint_id_of(load_secret_bytes(args.key_file)))
            case "gateway":
                _run(_run_gateway(args))
            case "connect":
                _run(_run_connect(args))
            case "login":
                _run(_run_login(args))
            case "kubeconfig" if args.passthrough:
                source = args.source or default_source()
                print(passthrough_kubeconfig(source, args.context, args.listen, args.name), end="")
            case "kubeconfig":
                print(kubeconfig(args.listen, args.name), end="")
    except (AllowlistError, OSError, ProviderError, TunnelError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
