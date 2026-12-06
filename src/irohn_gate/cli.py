"""Command line: keygen, id, gateway, connect, kubeconfig."""

import argparse
import asyncio
import contextlib
import logging
import signal
import sys
from collections.abc import Coroutine
from pathlib import Path

import iroh

from .allowlist import AllowlistError, AllowlistStore
from .client import Tunnel, serve_local
from .endpoint import bind_endpoint
from .gateway import Gateway
from .keys import endpoint_id_of, generate_key_file, load_secret_bytes
from .proto import ALPN
from .upstream import SA_DIR, make_upstream

DEFAULT_LISTEN = "127.0.0.1:8001"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="irohn-gate", description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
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
    gateway.add_argument("--no-relay", action="store_true")
    gateway.add_argument("--bind-addr", help="UDP address to bind, for example 0.0.0.0:0")

    connect = sub.add_parser("connect", help="listen on loopback and tunnel to a gateway")
    connect.add_argument("--gateway", required=True, help="gateway EndpointId (64 hex characters)")
    connect.add_argument("--key-file", type=Path, required=True)
    connect.add_argument("--listen", default=DEFAULT_LISTEN)
    connect.add_argument("--relay-url", help="gateway home relay URL, if discovery is not enough")
    connect.add_argument("--direct-addr", action="append", default=[], metavar="IP:PORT")
    connect.add_argument("--no-relay", action="store_true")

    kube = sub.add_parser("kubeconfig", help="print a kubeconfig for the local listener")
    kube.add_argument("--listen", default=DEFAULT_LISTEN)
    kube.add_argument("--name", default="irohn-gate")
    return parser


def kubeconfig(listen: str, name: str) -> str:
    return f"""apiVersion: v1
kind: Config
clusters:
- name: {name}
  cluster:
    server: http://{listen}
contexts:
- name: {name}
  context:
    cluster: {name}
    user: {name}
users:
- name: {name}
  user: {{}}
current-context: {name}
"""


async def _run_gateway(args: argparse.Namespace) -> None:
    secret = load_secret_bytes(args.key_file)
    endpoint = await bind_endpoint(
        secret, [ALPN], relay=not args.no_relay, bind_addr=args.bind_addr
    )
    upstream = make_upstream(
        args.upstream_host,
        args.upstream_port,
        tls=not args.no_tls,
        ca_file=None if args.no_tls else args.ca_file,
        token_file=None if args.no_tls else args.token_file,
    )
    # The store needs the gateway for revocation, and the gateway needs the store to authorize.
    holder: list[Gateway] = []
    store = AllowlistStore(
        args.allowlist, on_removed=lambda ids: holder[0].revoke(ids) if holder else None
    )
    gateway = Gateway(endpoint, store, upstream)
    holder.append(gateway)
    print(f"gateway endpoint id: {endpoint.id()}", flush=True)
    try:
        await gateway.run()
    finally:
        await endpoint.close()


async def _run_connect(args: argparse.Namespace) -> None:
    secret = load_secret_bytes(args.key_file)
    host, _, port = args.listen.rpartition(":")
    endpoint = await bind_endpoint(secret, [], relay=not args.no_relay)
    gateway_addr = iroh.EndpointAddr(
        iroh.EndpointId.from_string(args.gateway), args.relay_url, list(args.direct_addr)
    )
    server = await serve_local(Tunnel(endpoint, gateway_addr), host, int(port))
    print(f"client endpoint id: {endpoint.id()}", flush=True)
    print(f"listening on http://{args.listen}", flush=True)
    try:
        await server.serve_forever()
    finally:
        server.close()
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
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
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
            case "kubeconfig":
                print(kubeconfig(args.listen, args.name), end="")
    except (AllowlistError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
