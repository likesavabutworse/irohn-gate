"""Load test for sizing the gateway. Run: uv run python scripts/bench.py [--quick]

The gateway runs as its own process, so the CPU it reports is the gateway alone. Everything is
on loopback with relays off: it measures the gateway's own cost (QUIC, HTTP parsing, copying),
not your network. Run it on the node class you deploy to.
"""

import argparse
import asyncio
import contextlib
import os
import re
import resource
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import iroh

from irohn_gate.client import Tunnel, serve_local
from irohn_gate.endpoint import bind_endpoint
from irohn_gate.keys import generate_key_file

CHUNK = b"x" * 16384
SPAWNED: list[subprocess.Popen[bytes]] = []


async def fake_api(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Answers /small, /fast (endless chunked stream) and /idle (open, silent watch)."""
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ", 2)[1]
            if path == b"/small":
                body = b'{"kind":"PodList","items":[]}'
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
                await writer.drain()
            elif path == b"/fast":
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                while True:
                    writer.write(f"{len(CHUNK):x}\r\n".encode() + CHUNK + b"\r\n")
                    await writer.drain()
            else:  # /idle
                writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                await writer.drain()
                await asyncio.Event().wait()
    except asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError:
        pass
    finally:
        writer.close()


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def rss_kb(pid: int) -> int:
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
    return int(out.stdout.strip() or 0)


def scrape(port: int) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as response:  # noqa: S310
        return str(response.read().decode())


def histogram_quantile(text: str, name: str, q: float) -> float:
    buckets = [
        (float(m.group(1)) if m.group(1) != "+Inf" else float("inf"), float(m.group(2)))
        for m in re.finditer(rf'^{name}_bucket{{le="([^"]+)"}} (\S+)$', text, re.M)
    ]
    if not buckets or buckets[-1][1] == 0:
        return 0.0
    target = buckets[-1][1] * q
    return next(bound for bound, count in buckets if count >= target)


def lag_p99_ms(text: str) -> float:
    return histogram_quantile(text, "irohn_gate_event_loop_lag_seconds", 0.99) * 1000


class Bench:
    def __init__(self, workdir: Path, api_port: int) -> None:
        self.dir = workdir
        self.api_port = api_port
        self.gateway_key = workdir / "gw.key"
        self.client_key = workdir / "cl.key"
        self.gateway_id = generate_key_file(self.gateway_key)
        self.client_id = generate_key_file(self.client_key)
        (workdir / "allow.toml").write_text(
            f'[[clients]]\nid = "{self.client_id}"\nname = "bench"\nuser = "u"\ngroups = ["g"]\n'
        )

    async def start(self) -> None:
        self.udp = free_udp_port()
        self.metrics_port = free_udp_port()
        self.proc = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "irohn_gate.cli",
                "gateway",
                "--key-file",
                str(self.gateway_key),
                "--allowlist",
                str(self.dir / "allow.toml"),
                "--upstream-host",
                "127.0.0.1",
                "--upstream-port",
                str(self.api_port),
                "--no-tls",
                "--no-relay",
                "--bind-addr",
                f"127.0.0.1:{self.udp}",
                "--metrics-addr",
                f"127.0.0.1:{self.metrics_port}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        SPAWNED.append(self.proc)
        await asyncio.sleep(2.0)
        self.ep = await bind_endpoint(
            bytes.fromhex(self.client_key.read_text().strip()),
            [],
            relay=False,
            bind_addr="127.0.0.1:0",
        )
        addr = iroh.EndpointAddr(
            iroh.EndpointId.from_string(self.gateway_id), None, [f"127.0.0.1:{self.udp}"]
        )
        self.tunnel = Tunnel(self.ep, addr)
        self.server = await serve_local(self.tunnel, "127.0.0.1", 0)
        self.port = int(self.server.sockets[0].getsockname()[1])

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)

    async def stop(self) -> tuple[float, str]:
        """Stop the gateway. Return its total CPU seconds and its last metrics scrape."""
        text = scrape(self.metrics_port)
        self.server.close()
        await self.ep.close()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(timeout=20)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        return (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime), text


async def requests_scenario(workdir: Path, api_port: int, users: int, seconds: float) -> None:
    bench = Bench(workdir, api_port)
    await bench.start()
    child_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    latencies: list[float] = []
    errors = 0
    first_error: list[bytes] = []
    stop_at = time.monotonic() + seconds

    async def user() -> None:
        nonlocal errors
        request = b"GET /small HTTP/1.1\r\nHost: x\r\n\r\n"
        while time.monotonic() < stop_at and errors < 20:
            reader, writer = await asyncio.open_connection("127.0.0.1", bench.port)
            while time.monotonic() < stop_at:
                started = time.monotonic()
                writer.write(request)
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                    if not head.startswith(b"HTTP/1.1 200"):
                        errors += 1
                        first_error.append(head + await reader.read(300))
                        break
                    length = re.search(rb"(?i)content-length: (\d+)", head)
                    if length is None:
                        errors += 1
                        break
                    await reader.readexactly(int(length[1]))
                except asyncio.IncompleteReadError, ConnectionError:
                    errors += 1
                    break
                latencies.append(time.monotonic() - started)
            writer.close()

    await asyncio.gather(*(user() for _ in range(users)))
    rss = rss_kb(bench.proc.pid)
    await asyncio.sleep(0.5)
    cpu_total, text = await bench.stop()
    del child_before
    n = len(latencies)
    lat = sorted(latencies)
    if first_error:
        print("   first error:", first_error[0][:300])
    p50, p99 = statistics.median(lat) * 1000, lat[int(n * 0.99)] * 1000
    cpu_ms = cpu_total / max(n, 1) * 1000
    print(
        f"requests  users={users:<4} {n / seconds:7.0f} req/s  p50={p50:6.1f} ms  p99={p99:6.1f} ms"
        f"  gateway CPU {cpu_ms:6.2f} ms/req ({cpu_total / seconds * 100:3.0f}% of a core)"
        f"  loop-lag p99<={lag_p99_ms(text):.0f} ms  RSS {rss / 1024:.0f} MB  errors={errors}",
        flush=True,
    )


async def streaming_scenario(workdir: Path, api_port: int, streams: int, seconds: float) -> None:
    bench = Bench(workdir, api_port)
    await bench.start()
    total = 0
    stop_at = time.monotonic() + seconds

    async def sink() -> None:
        nonlocal total
        reader, writer = await asyncio.open_connection("127.0.0.1", bench.port)
        writer.write(b"GET /fast HTTP/1.1\r\nHost: x\r\n\r\n")
        while time.monotonic() < stop_at:
            total += len(await reader.read(65536))
        writer.close()

    await asyncio.gather(*(sink() for _ in range(streams)))
    cpu_total, text = await bench.stop()
    mb = total / 1e6
    print(
        f"streaming streams={streams:<3} {mb / seconds:7.1f} MB/s"
        f"  gateway CPU {cpu_total / max(mb, 1e-9) * 1000:6.1f} ms/MB"
        f" ({cpu_total / seconds * 100:3.0f}% of a core)  loop-lag p99<={lag_p99_ms(text):.0f} ms",
        flush=True,
    )


async def idle_scenario(workdir: Path, api_port: int, watches: int) -> None:
    bench = Bench(workdir, api_port)
    await bench.start()
    base = rss_kb(bench.proc.pid)
    conns = []
    for _ in range(watches):
        reader, writer = await asyncio.open_connection("127.0.0.1", bench.port)
        writer.write(b"GET /idle HTTP/1.1\r\nHost: x\r\n\r\n")
        conns.append((reader, writer))
    await asyncio.gather(*(r.readuntil(b"\r\n\r\n") for r, _ in conns))
    await asyncio.sleep(1.0)
    loaded = rss_kb(bench.proc.pid)
    text = scrape(bench.metrics_port)
    active = re.search(r'irohn_gate_streams_active{client="bench"} (\S+)', text)
    for _, w in conns:
        w.close()
    await bench.stop()
    print(
        f"idle      watches={watches:<4} streams_active={active.group(1) if active else '?'}  "
        f"RSS {base / 1024:.0f} -> {loaded / 1024:.0f} MB  "
        f"({(loaded - base) / max(watches, 1):.0f} KB per open watch)",
        flush=True,
    )


async def serve_api_forever(port: int) -> None:
    # A large backlog: the gateway opens one upstream connection per request.
    server = await asyncio.start_server(fake_api, "127.0.0.1", port, limit=2**20, backlog=4096)
    await server.serve_forever()


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="shorter runs")
    parser.add_argument("--serve-api", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.serve_api:
        await serve_api_forever(args.serve_api)
        return
    seconds = 5.0 if args.quick else 12.0
    api_port = free_udp_port()
    api = subprocess.Popen([sys.executable, __file__, "--serve-api", str(api_port)])
    SPAWNED.append(api)
    await asyncio.sleep(1.0)
    print(f"cores={os.cpu_count()}  python={sys.version.split()[0]}", flush=True)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for users in (1, 10, 50, 200):
                await requests_scenario(Path(tempfile.mkdtemp(dir=tmp)), api_port, users, seconds)
            for streams in (1, 10):
                await streaming_scenario(
                    Path(tempfile.mkdtemp(dir=tmp)), api_port, streams, seconds
                )
            for watches in (100, 500):
                await idle_scenario(Path(tempfile.mkdtemp(dir=tmp)), api_port, watches)
    finally:
        for proc in SPAWNED:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())
