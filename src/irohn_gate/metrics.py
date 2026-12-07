"""Prometheus metrics, and a small server for /metrics, /healthz and /readyz.

Labels never hold peer keys or request paths from clients. The `client` label is the allowlist
`name` (or the first 8 characters of the key), so its cardinality is bounded by the allowlist.
Process metrics (CPU, memory, file descriptors) come from prometheus_client's default
collectors on Linux, which is where the gateway runs.
"""

import asyncio
import time

from prometheus_client import REGISTRY, Counter, Gauge, Histogram, generate_latest
from prometheus_client.exposition import CONTENT_TYPE_LATEST

_LATENCY = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)

CONNECTIONS_ACTIVE = Gauge(
    "irohn_gate_connections_active", "Open iroh connections from authorized clients", ["client"]
)
CONNECTIONS = Counter("irohn_gate_connections", "Incoming iroh connections by outcome", ["result"])
STREAMS_ACTIVE = Gauge(
    "irohn_gate_streams_active", "Open tunnel streams (one per client TCP connection)", ["client"]
)
STREAMS = Counter("irohn_gate_streams", "Streams opened, by kind", ["kind"])
REQUESTS = Counter(
    "irohn_gate_requests", "HTTP requests proxied, by response class", ["client", "code"]
)
REQUEST_SECONDS = Histogram(
    "irohn_gate_request_seconds",
    "Seconds from request head to response head. Streaming bodies are not included",
    buckets=_LATENCY,
)
BYTES = Counter("irohn_gate_bytes", "Bytes relayed", ["client", "direction"])
UPGRADES = Counter("irohn_gate_upgrades", "Accepted protocol upgrades (exec, attach)", ["client"])
UPGRADES_ACTIVE = Gauge("irohn_gate_upgrades_active", "Open upgraded sessions")
REJECTED = Counter(
    "irohn_gate_rejected_requests", "Requests the gateway refused itself", ["reason"]
)
UPSTREAM_CONNECTIONS = Counter(
    "irohn_gate_upstream_connections", "API server connections used, new or reused", ["reuse"]
)
UPSTREAM_RETRIES = Counter(
    "irohn_gate_upstream_retries", "Requests retried because a pooled connection was stale"
)
UPSTREAM_IDLE = Gauge("irohn_gate_upstream_idle_connections", "Idle pooled API server connections")
UPSTREAM_ERRORS = Counter("irohn_gate_upstream_errors", "Failed connections to the API server")
ENROLLMENTS = Counter(
    "irohn_gate_enrollments_total", "OIDC logins by result", ["result"], registry=REGISTRY
)
REVOCATIONS = Counter("irohn_gate_revocations", "Connections closed because the allowlist changed")
ALLOWLIST_CLIENTS = Gauge("irohn_gate_allowlist_clients", "Clients in the allowlist")
ALLOWLIST_RELOADS = Counter(
    "irohn_gate_allowlist_reloads", "Allowlist reloads, by result", ["result"]
)
LEADER = Gauge("irohn_gate_leader", "1 if this pod holds the lease and serves, else 0")
LEADER_TRANSITIONS = Counter(
    "irohn_gate_leader_transitions", "Times this process became or stopped being leader", ["to"]
)
LEASE_FAILURES = Counter("irohn_gate_lease_call_failures", "Failed Lease API calls")
LOOP_LAG = Histogram(
    "irohn_gate_event_loop_lag_seconds",
    "How late the event loop runs a 0.1 s timer. Rising lag means the pod is out of CPU",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)
HEARTBEATS = Counter("irohn_gate_heartbeats", "Heartbeat pings answered")


def sample(name: str, **labels: str) -> float:
    """Current value of one sample. Counters need the `_total` suffix. For tests and checks."""
    return REGISTRY.get_sample_value(name, labels) or 0.0


async def monitor_loop_lag(interval: float = 0.1) -> None:
    """Record how late the loop wakes up. The gateway is single-threaded, so this is saturation."""
    while True:
        started = time.monotonic()
        await asyncio.sleep(interval)
        LOOP_LAG.observe(max(0.0, time.monotonic() - started - interval))


async def serve_metrics(host: str, port: int) -> asyncio.Server:
    """Serve /metrics, /healthz and /readyz. Read-only, no authentication: keep it cluster-local."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), 5)
            parts = line.decode("latin-1").split()
            path = parts[1].split("?")[0] if len(parts) >= 2 and parts[0] == "GET" else ""
            if path == "/metrics":
                status, body, kind = "200 OK", generate_latest(REGISTRY), CONTENT_TYPE_LATEST
            elif path in ("/healthz", "/readyz"):
                status, body, kind = "200 OK", b"ok\n", "text/plain"
            else:
                status, body, kind = "404 Not Found", b"not found\n", "text/plain"
            writer.write(
                f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except OSError, TimeoutError:
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, host, port)
