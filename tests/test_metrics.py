import asyncio
from pathlib import Path

from irohn_gate import metrics
from irohn_gate.metrics import sample

from .fakes import http_request, port_of, run, start_fake_apiserver
from .test_e2e import entry, environment
from .test_proxy import start_proxy

GET = b"GET /echo HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"


def test_metrics_server_endpoints() -> None:
    async def scenario() -> None:
        server = await metrics.serve_metrics("127.0.0.1", 0)
        port = port_of(server)
        body = await http_request(port, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
        assert body.startswith(b"HTTP/1.1 200")
        assert b"irohn_gate_requests_total" in body or b"# TYPE irohn_gate_requests" in body
        for path in (b"/healthz", b"/readyz"):
            assert (await http_request(port, b"GET " + path + b" HTTP/1.1\r\n\r\n")).startswith(
                b"HTTP/1.1 200"
            )
        assert (await http_request(port, b"GET /nope HTTP/1.1\r\n\r\n")).startswith(b"HTTP/1.1 404")
        server.close()

    run(scenario())


def test_request_metrics_through_the_tunnel(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            label = env.client_id[:8]
            before_req = sample("irohn_gate_requests_total", client=label, code="2xx")
            before_down = sample("irohn_gate_bytes_total", client=label, direction="to_client")
            before_conn = sample("irohn_gate_connections_total", result="accepted")
            before_latency = sample("irohn_gate_request_seconds_count")

            response = await http_request(env.local_port, GET)
            assert response.startswith(b"HTTP/1.1 200")
            await asyncio.sleep(0.2)  # the gateway records after the stream ends

            assert sample("irohn_gate_requests_total", client=label, code="2xx") == before_req + 1
            assert (
                sample("irohn_gate_bytes_total", client=label, direction="to_client") > before_down
            )
            assert sample("irohn_gate_connections_total", result="accepted") >= before_conn + 1
            assert sample("irohn_gate_request_seconds_count") == before_latency + 1
            assert sample("irohn_gate_streams_active", client=label) == 0
            assert sample("irohn_gate_connections_active", client=label) == 1

    run(scenario())


def test_rejected_key_is_counted(tmp_path: Path) -> None:
    async def scenario() -> None:
        before = sample("irohn_gate_connections_total", result="rejected")
        async with environment(tmp_path, authorize_client=False) as env:
            await http_request(env.local_port, GET)
            await asyncio.sleep(0.2)
        # The client redials once if the rejection lands before its stream opens.
        assert sample("irohn_gate_connections_total", result="rejected") >= before + 1

    run(scenario())


def test_revocation_is_counted(tmp_path: Path) -> None:
    async def scenario() -> None:
        before = sample("irohn_gate_revocations_total")
        async with environment(tmp_path) as env:
            await http_request(env.local_port, GET)
            env.allowlist_path.write_text(entry("f" * 64))
            env.store.reload()
            await asyncio.sleep(0.2)
        assert sample("irohn_gate_revocations_total") == before + 1

    run(scenario())


def test_upgrade_and_rejection_metrics() -> None:
    async def scenario() -> None:
        api, api_port = await start_fake_apiserver()
        proxy, port = await start_proxy(api_port)
        before_up = sample("irohn_gate_upgrades_total", client="unknown")
        before_rej = sample("irohn_gate_rejected_requests_total", reason="ambiguous_framing")

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(
            b"POST /upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n"
            b"Upgrade: SPDY/3.1\r\nContent-Length: 0\r\n\r\n"
        )
        await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert sample("irohn_gate_upgrades_active") == 1
        writer.close()
        await asyncio.sleep(0.3)
        assert sample("irohn_gate_upgrades_active") == 0
        assert sample("irohn_gate_upgrades_total", client="unknown") == before_up + 1

        await http_request(
            port,
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        assert sample("irohn_gate_rejected_requests_total", reason="ambiguous_framing") == (
            before_rej + 1
        )
        proxy.close()
        api.close()

    run(scenario())
