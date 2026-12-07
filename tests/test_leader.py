"""Leader election against a fake Lease API, with short timings."""

import asyncio
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import override

import pytest
from kubernetes_asyncio.client import V1Lease, V1ObjectMeta

from irohn_gate.kube import KubeLeaseClient, LeaseError
from irohn_gate.leader import LeaderElector, LeaseConfig

from .fakes import run, start_fake_lease_api

FAST = {"lease_duration": 1.5, "renew_deadline": 1.0, "retry_period": 0.2}


class Partitionable(KubeLeaseClient):
    """A client that can lose its connection to the API server, as a partitioned pod would."""

    def __init__(self, port: int) -> None:
        super().__init__("127.0.0.1", port, tls=False)
        self.down = False

    def _check(self) -> None:
        if self.down:
            raise LeaseError("partitioned")

    @override
    async def read(self, name: str, namespace: str) -> V1Lease | None:
        self._check()
        return await super().read(name, namespace)

    @override
    async def create(self, namespace: str, lease: V1Lease) -> bool:
        self._check()
        return await super().create(namespace, lease)

    @override
    async def replace(self, name: str, namespace: str, lease: V1Lease) -> bool:
        self._check()
        return await super().replace(name, namespace, lease)


class Pod:
    """One gateway replica. `work` records when it starts and stops."""

    def __init__(self, name: str, port: int, log: list[tuple[float, str, str]]) -> None:
        self.name = name
        self.kube = Partitionable(port)
        self.elector = LeaderElector(self.kube, LeaseConfig("gate", "ns", name, **FAST))
        self.log = log
        self.active = False
        self.task: asyncio.Task[None] | None = None

    async def work(self) -> None:
        self.active = True
        self.log.append((time.monotonic(), self.name, "start"))
        try:
            await asyncio.Event().wait()
        finally:
            self.active = False
            self.log.append((time.monotonic(), self.name, "stop"))

    def start(self) -> None:
        self.task = asyncio.create_task(self.elector.run(self.work))

    async def stop(self) -> None:
        assert self.task is not None
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        await self.kube.close()


async def until(predicate: Callable[[], bool], wait: float = 8.0) -> None:
    deadline = time.monotonic() + wait
    while not predicate():  # noqa: ASYNC110 - polling a plain attribute, there is no event to await
        if time.monotonic() > deadline:
            raise TimeoutError("condition not reached")
        await asyncio.sleep(0.05)


def test_config_rejects_bad_timings() -> None:
    with pytest.raises(ValueError):
        LeaseConfig("l", "ns", "me", lease_duration=5, renew_deadline=5, retry_period=1)


def test_only_one_of_three_pods_is_active() -> None:
    async def scenario() -> None:
        server, port, store = await start_fake_lease_api()
        log: list[tuple[float, str, str]] = []
        pods = [Pod(f"p{i}", port, log) for i in range(3)]
        for pod in pods:
            pod.start()
        await until(lambda: any(p.active for p in pods))
        await asyncio.sleep(1.5)  # long enough for the standbys to try and fail repeatedly
        assert sum(p.active for p in pods) == 1
        leader = next(p for p in pods if p.active)
        assert store["gate"]["spec"]["holderIdentity"] == leader.name
        for pod in pods:
            await pod.stop()
        server.close()

    run(scenario())


def test_failed_lease_call_is_not_reported_as_standby(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        server, port, _ = await start_fake_lease_api()
        pod = Pod("a", port, [])
        pod.kube.down = True
        pod.start()
        await asyncio.sleep(0.5)
        await pod.stop()
        server.close()

    with caplog.at_level(logging.INFO, logger="irohn_gate.leader"):
        run(scenario())
    assert "lease call failed: partitioned" in caplog.text
    assert "standby" not in caplog.text


def test_standby_names_the_holder(caplog: pytest.LogCaptureFixture) -> None:
    async def scenario() -> None:
        server, port, _ = await start_fake_lease_api()
        log: list[tuple[float, str, str]] = []
        a, b = Pod("a", port, log), Pod("b", port, log)
        a.start()
        await until(lambda: a.active)
        b.start()
        await asyncio.sleep(0.5)
        await b.stop()
        await a.stop()
        server.close()

    with caplog.at_level(logging.INFO, logger="irohn_gate.leader"):
        run(scenario())
    assert "standby: lease held by a" in caplog.text


def test_release_hands_over_fast() -> None:
    async def scenario() -> None:
        server, port, store = await start_fake_lease_api()
        log: list[tuple[float, str, str]] = []
        a, b = Pod("a", port, log), Pod("b", port, log)
        a.start()
        await until(lambda: a.active)
        b.start()
        await asyncio.sleep(0.5)
        assert not b.active
        started = time.monotonic()
        await a.stop()  # cancellation releases the lease
        await until(lambda: b.active)
        # Much faster than waiting for the 1.5 s lease to expire.
        assert time.monotonic() - started < 1.2
        assert store["gate"]["spec"]["holderIdentity"] == "b"
        await b.stop()
        server.close()

    run(scenario())


def test_partitioned_leader_steps_down_before_another_takes_over() -> None:
    async def scenario() -> None:
        server, port, _ = await start_fake_lease_api()
        log: list[tuple[float, str, str]] = []
        a, b = Pod("a", port, log), Pod("b", port, log)
        a.start()
        await until(lambda: a.active)
        b.start()
        await asyncio.sleep(0.5)
        a.kube.down = True  # a can no longer renew, and does not release either
        await until(lambda: b.active)
        await a.stop()
        await b.stop()
        server.close()

        stopped_a = next(t for t, who, what in log if who == "a" and what == "stop")
        started_b = next(t for t, who, what in log if who == "b" and what == "start")
        # Fencing: the old leader stopped serving before the new leader started.
        assert stopped_a <= started_b

    run(scenario())


def test_leader_failure_in_work_propagates() -> None:
    async def scenario() -> None:
        server, port, _ = await start_fake_lease_api()
        kube = Partitionable(port)
        elector = LeaderElector(kube, LeaseConfig("gate", "ns", "a", **FAST))

        async def broken() -> None:
            raise RuntimeError("bind failed")

        with pytest.raises(RuntimeError, match="bind failed"):
            await elector.run(broken)
        await kube.close()
        server.close()

    run(scenario())


def test_lease_client_sends_the_service_account_token(tmp_path: Path) -> None:
    async def scenario() -> None:
        server, port, store = await start_fake_lease_api(require_token="tok-1")  # noqa: S106
        token_file = tmp_path / "token"
        token_file.write_text("tok-1\n")
        kube = KubeLeaseClient("127.0.0.1", port, tls=False, token_file=token_file)
        try:
            lease = V1Lease(metadata=V1ObjectMeta(name="gate", namespace="ns"))
            assert await kube.create("ns", lease)
            assert "gate" in store
            assert await kube.read("gate", "ns") is not None
        finally:
            await kube.close()
            server.close()

    run(scenario())
