"""Leader election on a Kubernetes Lease, so only one gateway pod holds the iroh identity.

Why: replicas that share one secret key share one EndpointId. Only the leader opens the
endpoint. The others wait.

Safety rules:
  - Fencing: the leader stops its work after `renew_deadline` without a successful renewal.
    `renew_deadline` is shorter than `lease_duration`, so the old leader has stopped before any
    other pod can take the lease.
  - A pod decides a lease expired by watching it with its own monotonic clock, not by comparing
    timestamps from another machine. Clock skew between nodes cannot cause an early takeover.
"""

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import metrics
from .kube import KubeClient
from .streams import TransportError

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class LeaseConfig:
    name: str
    namespace: str
    identity: str
    lease_duration: float = 15.0
    renew_deadline: float = 10.0
    retry_period: float = 2.0

    def __post_init__(self) -> None:
        if not self.retry_period < self.renew_deadline < self.lease_duration:
            raise ValueError("need retry_period < renew_deadline < lease_duration")


def _now_micro() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class LeaderElector:
    def __init__(
        self,
        kube: KubeClient,
        config: LeaseConfig,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._kube = kube
        self._cfg = config
        self._clock = clock
        self._observed: tuple[str, str, int] | None = None
        self._observed_at = 0.0
        self._leading = False
        self._last_ok = 0.0

    def holds_lease(self) -> bool:
        """True only while the last successful renewal is recent. Used to fence a stalled leader."""
        return self._leading and self._clock() - self._last_ok < self._cfg.renew_deadline

    @property
    def _path(self) -> str:
        return (
            f"/apis/coordination.k8s.io/v1/namespaces/{self._cfg.namespace}/leases/{self._cfg.name}"
        )

    def _spec(self, *, holder: str, previous: dict[str, Any]) -> dict[str, Any]:
        mine = previous.get("holderIdentity") == self._cfg.identity
        transitions = int(previous.get("leaseTransitions") or 0)
        now = _now_micro()
        return {
            "holderIdentity": holder,
            "leaseDurationSeconds": int(self._cfg.lease_duration),
            "acquireTime": previous.get("acquireTime", now) if mine else now,
            "renewTime": now,
            "leaseTransitions": transitions if mine or not holder else transitions + 1,
        }

    async def _try_acquire_or_renew(self) -> bool:
        """Return True if this pod holds the lease after the call."""
        got = await self._kube.request("GET", self._path)
        if got.status == 404:
            lease = {
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": self._cfg.name, "namespace": self._cfg.namespace},
                "spec": self._spec(holder=self._cfg.identity, previous={}),
            }
            created = await self._kube.request("POST", self._path.rsplit("/", 1)[0], lease)
            return created.status == 201
        if got.status != 200:
            raise TransportError(f"reading the lease returned HTTP {got.status}")

        spec: dict[str, Any] = got.body.get("spec", {})
        holder = str(spec.get("holderIdentity") or "")
        record = (holder, str(spec.get("renewTime")), int(spec.get("leaseTransitions") or 0))
        now = self._clock()
        if record != self._observed:
            self._observed, self._observed_at = record, now
        their_duration = float(spec.get("leaseDurationSeconds") or self._cfg.lease_duration)
        expired = now - self._observed_at > their_duration
        if holder not in ("", self._cfg.identity) and not expired:
            return False

        lease = got.body
        lease["spec"] = self._spec(holder=self._cfg.identity, previous=spec)
        # The body carries metadata.resourceVersion, so a concurrent writer causes a 409.
        updated = await self._kube.request("PUT", self._path, lease)
        if updated.status == 200:
            new = updated.body.get("spec", {})
            self._observed = (
                self._cfg.identity,
                str(new.get("renewTime")),
                int(new.get("leaseTransitions") or 0),
            )
            self._observed_at = self._clock()
            return True
        return False

    async def _release(self) -> None:
        try:
            got = await self._kube.request("GET", self._path)
            spec = got.body.get("spec", {})
            if got.status != 200 or spec.get("holderIdentity") != self._cfg.identity:
                return
            got.body["spec"] = {**spec, "holderIdentity": "", "leaseDurationSeconds": 1}
            await self._kube.request("PUT", self._path, got.body)
            log.info("released the lease")
        except (TransportError, OSError, TimeoutError) as exc:
            log.warning("could not release the lease: %s", exc)

    async def _attempt(self) -> bool:
        try:
            held = await self._try_acquire_or_renew()
        except (TransportError, OSError, TimeoutError) as exc:
            log.warning("lease call failed: %s", exc)
            metrics.LEASE_FAILURES.inc()
            return False
        if held:
            self._last_ok = self._clock()
        return held

    async def _renew_until_lost(self) -> None:
        last_ok = self._clock()
        while True:
            await asyncio.sleep(self._cfg.retry_period)
            if await self._attempt():
                last_ok = self._clock()
            elif self._clock() - last_ok > self._cfg.renew_deadline:
                log.error("lost the lease: no renewal for %.0f s", self._clock() - last_ok)
                return

    async def run(self, work: Callable[[], Coroutine[Any, Any, None]]) -> None:
        """Run `work` while this pod is the leader. Stop it when leadership is lost.

        Loops until cancelled. On cancellation, release the lease so a standby takes over fast.
        """
        was_leader = False
        try:
            while True:
                if not await self._attempt():
                    log.info("standby: lease held by another pod")
                    await asyncio.sleep(self._cfg.retry_period)
                    continue
                log.info("became leader as %s", self._cfg.identity)
                was_leader = True
                self._leading = True
                metrics.LEADER.set(1)
                metrics.LEADER_TRANSITIONS.labels("leader").inc()
                job = asyncio.create_task(work())
                renewal = asyncio.create_task(self._renew_until_lost())
                try:
                    await asyncio.wait({job, renewal}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    self._leading = False
                    metrics.LEADER.set(0)
                    metrics.LEADER_TRANSITIONS.labels("standby").inc()
                    for task in (job, renewal):
                        task.cancel()
                    await asyncio.gather(job, renewal, return_exceptions=True)
                failure = None if job.cancelled() else job.exception()
                if failure is not None:
                    raise failure
                was_leader = False
                await self._release()
                await asyncio.sleep(self._cfg.retry_period)
        finally:
            if was_leader:
                with contextlib.suppress(Exception):
                    await asyncio.shield(self._release())
