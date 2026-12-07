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

from kubernetes_asyncio.client import V1Lease, V1LeaseSpec, V1ObjectMeta

from . import metrics
from .kube import LeaseClient, LeaseError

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


class LeaderElector:
    def __init__(
        self,
        kube: LeaseClient,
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

    def _spec(self, previous: V1LeaseSpec | None, *, holder: str) -> V1LeaseSpec:
        mine = previous is not None and previous.holder_identity == self._cfg.identity
        transitions = (previous.lease_transitions or 0) if previous is not None else 0
        now = datetime.now(UTC)
        acquired = previous.acquire_time if mine and previous else None
        return V1LeaseSpec(
            holder_identity=holder,
            lease_duration_seconds=int(self._cfg.lease_duration),
            acquire_time=acquired or now,
            renew_time=now,
            lease_transitions=transitions if mine or not holder else transitions + 1,
        )

    async def _try_acquire_or_renew(self) -> bool:
        """Return True if this pod holds the lease after the call."""
        cfg = self._cfg
        lease = await self._kube.read(cfg.name, cfg.namespace)
        if lease is None:
            fresh = V1Lease(
                api_version="coordination.k8s.io/v1",
                kind="Lease",
                metadata=V1ObjectMeta(name=cfg.name, namespace=cfg.namespace),
                spec=self._spec(None, holder=cfg.identity),
            )
            return await self._kube.create(cfg.namespace, fresh)

        # A Lease the chart created has no spec yet, whatever the library's type says.
        spec: V1LeaseSpec | None = lease.spec
        holder = (spec.holder_identity if spec else None) or ""
        renewed = spec.renew_time.isoformat() if spec and spec.renew_time else ""
        record = (holder, renewed, (spec.lease_transitions if spec else 0) or 0)
        now = self._clock()
        if record != self._observed:
            self._observed, self._observed_at = record, now
        their_duration = float(
            (spec.lease_duration_seconds if spec else None) or cfg.lease_duration
        )
        expired = now - self._observed_at > their_duration
        if holder not in ("", cfg.identity) and not expired:
            return False

        lease.spec = self._spec(spec, holder=cfg.identity)
        # The object carries metadata.resourceVersion, so a concurrent writer causes a conflict.
        if not await self._kube.replace(cfg.name, cfg.namespace, lease):
            return False
        new = lease.spec
        self._observed = (
            cfg.identity,
            new.renew_time.isoformat() if new.renew_time else "",
            new.lease_transitions or 0,
        )
        self._observed_at = self._clock()
        return True

    async def _release(self) -> None:
        cfg = self._cfg
        try:
            lease = await self._kube.read(cfg.name, cfg.namespace)
            current: V1LeaseSpec | None = lease.spec if lease is not None else None
            if lease is None or current is None or current.holder_identity != cfg.identity:
                return
            current.holder_identity = ""
            current.lease_duration_seconds = 1
            await self._kube.replace(cfg.name, cfg.namespace, lease)
            log.info("released the lease")
        except (LeaseError, OSError, TimeoutError) as exc:
            log.warning("could not release the lease: %s", exc)

    async def _attempt(self) -> bool:
        try:
            held = await self._try_acquire_or_renew()
        except (LeaseError, OSError, TimeoutError) as exc:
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
