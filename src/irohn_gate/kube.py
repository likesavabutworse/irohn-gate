"""Lease access for leader election, on kubernetes-asyncio.

This talks to the API server as the gateway service account. It does not go through the
impersonation proxy. The library handles TLS, serialization and token refresh.
"""

import time
from pathlib import Path
from typing import Protocol

import aiohttp
from kubernetes_asyncio.client import (
    ApiClient,
    Configuration,
    CoordinationV1Api,
    V1Lease,
)
from kubernetes_asyncio.client.exceptions import ApiException

REQUEST_TIMEOUT = 5.0
TOKEN_CACHE_SECONDS = 5.0
_NOT_FOUND = 404
_CONFLICT = 409


class LeaseError(Exception):
    """A Lease call failed in a way that is not a normal "not found" or "conflict"."""


class LeaseClient(Protocol):
    async def read(self, name: str, namespace: str) -> V1Lease | None:
        """Return the Lease, or None if it does not exist."""
        ...

    async def create(self, namespace: str, lease: V1Lease) -> bool:
        """Create the Lease. Return False if it already exists."""
        ...

    async def replace(self, name: str, namespace: str, lease: V1Lease) -> bool:
        """Replace the Lease. Return False on a resourceVersion conflict."""
        ...

    async def close(self) -> None: ...


class KubeLeaseClient:
    def __init__(
        self,
        host: str,
        port: int,
        *,
        tls: bool = True,
        ca_file: Path | None = None,
        token_file: Path | None = None,
    ) -> None:
        self._config = Configuration()
        self._config.host = f"{'https' if tls else 'http'}://{host}:{port}"
        self._config.ssl_ca_cert = str(ca_file) if ca_file else None
        self._token_file = token_file
        self._token_at = 0.0
        if token_file is not None:
            # The library skips the refresh hook unless the key already exists.
            self._config.api_key["BearerToken"] = ""
            self._config.api_key_prefix["BearerToken"] = "Bearer"
            self._config.refresh_api_key_hook = self._refresh_token
        self._client: ApiClient | None = None

    def _refresh_token(self, config: Configuration) -> None:
        # Bound service account tokens rotate. Re-read every few seconds.
        if self._token_file is not None and time.monotonic() - self._token_at > TOKEN_CACHE_SECONDS:
            config.api_key["BearerToken"] = self._token_file.read_text().strip()
            self._token_at = time.monotonic()

    def _api(self) -> CoordinationV1Api:
        if self._client is None:
            self._client = ApiClient(self._config)  # needs a running loop, so it is lazy
        return CoordinationV1Api(self._client)

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None

    async def read(self, name: str, namespace: str) -> V1Lease | None:
        try:
            return await self._api().read_namespaced_lease(
                name, namespace, _request_timeout=REQUEST_TIMEOUT
            )
        except ApiException as exc:
            if exc.status == _NOT_FOUND:
                return None
            raise LeaseError(f"reading the lease returned HTTP {exc.status}") from exc
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise LeaseError(f"reading the lease failed: {exc}") from exc

    async def create(self, namespace: str, lease: V1Lease) -> bool:
        try:
            await self._api().create_namespaced_lease(
                namespace, lease, _request_timeout=REQUEST_TIMEOUT
            )
        except ApiException as exc:
            if exc.status == _CONFLICT:
                return False
            raise LeaseError(f"creating the lease returned HTTP {exc.status}") from exc
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise LeaseError(f"creating the lease failed: {exc}") from exc
        return True

    async def replace(self, name: str, namespace: str, lease: V1Lease) -> bool:
        try:
            await self._api().replace_namespaced_lease(
                name, namespace, lease, _request_timeout=REQUEST_TIMEOUT
            )
        except ApiException as exc:
            if exc.status == _CONFLICT:
                return False
            raise LeaseError(f"updating the lease returned HTTP {exc.status}") from exc
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise LeaseError(f"updating the lease failed: {exc}") from exc
        return True
