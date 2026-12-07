"""Allowlist: which iroh EndpointId maps to which Kubernetes user and groups.

File format (TOML), meant to be a GitOps-managed ConfigMap:

    [[clients]]
    id = "<64 hex characters>"
    user = "alice@example.com"
    groups = ["readonly"]

    [[clients]]
    id = "<64 hex characters>"
    mode = "passthrough"   # no user or groups: the client brings its own Kubernetes credentials

    [oidc]                 # optional: other keys log in through an identity provider
    issuer = "https://idp.example.com/realms/main"
    audience = "irohn-gate"
    allowed_groups = ["platform"]
"""

import asyncio
import logging
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import metrics
from .oidc import OidcConfig, OidcError, parse_config
from .proxy import Identity

log = logging.getLogger(__name__)

_ID_RE = re.compile(r"[0-9a-f]{64}")
# A key mapped to this group is cluster-admin. Refuse it unless the file opts in explicitly.
_DANGEROUS_GROUP = "system:masters"


class AllowlistError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ClientEntry:
    id: str
    identity: Identity | None  # None: passthrough
    name: str = ""

    @property
    def label(self) -> str:
        """Metric label: bounded by the allowlist, and never a raw key unless unnamed."""
        return self.name or self.id[:8]


type Entries = dict[str, ClientEntry]


def parse_allowlist(text: str) -> Entries:
    return parse_document(text)[0]


def parse_document(text: str) -> tuple[Entries, OidcConfig | None]:
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise AllowlistError(f"invalid TOML: {exc}") from exc
    allow_masters = raw.get("allow_system_masters", False) is True
    entries: Entries = {}
    for index, item in enumerate(raw.get("clients", [])):
        where = f"clients[{index}]"
        if not isinstance(item, dict):
            raise AllowlistError(f"{where}: must be a table")
        client_id = str(item.get("id", "")).lower()
        if not _ID_RE.fullmatch(client_id):
            raise AllowlistError(f"{where}: id must be 64 hex characters")
        identity = _parse_identity(item, where, allow_masters)
        if client_id in entries:
            raise AllowlistError(f"{where}: duplicate id {client_id[:8]}")
        entries[client_id] = ClientEntry(
            id=client_id,
            identity=identity,
            name=str(item.get("name", "")),
        )
    try:
        oidc = parse_config(raw["oidc"]) if "oidc" in raw else None
    except OidcError as exc:
        raise AllowlistError(str(exc)) from exc
    return entries, oidc


def _parse_identity(item: dict[str, object], where: str, allow_masters: bool) -> Identity | None:
    mode = item.get("mode", "impersonate")
    if mode == "passthrough":
        # Reject rather than ignore: the author expects the mapping to apply.
        if "user" in item or "groups" in item:
            raise AllowlistError(f"{where}: passthrough takes no user or groups")
        return None
    if mode != "impersonate":
        raise AllowlistError(f"{where}: mode must be impersonate or passthrough")
    user = item.get("user")
    if not isinstance(user, str) or not user:
        raise AllowlistError(f"{where}: user is required")
    groups = item.get("groups", [])
    if not isinstance(groups, list) or not all(isinstance(g, str) and g for g in groups):
        raise AllowlistError(f"{where}: groups must be a list of non-empty strings")
    if _DANGEROUS_GROUP in groups and not allow_masters:
        raise AllowlistError(f"{where}: group {_DANGEROUS_GROUP} needs allow_system_masters = true")
    return Identity(user=user, groups=tuple(str(g) for g in groups))


class AllowlistStore:
    """Holds the current allowlist and reloads it when the file changes."""

    def __init__(
        self,
        path: Path,
        on_removed: Callable[[set[str]], None] | None = None,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        self._path = path
        self._on_removed = on_removed
        self._on_change = on_change
        self.oidc: OidcConfig | None = None
        self._text: str | None = None
        self._entries: Entries = {}
        self.reload()

    def lookup(self, client_id: str) -> ClientEntry | None:
        return self._entries.get(client_id)

    def __len__(self) -> int:
        return len(self._entries)

    def reload(self) -> bool:
        """Re-read the file. Keep the old list if the new one is invalid. Return True on change."""
        try:
            text = self._path.read_text()
        except OSError as exc:
            if self._text is None:
                raise AllowlistError(f"cannot read {self._path}: {exc}") from exc
            log.error("cannot read allowlist, keeping the current one: %s", exc)
            metrics.ALLOWLIST_RELOADS.labels("unreadable").inc()
            return False
        if text == self._text:
            return False
        try:
            new, oidc = parse_document(text)
        except AllowlistError as exc:
            if self._text is None:
                raise
            log.error("invalid allowlist, keeping the current one: %s", exc)
            metrics.ALLOWLIST_RELOADS.labels("invalid").inc()
            return False
        old = self._entries
        self._text, self._entries, self.oidc = text, new, oidc
        metrics.ALLOWLIST_CLIENTS.set(len(new))
        metrics.ALLOWLIST_RELOADS.labels("ok").inc()
        # A removed key or a changed mapping both end that key's open connections.
        stale = {cid for cid, entry in old.items() if new.get(cid) != entry}
        log.info("allowlist loaded: %d clients, %d removed or changed", len(new), len(stale))
        if stale and self._on_removed is not None:
            self._on_removed(stale)
        if self._on_change is not None:
            self._on_change()
        return True

    async def watch(self, interval: float = 2.0) -> None:
        while True:
            await asyncio.sleep(interval)
            self.reload()
