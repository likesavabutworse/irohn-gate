"""Kubeconfig files that point kubectl at the local listener."""

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

# Fields that hold a file path, relative to the kubeconfig that contains them.
_CLUSTER_PATHS = ("certificate-authority",)
_USER_PATHS = ("client-certificate", "client-key", "tokenFile")


def _dump(name: str, cluster: dict[str, Any], user: dict[str, Any]) -> str:
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": name, "cluster": cluster}],
        "contexts": [{"name": name, "context": {"cluster": name, "user": name}}],
        "users": [{"name": name, "user": user}],
        "current-context": name,
    }
    text = yaml.safe_dump(config, sort_keys=False)
    assert isinstance(text, str)  # noqa: S101 - narrows the untyped PyYAML return
    return text


def kubeconfig(listen: str, name: str) -> str:
    """A kubeconfig with no credentials: the gateway supplies the identity."""
    return _dump(name, {"server": f"http://{listen}"}, {})


def default_source() -> Path:
    first = os.environ.get("KUBECONFIG", "").split(os.pathsep)[0]
    return Path(first) if first else Path.home() / ".kube" / "config"


def _named(config: dict[str, Any], section: str, name: str, key: str) -> dict[str, Any]:
    for item in config.get(section) or []:
        if item.get("name") == name:
            return dict(item.get(key) or {})
    raise ValueError(f"no {key} named {name!r} in the source kubeconfig")


def _absolute(fields: dict[str, Any], keys: tuple[str, ...], base: Path) -> None:
    for key in keys:
        if key in fields:
            fields[key] = str(base / fields[key])


def passthrough_kubeconfig(source: Path, context: str | None, listen: str, name: str) -> str:
    """Copy one context and send it through the tunnel.

    The output holds that context's credentials, so protect it like the source file.
    """
    config = yaml.safe_load(source.read_text()) or {}
    wanted = context or config.get("current-context") or ""
    chosen = _named(config, "contexts", wanted, "context")
    cluster = _named(config, "clusters", chosen.get("cluster", ""), "cluster")
    user = _named(config, "users", chosen.get("user", ""), "user")

    host = urlsplit(cluster.get("server", "")).hostname
    if not host or not cluster["server"].startswith("https://"):
        raise ValueError("passthrough needs a cluster with an https:// server")
    base = source.resolve().parent
    _absolute(cluster, _CLUSTER_PATHS, base)
    _absolute(user, _USER_PATHS, base)
    # The certificate names the real server, not the loopback address kubectl now dials.
    cluster.setdefault("tls-server-name", host)
    cluster["server"] = f"https://{listen}"
    cluster.pop("proxy-url", None)
    return _dump(name, cluster, user)
