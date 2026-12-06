"""Secret key files: 64 hex characters, mode 0600."""

import os
from pathlib import Path

import iroh


def generate_key_file(path: Path) -> str:
    """Write a new secret key and return its public EndpointId. Never overwrite a key."""
    secret = iroh.SecretKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(secret.to_bytes().hex() + "\n")
    return str(secret.public())


def load_secret_bytes(path: Path) -> bytes:
    # Group access is allowed: Kubernetes Secret volumes are group-readable when fsGroup is set.
    if path.stat().st_mode & 0o007:
        raise PermissionError(f"{path} is readable by all users; run: chmod 600 {path}")
    raw = bytes.fromhex(path.read_text().strip())
    if len(raw) != 32:
        raise ValueError(f"{path} does not hold a 32-byte key")
    return raw


def endpoint_id_of(secret: bytes) -> str:
    return str(iroh.SecretKey.from_bytes(secret).public())
