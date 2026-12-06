import os
from pathlib import Path

import pytest

from irohn_gate.cli import kubeconfig
from irohn_gate.keys import endpoint_id_of, generate_key_file, load_secret_bytes


def test_generate_and_load_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "k"
    client_id = generate_key_file(path)
    assert len(client_id) == 64
    assert endpoint_id_of(load_secret_bytes(path)) == client_id
    assert path.stat().st_mode & 0o777 == 0o600


def test_generate_never_overwrites(tmp_path: Path) -> None:
    path = tmp_path / "k"
    generate_key_file(path)
    with pytest.raises(FileExistsError):
        generate_key_file(path)


def test_world_readable_key_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "k"
    generate_key_file(path)
    os.chmod(path, 0o644)
    with pytest.raises(PermissionError):
        load_secret_bytes(path)


def test_group_readable_key_is_allowed(tmp_path: Path) -> None:
    path = tmp_path / "k"
    generate_key_file(path)
    os.chmod(path, 0o640)
    assert len(load_secret_bytes(path)) == 32


def test_kubeconfig_has_no_credentials() -> None:
    text = kubeconfig("127.0.0.1:8001", "demo")
    assert "server: http://127.0.0.1:8001" in text
    assert "token" not in text and "certificate" not in text
