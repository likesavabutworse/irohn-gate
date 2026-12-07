from pathlib import Path

import pytest

from irohn_gate.allowlist import AllowlistError, AllowlistStore, parse_allowlist

A = "a" * 64
B = "b" * 64


def doc(*entries: str, extra: str = "") -> str:
    return extra + "".join(entries)


def entry(client_id: str, user: str = "u", groups: str = '["g"]') -> str:
    return f'[[clients]]\nid = "{client_id}"\nuser = "{user}"\ngroups = {groups}\n'


def test_parse_valid() -> None:
    entries = parse_allowlist(doc(entry(A.upper(), "alice", '["x", "y"]')))
    identity = entries[A].identity
    assert identity is not None
    assert identity.user == "alice"
    assert identity.groups == ("x", "y")


@pytest.mark.parametrize(
    "text",
    [
        doc(entry("short")),
        doc(entry(A), entry(A)),
        doc(entry(A, user="")),
        doc(entry(A, groups='["system:masters"]')),
        doc(entry(A, groups="[1]")),
        "not toml [[[",
    ],
)
def test_parse_rejects(text: str) -> None:
    with pytest.raises(AllowlistError):
        parse_allowlist(text)


def test_system_masters_needs_opt_in() -> None:
    text = doc(entry(A, groups='["system:masters"]'), extra="allow_system_masters = true\n")
    assert A in parse_allowlist(text)


def test_reload_reports_removed_and_changed(tmp_path: Path) -> None:
    path = tmp_path / "allow.toml"
    path.write_text(doc(entry(A), entry(B)))
    seen: list[set[str]] = []
    store = AllowlistStore(path, on_removed=seen.append)
    assert store.lookup(A) is not None
    path.write_text(doc(entry(B, user="changed")))
    assert store.reload()
    assert store.lookup(A) is None
    assert seen == [{A, B}]


def test_invalid_reload_keeps_old_list(tmp_path: Path) -> None:
    path = tmp_path / "allow.toml"
    path.write_text(doc(entry(A)))
    store = AllowlistStore(path)
    path.write_text("broken [[[")
    assert not store.reload()
    assert store.lookup(A) is not None


def test_invalid_first_load_fails(tmp_path: Path) -> None:
    path = tmp_path / "allow.toml"
    path.write_text("broken [[[")
    with pytest.raises(AllowlistError):
        AllowlistStore(path)
