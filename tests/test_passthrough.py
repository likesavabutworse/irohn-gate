"""Passthrough clients: the gateway copies bytes and adds no identity of its own."""

import json
from pathlib import Path

import pytest
import yaml

from irohn_gate.allowlist import AllowlistError, parse_allowlist
from irohn_gate.kubeconfig import passthrough_kubeconfig

from .fakes import body_of, http_request, run
from .test_e2e import environment

A = "a" * 64


def passthrough_entry(client_id: str) -> str:
    return f'[[clients]]\nid = "{client_id}"\nmode = "passthrough"\n'


def test_parse_passthrough_entry() -> None:
    assert parse_allowlist(passthrough_entry(A))[A].identity is None


@pytest.mark.parametrize(
    "extra", ['user = "u"\n', 'groups = ["g"]\n', 'mode = "other"\n', "mode = 1\n"]
)
def test_parse_rejects_mixed_or_unknown_mode(extra: str) -> None:
    text = f'[[clients]]\nid = "{A}"\n' + extra
    if not extra.startswith("mode"):
        text += 'mode = "passthrough"\n'
    with pytest.raises(AllowlistError):
        parse_allowlist(text)


def test_client_credentials_pass_through_untouched(tmp_path: Path) -> None:
    async def scenario() -> None:
        async with environment(tmp_path) as env:
            env.allowlist_path.write_text(passthrough_entry(env.client_id))
            env.store.reload()
            response = await http_request(
                env.local_port,
                b"GET /echo HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer mine\r\n\r\n",
                until=lambda data: data.endswith(b"}"),
            )
            headers = json.loads(body_of(response))["headers"]
            assert headers["authorization"] == ["Bearer mine"]
            assert not [h for h in headers if h.startswith("impersonate-")]

    run(scenario())


def source_config(**cluster: str) -> str:
    text = yaml.safe_dump(
        {
            "apiVersion": "v1",
            "kind": "Config",
            "current-context": "prod",
            "clusters": [
                {"name": "c", "cluster": {"server": "https://abc.eks.example:443", **cluster}},
                {"name": "other", "cluster": {"server": "https://other"}},
            ],
            "contexts": [{"name": "prod", "context": {"cluster": "c", "user": "me"}}],
            "users": [
                {"name": "me", "user": {"exec": {"command": "aws"}}},
                {"name": "someone-else", "user": {"token": "secret"}},
            ],
        }
    )
    assert isinstance(text, str)
    return text


def test_passthrough_kubeconfig_keeps_tls_identity_and_one_user(tmp_path: Path) -> None:
    source = tmp_path / "config"
    source.write_text(source_config(**{"certificate-authority": "ca.crt"}))
    config = yaml.safe_load(passthrough_kubeconfig(source, None, "127.0.0.1:8001", "gate"))
    cluster = config["clusters"][0]["cluster"]
    assert cluster["server"] == "https://127.0.0.1:8001"
    assert cluster["tls-server-name"] == "abc.eks.example"
    # Relative paths in a kubeconfig are relative to that file, which the output is not.
    assert cluster["certificate-authority"] == str(tmp_path / "ca.crt")
    assert config["users"] == [{"name": "gate", "user": {"exec": {"command": "aws"}}}]
    assert "secret" not in yaml.safe_dump(config)


def test_passthrough_kubeconfig_unknown_context(tmp_path: Path) -> None:
    source = tmp_path / "config"
    source.write_text(source_config())
    with pytest.raises(ValueError, match="no context"):
        passthrough_kubeconfig(source, "nope", "127.0.0.1:8001", "gate")
