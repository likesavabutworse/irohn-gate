"""The loopback redirect handling. The exchange with a real provider is tested on Keycloak."""

import asyncio
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from irohn_gate import login
from irohn_gate.oidc import ProviderError

from .fakes import http_request, run

PROVIDER = {
    "issuer": "https://idp.example.com",
    "authorization_endpoint": "https://idp.example.com/auth",
    "token_endpoint": "https://idp.example.com/token",
}


async def redirect(url: str, query: str) -> bytes:
    port = urlsplit(parse_qs(urlsplit(url).query)["redirect_uri"][0]).port
    assert port is not None
    return await http_request(port, f"GET /callback?{query} HTTP/1.1\r\n\r\n".encode())


def start(monkeypatch: pytest.MonkeyPatch, forms: list[dict[str, str]]) -> None:
    monkeypatch.setattr(login, "discover", lambda issuer, **_: PROVIDER)

    def token_endpoint(url: str, form: dict[str, str], **_: Any) -> dict[str, str]:
        forms.append(form)
        return {"id_token": "the-token"}

    monkeypatch.setattr(login, "fetch_json", token_endpoint)


def test_only_a_redirect_with_our_state_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    forms: list[dict[str, str]] = []
    start(monkeypatch, forms)

    async def scenario() -> None:
        urls: asyncio.Queue[str] = asyncio.Queue()
        task = asyncio.create_task(
            login.fetch_id_token(PROVIDER["issuer"], "cid", "the-nonce", urls.put_nowait)
        )
        url = await urls.get()
        query = parse_qs(urlsplit(url).query)
        assert query["nonce"] == ["the-nonce"]
        assert query["code_challenge_method"] == ["S256"]
        assert (await redirect(url, "code=evil&state=guess")).startswith(b"HTTP/1.1 404")
        assert not task.done()
        reply = await redirect(url, f"code=good&state={query['state'][0]}")
        assert reply.startswith(b"HTTP/1.1 200")
        assert await task == "the-token"
        assert forms[0]["code"] == "good"
        assert forms[0]["redirect_uri"] == query["redirect_uri"][0]

    run(scenario())


def test_provider_error_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    start(monkeypatch, [])

    async def scenario() -> None:
        urls: asyncio.Queue[str] = asyncio.Queue()
        task = asyncio.create_task(
            login.fetch_id_token(PROVIDER["issuer"], "cid", "n", urls.put_nowait)
        )
        url = await urls.get()
        state = parse_qs(urlsplit(url).query)["state"][0]
        await redirect(url, f"error=access_denied&state={state}")
        with pytest.raises(ProviderError, match="access_denied"):
            await task

    run(scenario())
