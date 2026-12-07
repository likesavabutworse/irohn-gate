"""Browser login: authorization code flow with PKCE and a redirect to this machine.

Not the device grant. There, anyone can start a login for their own key and ask you to approve
it. Here the code comes back to 127.0.0.1, so a link sent to another person gives nothing.
"""

import asyncio
import base64
import contextlib
import hashlib
import secrets
import urllib.parse
from collections.abc import Callable

from .oidc import ProviderError, discover, fetch_json

LOGIN_TIMEOUT = 300.0
_PAGE = "<!doctype html><title>irohn-gate</title><p>{}</p>"


def _reply(writer: asyncio.StreamWriter, status: str, message: str) -> None:
    body = _PAGE.format(message).encode()
    writer.write(
        f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )


class _Callback:
    """Waits for the one redirect that carries our `state`. Everything else gets 404."""

    def __init__(self, state: str) -> None:
        self._state = state
        self.code: asyncio.Future[str] = asyncio.get_running_loop().create_future()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            target = request.split(b"\r\n", 1)[0].decode("latin-1").split(" ")[1]
            url = urllib.parse.urlsplit(target)
            query = dict(urllib.parse.parse_qsl(url.query))
            if url.path != "/callback" or query.get("state") != self._state or self.code.done():
                _reply(writer, "404 Not Found", "Not found.")
            elif "code" in query:
                self.code.set_result(query["code"])
                _reply(writer, "200 OK", "Signed in. Return to your terminal.")
            else:
                error = query.get("error", "no code in the redirect")
                self.code.set_exception(ProviderError(f"login failed: {error}"))
                _reply(writer, "200 OK", "Login failed. See your terminal.")
            await writer.drain()
        except OSError, TimeoutError, IndexError, asyncio.IncompleteReadError:
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()


async def fetch_id_token(
    issuer: str,
    client_id: str,
    nonce: str,
    open_url: Callable[[str], None],
    *,
    scope: str = "openid email",
    port: int = 0,
    allow_http: bool = False,
) -> str:
    provider = await asyncio.to_thread(discover, issuer, allow_http=allow_http)
    authorize = str(provider.get("authorization_endpoint", ""))
    token_url = str(provider.get("token_endpoint", ""))
    if not authorize.startswith(("https://", "http://") if allow_http else ("https://",)):
        raise ProviderError("the identity provider has no usable authorization endpoint")

    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    callback = _Callback(state)
    server = await asyncio.start_server(callback.handle, "127.0.0.1", port)
    try:
        redirect = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/callback"
        query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": redirect,
                "scope": scope,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge.rstrip(b"=").decode(),
                "code_challenge_method": "S256",
            }
        )
        open_url(authorize + ("&" if "?" in authorize else "?") + query)
        code = await asyncio.wait_for(callback.code, LOGIN_TIMEOUT)
    finally:
        server.close()

    form = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": redirect,
        "code_verifier": verifier,
    }
    answer = await asyncio.to_thread(fetch_json, token_url, form, allow_http=allow_http)
    token = answer.get("id_token")
    if not isinstance(token, str):
        raise ProviderError("the identity provider returned no ID token")
    return token
