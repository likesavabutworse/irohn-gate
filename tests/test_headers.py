from irohn_gate.proxy import Identity, rewrite_request_headers


def rewrite(headers: list[tuple[bytes, bytes]], groups: tuple[str, ...] = ("a", "b")):
    return rewrite_request_headers(headers, Identity("alice", groups), b"k8s:443", "SATOKEN")


def test_strips_client_credentials_and_impersonation() -> None:
    out = rewrite(
        [
            (b"Authorization", b"Bearer stolen"),
            (b"Impersonate-User", b"system:admin"),
            (b"impersonate-group", b"system:masters"),
            (b"Impersonate-Extra-scopes", b"x"),
            (b"Impersonate-Uid", b"1"),
            (b"X-Remote-User", b"root"),
            (b"Proxy-Authorization", b"x"),
            (b"Accept", b"application/json"),
        ]
    )
    assert (b"Accept", b"application/json") in out
    assert [v for n, v in out if n == b"authorization"] == [b"Bearer SATOKEN"]
    assert [v for n, v in out if n == b"impersonate-user"] == [b"alice"]
    assert [v for n, v in out if n == b"impersonate-group"] == [b"a", b"b"]
    names = {n.lower() for n, _ in out}
    assert not names & {b"impersonate-extra-scopes", b"impersonate-uid", b"x-remote-user"}
    assert b"proxy-authorization" not in names


def test_replaces_host() -> None:
    out = rewrite([(b"Host", b"127.0.0.1:8001")])
    assert [v for n, v in out if n == b"host"] == [b"k8s:443"]


def test_strips_websocket_bearer_subprotocol() -> None:
    out = rewrite(
        [
            (
                b"Sec-WebSocket-Protocol",
                b"v5.channel.k8s.io, base64url.bearer.authorization.k8s.io.c3RvbGVu",
            )
        ]
    )
    assert [v for n, v in out if n.lower() == b"sec-websocket-protocol"] == [b"v5.channel.k8s.io"]


def test_drops_websocket_protocol_header_when_only_bearer() -> None:
    out = rewrite([(b"Sec-WebSocket-Protocol", b"base64url.bearer.authorization.k8s.io.abc")])
    assert not [v for n, v in out if n.lower() == b"sec-websocket-protocol"]


def test_no_groups() -> None:
    out = rewrite([], groups=())
    assert not [v for n, v in out if n == b"impersonate-group"]
