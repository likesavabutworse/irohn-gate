import time
from typing import Any, cast

import jwt
import pytest

from irohn_gate.oidc import (
    Login,
    OidcError,
    TokenVerifier,
    check_certificate,
    issue_certificate,
    nonce_for,
    parse_config,
    signing_key,
)

from .fakes import run
from .oidc_fixtures import ISSUER, config, jwks, token

KEY = signing_key(b"\x01" * 32)
CLIENT, GATEWAY = "c" * 64, "9" * 64
NONCE = nonce_for(CLIENT, GATEWAY)


def verify(raw: str, **changes: Any) -> Login:
    return run(TokenVerifier(fetch=jwks).verify(raw, config(**changes), NONCE))


def test_valid_token_keeps_only_allowed_groups() -> None:
    login = verify(token(NONCE))
    assert (login.username, login.subject, login.groups) == ("ann@example.com", "user-1", ("dev",))


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"aud": "other"}, "invalid ID token"),
        ({"iss": "https://evil.example.com"}, "invalid ID token"),
        ({"exp": int(time.time()) - 3600}, "invalid ID token"),
        ({"drop": "exp"}, "invalid ID token"),
        ({"drop": "nonce"}, "invalid ID token"),
        ({"nonce": nonce_for("d" * 64, GATEWAY)}, "not issued for this key"),
        ({"aud": ["irohn-gate", "other"], "azp": "other"}, "another client"),
        ({"email_verified": False}, "not verified"),
        ({"email_verified": "true"}, "not verified"),
        ({"email": "ann@example.com\r\nX: y"}, "no usable email"),
        ({"groups": ["unlisted"]}, "allowed_groups"),
        ({"drop": "groups"}, "allowed_groups"),
        ({"kid": "unknown"}, "unknown key"),
    ],
)
def test_token_rejected(changes: dict[str, Any], reason: str) -> None:
    raw = token(changes.pop("nonce", NONCE), **changes)
    with pytest.raises(OidcError, match=reason):
        verify(raw)


def test_unsigned_and_hmac_tokens_are_rejected() -> None:
    claims = jwt.decode(token(NONCE), options={"verify_signature": False})
    for forged in (
        jwt.encode(claims, cast(Any, None), algorithm="none", headers={"kid": "k1"}),
        jwt.encode(claims, b"x" * 32, algorithm="HS256", headers={"kid": "k1"}),
    ):
        with pytest.raises(OidcError):
            verify(forged)


def test_denied_by_subject_or_username() -> None:
    for denied in ("user-1", "ann@example.com"):
        with pytest.raises(OidcError, match="deny list"):
            verify(token(NONCE), deny_subjects=(denied,))


def test_unknown_key_ids_do_not_refetch_every_time() -> None:
    fetches: list[int] = []
    now = [100.0]
    verifier = TokenVerifier(fetch=lambda c: fetches.append(1) or jwks(c), clock=lambda: now[0])

    async def scenario() -> None:
        for _ in range(5):
            with pytest.raises(OidcError):
                await verifier.verify(token(NONCE, kid="nope"), config(), NONCE)
        assert len(fetches) == 1
        now[0] += 31
        with pytest.raises(OidcError):
            await verifier.verify(token(NONCE, kid="nope"), config(), NONCE)
        assert len(fetches) == 2

    run(scenario())


def certificate(**changes: Any) -> str:
    login = Login("user-1", "ann@example.com", ("dev", "ops"))
    return issue_certificate(KEY, CLIENT, login, config(**changes))


def test_certificate_gives_the_prefixed_user() -> None:
    session = check_certificate(KEY, certificate(), CLIENT, config())
    assert session.identity.user == "oidc:ann@example.com"
    assert session.identity.groups == ("dev", "ops")
    assert session.expires > time.time() + 8 * 3600 - 60


def test_certificate_is_bound_to_key_and_gateway() -> None:
    with pytest.raises(OidcError, match="another key"):
        check_certificate(KEY, certificate(), "d" * 64, config())
    with pytest.raises(OidcError, match="not valid"):
        check_certificate(signing_key(b"\x02" * 32), certificate(), CLIENT, config())


def test_certificate_follows_current_settings() -> None:
    raw = certificate()
    assert check_certificate(KEY, raw, CLIENT, config(allowed_groups=("ops",))).identity.groups == (
        "ops",
    )
    for changes in (
        {"allowed_groups": ("other",)},
        {"deny_subjects": ("ann@example.com",)},
        {"issuer": ISSUER + "x"},
    ):
        with pytest.raises(OidcError):
            check_certificate(KEY, raw, CLIENT, config(**changes))


def test_certificate_expires_and_a_shorter_lifetime_applies_at_once() -> None:
    login = Login("user-1", "ann@example.com", ("dev",))
    old = issue_certificate(KEY, CLIENT, login, config(), now=time.time() - 3600)
    check_certificate(KEY, old, CLIENT, config())
    with pytest.raises(OidcError, match="expired"):
        check_certificate(KEY, old, CLIENT, config(certificate_ttl_seconds=600))
    stale = issue_certificate(KEY, CLIENT, login, config(), now=time.time() - 9 * 3600)
    with pytest.raises(OidcError, match="expired"):
        check_certificate(KEY, stale, CLIENT, config())


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": "http://idp.example.com"},
        {"audience": ""},
        {"allowed_groups": []},
        {"allowed_groups": ["system:masters"]},
        {"user_prefix": ""},
        {"user_prefix": "system:"},
        {"certificate_ttl_seconds": 5},
        {"typo": 1},
    ],
)
def test_config_rejected(changes: dict[str, Any]) -> None:
    raw = {"issuer": ISSUER, "audience": "a", "allowed_groups": ["dev"]} | changes
    with pytest.raises(OidcError):
        parse_config(raw)
