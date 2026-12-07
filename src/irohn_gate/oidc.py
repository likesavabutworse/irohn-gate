"""OIDC logins: check an ID token, then issue a certificate that binds the login to one iroh key.

The iroh handshake still authenticates every connection. This module only decides which key may
act as whom, and for how long. The gateway stores nothing: a certificate is signed with a key
derived from the gateway secret key, so every replica can check it.
"""

import asyncio
import base64
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .proxy import Identity

# Asymmetric only. An HMAC or "none" algorithm in an ID token is never acceptable here.
ID_TOKEN_ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"]
CLOCK_LEEWAY = 60
HTTP_TIMEOUT = 10.0
JWKS_MAX_AGE = 3600.0
# An unknown key id triggers a refetch. Anyone can send one, so limit how often.
JWKS_MIN_REFETCH = 30.0
_CERT_AUDIENCE = "irohn-gate-certificate"


class OidcError(ValueError):
    """A login or certificate was refused. The message is shown to the user."""


class ProviderError(Exception):
    """The identity provider could not be reached or answered nonsense."""


@dataclass(frozen=True, slots=True)
class OidcConfig:
    issuer: str
    audience: str
    allowed_groups: tuple[str, ...]
    username_claim: str = "email"
    groups_claim: str = "groups"
    user_prefix: str = "oidc:"
    certificate_ttl_seconds: int = 8 * 3600
    deny_subjects: tuple[str, ...] = ()
    allow_http_issuer: bool = False


@dataclass(frozen=True, slots=True)
class Login:
    subject: str
    username: str
    groups: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Session:
    identity: Identity
    expires: int


def _strings(raw: dict[str, Any], key: str) -> tuple[str, ...]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise OidcError(f"oidc.{key} must be a list of non-empty strings")
    return tuple(str(v) for v in value)


def parse_config(raw: object) -> OidcConfig:
    if not isinstance(raw, dict):
        raise OidcError("oidc must be a table")
    known = set(OidcConfig.__slots__)
    if unknown := sorted(set(raw) - known):
        raise OidcError(f"unknown oidc setting: {', '.join(unknown)}")
    text = {}
    for key, default in (
        ("issuer", ""),
        ("audience", ""),
        ("username_claim", "email"),
        ("groups_claim", "groups"),
        ("user_prefix", "oidc:"),
    ):
        value = raw.get(key, default)
        if not isinstance(value, str) or not value:
            raise OidcError(f"oidc.{key} is required")
        text[key] = value
    allow_http = raw.get("allow_http_issuer", False) is True
    schemes = ("https://", "http://") if allow_http else ("https://",)
    if not text["issuer"].startswith(schemes):
        raise OidcError("oidc.issuer must be an https URL")
    if text["user_prefix"].startswith("system:"):
        raise OidcError("oidc.user_prefix must not start with system:")
    allowed = _strings(raw, "allowed_groups")
    if not allowed:
        raise OidcError("oidc.allowed_groups must name at least one group")
    if any(group.startswith("system:") for group in allowed):
        raise OidcError("oidc.allowed_groups must not name system: groups")
    ttl = raw.get("certificate_ttl_seconds", 8 * 3600)
    if not isinstance(ttl, int) or not 60 <= ttl <= 7 * 86400:
        raise OidcError("oidc.certificate_ttl_seconds must be between 60 and 604800")
    return OidcConfig(
        **text,
        allowed_groups=allowed,
        certificate_ttl_seconds=ttl,
        deny_subjects=_strings(raw, "deny_subjects"),
        allow_http_issuer=allow_http,
    )


def nonce_for(client_id: str, gateway_id: str) -> str:
    """Ties an ID token to one client key and one gateway, so a copied token is useless."""
    digest = hashlib.sha256(f"irohn-gate-login:{client_id}:{gateway_id}".encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def fetch_json(
    url: str, form: dict[str, str] | None = None, *, allow_http: bool = False
) -> dict[str, Any]:
    """GET, or POST a form. Blocking: call it in a thread from async code."""
    schemes = ("https://", "http://") if allow_http else ("https://",)
    if not url.startswith(schemes):
        raise ProviderError(f"refusing a non-https identity provider URL: {url}")
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    try:
        with urllib.request.urlopen(url, data, timeout=HTTP_TIMEOUT) as response:  # noqa: S310
            if not response.url.startswith(schemes):
                raise ProviderError("the identity provider redirected away from https")
            document = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode(errors="replace")
        raise ProviderError(f"{url} answered {exc.code}: {detail}") from exc
    except (OSError, ValueError) as exc:
        raise ProviderError(f"cannot read {url}: {exc}") from exc
    if not isinstance(document, dict):
        raise ProviderError(f"{url} did not return a JSON object")
    return document


def discover(issuer: str, *, allow_http: bool = False) -> dict[str, Any]:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    document = fetch_json(url, allow_http=allow_http)
    if document.get("issuer") != issuer:
        raise ProviderError(f"issuer mismatch: the provider says {document.get('issuer')!r}")
    return document


def fetch_jwks(config: OidcConfig) -> dict[str, Any]:
    document = discover(config.issuer, allow_http=config.allow_http_issuer)
    return fetch_json(str(document.get("jwks_uri", "")), allow_http=config.allow_http_issuer)


def _username(claims: dict[str, Any], config: OidcConfig) -> str:
    name = claims.get(config.username_claim)
    # The name goes into an HTTP header and into RBAC, so nothing invisible.
    if not isinstance(name, str) or not name.isprintable() or name != name.strip() or not name:
        raise OidcError(f"the token has no usable {config.username_claim} claim")
    if config.username_claim == "email" and claims.get("email_verified") is not True:
        raise OidcError("the email address is not verified")
    return name


def _check_allowed(
    config: OidcConfig, subject: str, username: str, groups: tuple[str, ...]
) -> tuple[str, ...]:
    if subject in config.deny_subjects or username in config.deny_subjects:
        raise OidcError("this user is on the deny list")
    granted = tuple(sorted(set(groups) & set(config.allowed_groups)))
    if not granted:
        raise OidcError("no group of this user is in allowed_groups")
    if (config.user_prefix + username).startswith("system:"):
        raise OidcError("system: user names are refused")
    return granted


class TokenVerifier:
    """Checks ID tokens against the provider's signing keys, which it caches."""

    def __init__(
        self,
        fetch: Callable[[OidcConfig], dict[str, Any]] = fetch_jwks,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._clock = clock
        self._lock = asyncio.Lock()
        self._keys: dict[str, jwt.PyJWK] = {}
        self._issuer = ""
        self._fetched = 0.0

    async def _key(self, config: OidcConfig, key_id: str) -> jwt.PyJWK:
        async with self._lock:
            age = self._clock() - self._fetched
            stale = self._issuer != config.issuer or age > JWKS_MAX_AGE
            if stale or (key_id not in self._keys and age >= JWKS_MIN_REFETCH):
                document = await asyncio.to_thread(self._fetch, config)
                try:
                    keys = jwt.PyJWKSet.from_dict(document).keys
                except jwt.PyJWTError as exc:
                    raise ProviderError(f"unusable signing keys: {exc}") from exc
                self._keys = {key.key_id or "": key for key in keys}
                self._issuer, self._fetched = config.issuer, self._clock()
            key = self._keys.get(key_id)
        if key is None:
            raise OidcError("the token is signed with an unknown key")
        return key

    async def verify(self, token: str, config: OidcConfig, nonce: str) -> Login:
        try:
            key = await self._key(config, str(jwt.get_unverified_header(token).get("kid", "")))
            claims = jwt.decode(
                token,
                key,
                algorithms=ID_TOKEN_ALGORITHMS,
                audience=config.audience,
                issuer=config.issuer,
                leeway=CLOCK_LEEWAY,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"invalid ID token: {exc}") from exc
        # A token issued to another client can list us as a second audience.
        if claims.get("azp", config.audience) != config.audience:
            raise OidcError("the token was issued to another client")
        if claims["nonce"] != nonce:
            raise OidcError("the token was not issued for this key and gateway")
        username = _username(claims, config)
        raw = claims.get(config.groups_claim, [])
        listed = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []
        groups = tuple(g for g in listed if isinstance(g, str))
        subject = str(claims["sub"])
        return Login(subject, username, _check_allowed(config, subject, username, groups))


def signing_key(gateway_secret: bytes) -> bytes:
    kdf = HKDF(hashes.SHA256(), 32, salt=None, info=b"irohn-gate enrollment certificate v1")
    return kdf.derive(gateway_secret)


def issue_certificate(
    key: bytes, client_id: str, login: Login, config: OidcConfig, now: float | None = None
) -> str:
    issued = int(time.time() if now is None else now)
    claims = {
        "aud": _CERT_AUDIENCE,
        "iss": config.issuer,
        "sub": login.subject,
        "client": client_id,
        "name": login.username,
        "groups": list(login.groups),
        "iat": issued,
        "exp": issued + config.certificate_ttl_seconds,
    }
    return jwt.encode(claims, key, algorithm="HS256")


def check_certificate(key: bytes, certificate: str, client_id: str, config: OidcConfig) -> Session:
    """Check a certificate against the settings as they are now, not as they were at login."""
    try:
        claims = jwt.decode(
            certificate,
            key,
            algorithms=["HS256"],
            audience=_CERT_AUDIENCE,
            issuer=config.issuer,
            options={"require": ["exp", "iat", "sub", "client", "name", "groups"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise OidcError("the login expired") from exc
    except jwt.PyJWTError as exc:
        raise OidcError("the certificate is not valid for this gateway") from exc
    if claims["client"] != client_id:
        raise OidcError("the certificate belongs to another key")
    # A shorter lifetime in the settings applies to certificates already issued.
    expires = min(int(claims["exp"]), int(claims["iat"]) + config.certificate_ttl_seconds)
    if expires <= time.time():
        raise OidcError("the login expired")
    name = str(claims["name"])
    groups = _check_allowed(config, str(claims["sub"]), name, tuple(claims["groups"]))
    return Session(Identity(config.user_prefix + name, groups), expires)
