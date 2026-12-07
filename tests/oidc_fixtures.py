"""Locally signed ID tokens, to test our checks. Real provider behaviour is tested on Keycloak."""

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from irohn_gate.oidc import OidcConfig

ISSUER = "https://idp.example.com/realms/test"
_PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def config(**changes: Any) -> OidcConfig:
    values: dict[str, Any] = {
        "issuer": ISSUER,
        "audience": "irohn-gate",
        "allowed_groups": ("dev", "ops"),
    }
    return OidcConfig(**(values | changes))


def jwks(_: OidcConfig) -> dict[str, Any]:
    key = json.loads(jwt.get_algorithm_by_name("RS256").to_jwk(_PRIVATE.public_key()))
    return {"keys": [key | {"kid": "k1", "use": "sig", "alg": "RS256"}]}


def token(nonce: str, *, kid: str = "k1", drop: str = "", **changes: Any) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": "irohn-gate",
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "email": "ann@example.com",
        "email_verified": True,
        "groups": ["dev", "unlisted"],
    }
    claims |= changes
    claims.pop(drop, None)
    return jwt.encode(claims, _PRIVATE, algorithm="RS256", headers={"kid": kid})
