"""Constants shared by the gateway and the client."""

ALPN = b"k8s-api-tunnel/1"

# QUIC application close codes. The client maps them to readable errors.
CLOSE_UNAUTHORIZED = 1
CLOSE_REVOKED = 2
CLOSE_SHUTDOWN = 3
CLOSE_EXPIRED = 4
CLOSE_DENIED = 5

CLOSE_MESSAGES = {
    CLOSE_UNAUTHORIZED: "this key is not in the gateway allowlist and has no valid login",
    CLOSE_REVOKED: "this key was removed from the gateway allowlist",
    CLOSE_SHUTDOWN: "the gateway is shutting down",
    CLOSE_EXPIRED: "your login expired: run irohn-gate login",
    CLOSE_DENIED: "your login is no longer allowed",
}

# First byte on every stream. The gateway answers a ping with the same byte and nothing else.
# STREAM_HTTP carries one client TCP connection: HTTP, or the client's own TLS for passthrough.
STREAM_HTTP = b"H"
STREAM_PING = b"P"
# OIDC. The client sends an ID token (enroll) or a certificate, then finishes its side. The
# gateway answers with one JSON object.
STREAM_ENROLL = b"E"
STREAM_CERTIFICATE = b"C"
MAX_LOGIN_MESSAGE = 64 * 1024
