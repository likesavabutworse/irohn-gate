"""Constants shared by the gateway and the client."""

ALPN = b"k8s-api-tunnel/1"

# QUIC application close codes. The client maps them to readable errors.
CLOSE_UNAUTHORIZED = 1
CLOSE_REVOKED = 2
CLOSE_SHUTDOWN = 3

CLOSE_MESSAGES = {
    CLOSE_UNAUTHORIZED: "this key is not in the gateway allowlist",
    CLOSE_REVOKED: "this key was removed from the gateway allowlist",
    CLOSE_SHUTDOWN: "the gateway is shutting down",
}

# First byte on every stream. The gateway answers a ping with the same byte and nothing else.
# STREAM_HTTP carries one client TCP connection: HTTP, or the client's own TLS for passthrough.
STREAM_HTTP = b"H"
STREAM_PING = b"P"
