"""Endpoint creation shared by the gateway and the client."""

import iroh


async def bind_endpoint(
    secret: bytes | None,
    alpns: list[bytes],
    *,
    relay: bool = True,
    bind_addr: str | None = None,
    relay_url: str | None = None,
) -> iroh.Endpoint:
    options = iroh.EndpointOptions(secret_key=secret, alpns=alpns, bind_addr=bind_addr)
    if relay_url is not None:
        # Your own relay means nothing of n0's: no n0 relays and no n0 address lookup. The
        # peer is then found only through the relay URL, so both ends must be given it.
        options.preset = iroh.preset_minimal()
        options.relay_mode = iroh.RelayMode.custom_from_urls([relay_url])
    else:
        options.preset = iroh.preset_n0() if relay else iroh.preset_n0_disable_relay()
    return await iroh.Endpoint.bind(options)
