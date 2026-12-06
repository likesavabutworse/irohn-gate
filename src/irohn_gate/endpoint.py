"""Endpoint creation shared by the gateway and the client."""

import iroh


async def bind_endpoint(
    secret: bytes | None,
    alpns: list[bytes],
    *,
    relay: bool = True,
    bind_addr: str | None = None,
) -> iroh.Endpoint:
    preset = iroh.preset_n0() if relay else iroh.preset_n0_disable_relay()
    return await iroh.Endpoint.bind(
        iroh.EndpointOptions(preset=preset, secret_key=secret, alpns=alpns, bind_addr=bind_addr)
    )
