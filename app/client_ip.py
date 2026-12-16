"""Work out which client IP a send should be counted against."""

from __future__ import annotations

import ipaddress

from starlette.requests import Request


def resolve_client_ip(request: Request, trust_proxy: bool) -> str:
    """Return the IP used for per-IP rate limiting.

    Without a trusted proxy, X-Forwarded-For is ignored: any client can set it.

    With trust_proxy, we assume exactly one reverse proxy in front of the app
    that appends the connecting address to X-Forwarded-For (e.g. nginx
    `$proxy_add_x_forwarded_for`). The rightmost entry is the one that proxy
    wrote; everything to its left came from the client and can be forged.
    """
    peer = request.client.host if request.client else "unknown"
    if not trust_proxy:
        return peer

    values = request.headers.getlist("x-forwarded-for")
    entries = [e.strip() for v in values for e in v.split(",") if e.strip()]
    if not entries:
        return peer
    try:
        return str(ipaddress.ip_address(entries[-1]))
    except ValueError:
        return peer
