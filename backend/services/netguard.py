"""Outbound request guard (SSRF protection for webhooks and SMTP).

Destinations must resolve only to public (globally routable) addresses
unless NOTIFY_ALLOW_PRIVATE_TARGETS=true. Redirects are never followed.
Limitation: a hostile DNS server could still rebind between this check and
the connection; acceptable for an admin-only setting.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

from ..config import settings


class UnsafeDestination(ValueError):
    pass


async def _resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeDestination(f"Cannot resolve host {host!r}") from exc
    return sorted({info[4][0] for info in infos})


async def check_host(host: str, port: int) -> None:
    if not host:
        raise UnsafeDestination("Missing host")
    if settings.notify_allow_private_targets:
        return
    try:
        addresses = [str(ipaddress.ip_address(host))]
    except ValueError:
        addresses = await _resolve(host, port)
    for addr in addresses:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
        if not ip.is_global:
            raise UnsafeDestination(
                f"{host} resolves to a non-public address ({ip}); "
                "set NOTIFY_ALLOW_PRIVATE_TARGETS=true to allow internal targets"
            )


async def check_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http"):
        raise UnsafeDestination("URL must start with https:// or http://")
    if parts.username or parts.password:
        raise UnsafeDestination("Credentials in the URL are not allowed")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeDestination("Invalid port in URL") from exc
    await check_host(parts.hostname or "", port)
    return url
