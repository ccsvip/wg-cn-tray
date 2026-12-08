"""Pure route planning. Applying routes is done by resources/routes.ps1."""

from __future__ import annotations

import ipaddress


def ipv4_to_dword(ip: str) -> int:
    """inet_addr bit pattern: first octet in the low byte."""
    packed = ipaddress.ip_address(ip).packed
    return packed[0] | (packed[1] << 8) | (packed[2] << 16) | (packed[3] << 24)


def dword_to_ipv4(value: int) -> str:
    value &= 0xFFFFFFFF
    return ".".join(str((value >> (8 * shift)) & 255) for shift in range(4))


def prefix_mask_dword(bits: int) -> int:
    if bits <= 0:
        return 0
    if bits >= 32:
        return 0xFFFFFFFF
    host = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    return (
        ((host & 0x000000FF) << 24)
        | ((host & 0x0000FF00) << 8)
        | ((host & 0x00FF0000) >> 8)
        | ((host & 0xFF000000) >> 24)
    )


def format_route_lines(cidrs: list[str]) -> str:
    lines = ["# one prefix per line", *cidrs, ""]
    return "\n".join(lines)


def endpoint_lines(hosts: list[str]) -> str:
    unique: list[str] = []
    seen: set[str] = set()
    for host in hosts:
        token = host.strip()
        if not token or token in seen:
            continue
        seen.add(token)
        unique.append(token)
    return "\n".join(["# endpoint hosts, resolved when the tunnel comes up", *unique, ""])
