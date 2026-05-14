from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import ipaddress
import re
import socket


_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})\s*-\s*(\d{1,3})$")


@dataclass(frozen=True)
class Target:
    host: str
    address: str


def expand_targets(
    items: list[str], max_hosts: int = 4096, ip_version: str = "any"
) -> list[Target]:
    tokens: list[str] = []
    for item in items:
        if item.startswith("@"):
            tokens.extend(_read_targets_file(item[1:]))
        else:
            tokens.extend([t.strip() for t in item.split(",") if t.strip()])

    targets: list[Target] = []
    for token in tokens:
        targets.extend(_expand_token(token, max_hosts, ip_version))

    if not targets:
        raise ValueError("no valid targets found")
    return targets


def _expand_token(token: str, max_hosts: int, ip_version: str) -> list[Target]:
    if "/" in token:
        return _expand_cidr(token, max_hosts, ip_version)

    range_match = _RANGE_RE.match(token)
    if range_match:
        if ip_version == "ipv6":
            raise ValueError("IPv4 range is not allowed in ipv6-only mode")
        return _expand_ipv4_range(range_match)

    if _is_ip(token):
        if ip_version == "ipv4" and _ip_version(token) != 4:
            raise ValueError("IPv6 target is not allowed in ipv4-only mode")
        if ip_version == "ipv6" and _ip_version(token) != 6:
            raise ValueError("IPv4 target is not allowed in ipv6-only mode")
        return [Target(host=token, address=token)]

    return _resolve_hostname(token, ip_version)


def _expand_cidr(token: str, max_hosts: int, ip_version: str) -> list[Target]:
    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR: {token}") from exc

    if ip_version == "ipv4" and network.version != 4:
        raise ValueError("IPv6 CIDR is not allowed in ipv4-only mode")
    if ip_version == "ipv6" and network.version != 6:
        raise ValueError("IPv4 CIDR is not allowed in ipv6-only mode")

    host_count = network.num_addresses
    if host_count > max_hosts:
        raise ValueError(
            f"CIDR {token} expands to {host_count} addresses, over max-hosts {max_hosts}"
        )

    targets: list[Target] = []
    for addr in network.hosts():
        targets.append(Target(host=str(addr), address=str(addr)))
    return targets


def _expand_ipv4_range(match: re.Match[str]) -> list[Target]:
    prefix = match.group(1)
    start = int(match.group(2))
    end = int(match.group(3))
    if start > end:
        start, end = end, start
    if start < 0 or end > 255:
        raise ValueError("IPv4 range must be 0-255")

    targets: list[Target] = []
    for i in range(start, end + 1):
        addr = f"{prefix}{i}"
        targets.append(Target(host=addr, address=addr))
    return targets


def _resolve_hostname(hostname: str, ip_version: str) -> list[Target]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve hostname: {hostname}") from exc

    seen: set[str] = set()
    targets: list[Target] = []
    for family, _, _, _, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        if ip_version == "ipv4" and family != socket.AF_INET:
            continue
        if ip_version == "ipv6" and family != socket.AF_INET6:
            continue
        address = sockaddr[0]
        if address in seen:
            continue
        seen.add(address)
        targets.append(Target(host=hostname, address=address))
    if not targets:
        suffix = ""
        if ip_version == "ipv4":
            suffix = " (ipv4 only)"
        elif ip_version == "ipv6":
            suffix = " (ipv6 only)"
        raise ValueError(f"no usable IPs for hostname: {hostname}{suffix}")
    return targets


def _read_targets_file(path: str) -> list[str]:
    content = Path(path).read_text(encoding="utf-8")
    lines = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _ip_version(value: str) -> int:
    return ipaddress.ip_address(value).version
