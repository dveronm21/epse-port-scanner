from __future__ import annotations

from dataclasses import dataclass
import os
import subprocess


@dataclass
class FirewallResult:
    ok: bool
    command: list[str]
    stdout: str
    stderr: str


def is_windows() -> bool:
    return os.name == "nt"


def add_rule(
    name: str,
    port: int,
    protocol: str = "TCP",
    direction: str = "in",
    action: str = "allow",
    profile: str = "any",
    dry_run: bool = False,
) -> FirewallResult:
    cmd = _build_add_rule_cmd(name, port, protocol, direction, action, profile)
    if dry_run:
        return FirewallResult(ok=True, command=cmd, stdout="", stderr="")
    return _run(cmd)


def delete_rule(
    name: str,
    port: int | None = None,
    protocol: str | None = None,
    dry_run: bool = False,
) -> FirewallResult:
    cmd = _build_delete_rule_cmd(name, port, protocol)
    if dry_run:
        return FirewallResult(ok=True, command=cmd, stdout="", stderr="")
    return _run(cmd)


def _build_add_rule_cmd(
    name: str,
    port: int,
    protocol: str,
    direction: str,
    action: str,
    profile: str,
) -> list[str]:
    protocol = protocol.upper()
    direction = direction.lower()
    action = action.lower()
    profile = profile.lower()

    return [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={name}",
        f"dir={direction}",
        f"action={action}",
        f"protocol={protocol}",
        f"localport={port}",
        f"profile={profile}",
    ]


def _build_delete_rule_cmd(
    name: str, port: int | None, protocol: str | None
) -> list[str]:
    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name={name}",
    ]
    if protocol:
        cmd.append(f"protocol={protocol.upper()}")
    if port:
        cmd.append(f"localport={port}")
    return cmd


def _run(cmd: list[str]) -> FirewallResult:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    ok = proc.returncode == 0
    return FirewallResult(ok=ok, command=cmd, stdout=proc.stdout.strip(), stderr=proc.stderr.strip())
