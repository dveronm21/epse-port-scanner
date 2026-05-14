from __future__ import annotations

from dataclasses import dataclass
import asyncio
import os
import subprocess
from typing import Iterable

from .targets import Target


@dataclass
class DiscoveryStats:
    total: int
    alive: int
    dead: int
    fallback_all: int


def discover_targets(
    targets: list[Target],
    methods: list[str],
    timeout: float = 1.0,
    tcp_port: int = 443,
    concurrency: int = 200,
    fallback_all: bool = True,
) -> tuple[list[Target], dict[str, int]]:
    return asyncio.run(
        discover_targets_async(
            targets,
            methods,
            timeout=timeout,
            tcp_port=tcp_port,
            concurrency=concurrency,
            fallback_all=fallback_all,
        )
    )


async def discover_targets_async(
    targets: list[Target],
    methods: list[str],
    timeout: float = 1.0,
    tcp_port: int = 443,
    concurrency: int = 200,
    fallback_all: bool = True,
) -> tuple[list[Target], dict[str, int]]:
    methods = [m for m in methods if m]
    if not methods or methods == ["none"]:
        return targets, {"total": len(targets), "alive": len(targets), "dead": 0, "fallback_all": 0}

    sem = asyncio.Semaphore(concurrency)
    alive_targets: list[Target] = []

    async def check_target(target: Target) -> bool:
        async with sem:
            if "ping" in methods:
                if await _ping(target.address, timeout):
                    return True
            if "tcp" in methods:
                if await _tcp_probe(target.address, tcp_port, timeout):
                    return True
            return False

    tasks = [asyncio.create_task(check_target(t)) for t in targets]
    alive_flags = await asyncio.gather(*tasks)

    for target, alive in zip(targets, alive_flags):
        if alive:
            alive_targets.append(target)

    if not alive_targets and fallback_all:
        return targets, {
            "total": len(targets),
            "alive": 0,
            "dead": len(targets),
            "fallback_all": 1,
        }

    return alive_targets, {
        "total": len(targets),
        "alive": len(alive_targets),
        "dead": len(targets) - len(alive_targets),
        "fallback_all": 0,
    }


async def _ping(host: str, timeout: float) -> bool:
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(max(1, timeout))), host]

    proc = await asyncio.to_thread(
        subprocess.run,
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return proc.returncode == 0


async def _tcp_probe(host: str, port: int, timeout: float) -> bool:
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False
