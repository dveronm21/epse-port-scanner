from __future__ import annotations

from dataclasses import dataclass
import asyncio
import ipaddress
import random
import socket
import time
from typing import Iterable

from .ports import service_for_port
from .targets import Target


@dataclass
class ScanConfig:
    timeout: float = 1.0
    concurrency: int = 200
    rate: float = 0.0
    batch_delay: float = 0.0
    tcp_mode: str = "connect"
    udp: bool = False
    udp_timeout: float = 1.0
    udp_retries: int = 0
    banner: bool = False
    banner_bytes: int = 128
    banner_timeout: float = 0.5
    service_detection: bool = True
    shuffle: bool = False
    batch_size: int = 2000
    retries: int = 0
    retry_delay: float = 0.0


@dataclass
class PortResult:
    port: int
    status: str
    protocol: str
    service: str | None
    banner: str | None
    response_time_ms: float | None
    error: str | None


@dataclass
class HostResult:
    host: str
    address: str
    ports: list[PortResult]


@dataclass
class ScanResult:
    started_at: str
    duration_s: float
    targets: list[HostResult]
    summary: dict[str, int]
    discovery: dict[str, int] | None = None


class RateLimiter:
    def __init__(self, rate: float) -> None:
        self.rate = rate
        self._lock = asyncio.Lock()
        self._next_time = 0.0

    async def acquire(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.perf_counter()
            if now < self._next_time:
                await asyncio.sleep(self._next_time - now)
                now = time.perf_counter()
            self._next_time = now + (1.0 / self.rate)


async def scan_async(
    targets: list[Target],
    ports: list[int],
    config: ScanConfig,
) -> ScanResult:
    start_time = time.perf_counter()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")

    targets_list = list(targets)
    ports_list = list(ports)

    if config.shuffle:
        random.shuffle(targets_list)
        random.shuffle(ports_list)

    sem = asyncio.Semaphore(config.concurrency)
    limiter = RateLimiter(config.rate)

    results_map: dict[tuple[str, str], list[PortResult]] = {}
    for t in targets_list:
        results_map.setdefault((t.host, t.address), [])

    total_per_target = len(ports_list) * (2 if config.udp else 1)
    summary = {
        "total": len(targets_list) * total_per_target,
        "open": 0,
        "closed": 0,
        "filtered": 0,
        "error": 0,
    }

    async def run_batch(batch: list[tuple[Target, int, str]]) -> None:
        tasks = [
            asyncio.create_task(_scan_one(t, p, proto, config, sem, limiter))
            for t, p, proto in batch
        ]
        for coro in asyncio.as_completed(tasks):
            target, result = await coro
            results_map[(target.host, target.address)].append(result)
            if result.status in summary:
                summary[result.status] += 1
            else:
                summary["error"] += 1

    batch: list[tuple[Target, int, str]] = []
    for t in targets_list:
        for p in ports_list:
            batch.append((t, p, "tcp"))
            if config.udp:
                batch.append((t, p, "udp"))
            if len(batch) >= config.batch_size:
                await run_batch(batch)
                batch = []
                if config.batch_delay > 0:
                    await asyncio.sleep(config.batch_delay)

    if batch:
        await run_batch(batch)

    duration_s = time.perf_counter() - start_time
    target_results = [
        HostResult(host=k[0], address=k[1], ports=v)
        for k, v in results_map.items()
    ]

    return ScanResult(
        started_at=started_at,
        duration_s=duration_s,
        targets=target_results,
        summary=summary,
    )


def scan(targets: list[Target], ports: list[int], config: ScanConfig) -> ScanResult:
    return asyncio.run(scan_async(targets, ports, config))


def scan_phased(
    targets: list[Target],
    ports: list[int],
    config: ScanConfig,
    phase_ports: list[int],
) -> ScanResult:
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    start_time = time.perf_counter()

    phase_set = set(phase_ports)
    phase_one = [p for p in ports if p in phase_set]
    phase_two = [p for p in ports if p not in phase_set]

    results: list[ScanResult] = []
    if phase_one:
        results.append(scan(targets, phase_one, config))
    if phase_two:
        results.append(scan(targets, phase_two, config))

    duration_s = time.perf_counter() - start_time
    return _merge_results(results, started_at, duration_s)


def _merge_results(
    results: list[ScanResult], started_at: str, duration_s: float
) -> ScanResult:
    merged: dict[tuple[str, str], dict[tuple[int, str], PortResult]] = {}
    for result in results:
        for host in result.targets:
            key = (host.host, host.address)
            host_map = merged.setdefault(key, {})
            for port in host.ports:
                port_key = (port.port, port.protocol)
                if port_key not in host_map:
                    host_map[port_key] = port

    targets: list[HostResult] = []
    summary = {"total": 0, "open": 0, "closed": 0, "filtered": 0, "error": 0}
    for (host, addr), ports_map in merged.items():
        ports = list(ports_map.values())
        targets.append(HostResult(host=host, address=addr, ports=ports))
        for port in ports:
            summary["total"] += 1
            if port.status in summary:
                summary[port.status] += 1
            else:
                summary["error"] += 1

    return ScanResult(
        started_at=started_at,
        duration_s=duration_s,
        targets=targets,
        summary=summary,
    )


async def _scan_one(
    target: Target,
    port: int,
    protocol: str,
    config: ScanConfig,
    sem: asyncio.Semaphore,
    limiter: RateLimiter,
) -> tuple[Target, PortResult]:
    if protocol == "udp":
        return await _scan_one_udp(target, port, config, sem, limiter)
    return await _scan_one_tcp(target, port, config, sem, limiter)


async def _scan_one_tcp(
    target: Target,
    port: int,
    config: ScanConfig,
    sem: asyncio.Semaphore,
    limiter: RateLimiter,
) -> tuple[Target, PortResult]:
    if config.tcp_mode == "syn":
        return await _scan_one_syn(target, port, config, sem, limiter)
    async with sem:
        await limiter.acquire()
        last_error: str | None = None
        attempts = max(1, config.retries + 1)
        for attempt in range(attempts):
            start = time.perf_counter()
            try:
                conn = asyncio.open_connection(target.address, port)
                reader, writer = await asyncio.wait_for(conn, timeout=config.timeout)
                banner = None
                if config.banner:
                    banner = await _read_banner(reader, config)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                rtt_ms = (time.perf_counter() - start) * 1000.0
                service = service_for_port(port) if config.service_detection else None
                result = PortResult(
                    port=port,
                    status="open",
                    protocol="tcp",
                    service=service,
                    banner=banner,
                    response_time_ms=round(rtt_ms, 2),
                    error=None,
                )
                return target, result
            except asyncio.TimeoutError:
                last_error = "timeout"
            except ConnectionRefusedError:
                result = PortResult(
                    port=port,
                    status="closed",
                    protocol="tcp",
                    service=None,
                    banner=None,
                    response_time_ms=None,
                    error=None,
                )
                return target, result
            except OSError as exc:
                last_error = str(exc)

            if attempt < attempts - 1 and config.retry_delay > 0:
                await asyncio.sleep(config.retry_delay)

        if last_error == "timeout":
            status = "filtered"
        else:
            status = "error"
        result = PortResult(
            port=port,
            status=status,
            protocol="tcp",
            service=None,
            banner=None,
            response_time_ms=None,
            error=last_error,
        )
        return target, result


async def _scan_one_udp(
    target: Target,
    port: int,
    config: ScanConfig,
    sem: asyncio.Semaphore,
    limiter: RateLimiter,
) -> tuple[Target, PortResult]:
    async with sem:
        await limiter.acquire()
        loop = asyncio.get_running_loop()
        last_error: str | None = None
        attempts = max(1, config.udp_retries + 1)
        addr_family = socket.AF_INET6 if _is_ipv6(target.address) else socket.AF_INET
        for attempt in range(attempts):
            start = time.perf_counter()
            sock = socket.socket(addr_family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                sock.connect((target.address, port))
                payload = _udp_payload_for_port(port)
                await loop.sock_sendall(sock, payload)
                try:
                    data = await asyncio.wait_for(
                        loop.sock_recv(sock, 512), timeout=config.udp_timeout
                    )
                except asyncio.TimeoutError:
                    last_error = "udp-no-response"
                else:
                    rtt_ms = (time.perf_counter() - start) * 1000.0
                    banner = _format_udp_banner(data)
                    service = service_for_port(port) if config.service_detection else None
                    result = PortResult(
                        port=port,
                        status="open",
                        protocol="udp",
                        service=service,
                        banner=banner,
                        response_time_ms=round(rtt_ms, 2),
                        error=None,
                    )
                    return target, result
            except ConnectionRefusedError:
                result = PortResult(
                    port=port,
                    status="closed",
                    protocol="udp",
                    service=None,
                    banner=None,
                    response_time_ms=None,
                    error=None,
                )
                return target, result
            except OSError as exc:
                last_error = str(exc)
            finally:
                sock.close()

            if attempt < attempts - 1 and config.retry_delay > 0:
                await asyncio.sleep(config.retry_delay)

        result = PortResult(
            port=port,
            status="filtered",
            protocol="udp",
            service=None,
            banner=None,
            response_time_ms=None,
            error=last_error,
        )
        return target, result


async def _scan_one_syn(
    target: Target,
    port: int,
    config: ScanConfig,
    sem: asyncio.Semaphore,
    limiter: RateLimiter,
) -> tuple[Target, PortResult]:
    async with sem:
        await limiter.acquire()
        start = time.perf_counter()
        status, error = await asyncio.to_thread(
            _syn_probe, target.address, port, config.timeout
        )
        if status == "open":
            rtt_ms = (time.perf_counter() - start) * 1000.0
            service = service_for_port(port) if config.service_detection else None
            return (
                target,
                PortResult(
                    port=port,
                    status="open",
                    protocol="tcp",
                    service=service,
                    banner=None,
                    response_time_ms=round(rtt_ms, 2),
                    error=None,
                ),
            )
        if status == "closed":
            return (
                target,
                PortResult(
                    port=port,
                    status="closed",
                    protocol="tcp",
                    service=None,
                    banner=None,
                    response_time_ms=None,
                    error=None,
                ),
            )
        if status == "filtered":
            return (
                target,
                PortResult(
                    port=port,
                    status="filtered",
                    protocol="tcp",
                    service=None,
                    banner=None,
                    response_time_ms=None,
                    error=error or "timeout",
                ),
            )
        return (
            target,
            PortResult(
                port=port,
                status="error",
                protocol="tcp",
                service=None,
                banner=None,
                response_time_ms=None,
                error=error or "syn-scan-error",
            ),
        )


async def _read_banner(reader: asyncio.StreamReader, config: ScanConfig) -> str | None:
    try:
        data = await asyncio.wait_for(reader.read(config.banner_bytes), timeout=config.banner_timeout)
    except asyncio.TimeoutError:
        return None
    if not data:
        return None
    text = data.decode("utf-8", errors="replace")
    text = text.replace("\r", "\\r").replace("\n", "\\n").strip()
    return text or None


def _udp_payload_for_port(port: int) -> bytes:
    if port == 53:
        return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    if port == 123:
        return b"\x1b" + b"\x00" * 47
    return b""


def _format_udp_banner(data: bytes) -> str | None:
    if not data:
        return None
    snippet = data[:32]
    return snippet.hex()


def _syn_probe(address: str, port: int, timeout: float) -> tuple[str, str | None]:
    try:
        from scapy.all import IP, TCP, sr1, send, conf  # type: ignore
    except Exception as exc:  # pragma: no cover - optional dependency
        return "error", f"syn scan requires scapy: {exc}"

    conf.verb = 0
    ip = IP(dst=address)
    sport = random.randint(32768, 60999)
    syn = TCP(dport=port, sport=sport, flags="S", seq=random.randint(0, 0xFFFF_FFFF))
    try:
        ans = sr1(ip / syn, timeout=timeout, retry=0)
    except Exception as exc:
        return "error", str(exc)
    if ans is None:
        return "filtered", "timeout"
    if ans.haslayer(TCP):
        flags = int(ans[TCP].flags)
        if flags & 0x12:
            rst = TCP(dport=port, sport=sport, flags="R", seq=ans.ack)
            try:
                send(ip / rst, verbose=0)
            except Exception:
                pass
            return "open", None
        if flags & 0x14:
            return "closed", None
    return "error", "unexpected response"


def _is_ipv6(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 6
    except ValueError:
        return False
