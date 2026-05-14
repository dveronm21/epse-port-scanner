from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable

from .scanner import ScanResult, HostResult, PortResult


def render_console(result: ScanResult, show_closed: bool = False, show_filtered: bool = False) -> str:
    lines: list[str] = []
    lines.append(f"Started: {result.started_at}")
    lines.append(f"Duration: {result.duration_s:.2f}s")
    lines.append(
        "Summary: total={total} open={open} closed={closed} filtered={filtered} error={error}".format(
            **result.summary
        )
    )
    if result.discovery:
        lines.append(
            "Discovery: total={total} alive={alive} dead={dead} fallback_all={fallback_all}".format(
                **result.discovery
            )
        )
    lines.append("")

    for host_result in result.targets:
        lines.append(f"Target: {host_result.host} ({host_result.address})")
        open_ports = [p for p in host_result.ports if p.status == "open"]
        closed_ports = [p for p in host_result.ports if p.status == "closed"]
        filtered_ports = [p for p in host_result.ports if p.status == "filtered"]
        error_ports = [p for p in host_result.ports if p.status == "error"]

        if open_ports:
            lines.append("Open ports:")
            for p in sorted(open_ports, key=lambda x: (x.port, x.protocol)):
                svc = p.service or "-"
                rtt = f"{p.response_time_ms} ms" if p.response_time_ms is not None else "-"
                banner = f" banner={p.banner}" if p.banner else ""
                lines.append(f"{p.port}/{p.protocol}  {svc}  {rtt}{banner}")
        else:
            lines.append("Open ports: none")

        if show_closed and closed_ports:
            lines.append("Closed ports:")
            lines.append(
                ", ".join(
                    f"{p.port}/{p.protocol}" for p in sorted(closed_ports, key=lambda x: (x.port, x.protocol))
                )
            )

        if show_filtered and filtered_ports:
            lines.append("Filtered ports:")
            lines.append(
                ", ".join(
                    f"{p.port}/{p.protocol}" for p in sorted(filtered_ports, key=lambda x: (x.port, x.protocol))
                )
            )

        if error_ports:
            lines.append("Errors:")
            for p in sorted(error_ports, key=lambda x: (x.port, x.protocol)):
                lines.append(f"{p.port}/{p.protocol}  {p.error}")

        lines.append("")

    return "\n".join(lines).rstrip()


def write_json(path: str, result: ScanResult) -> None:
    data = scan_result_to_dict(result)
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_csv(
    path: str,
    result: ScanResult,
    include_closed: bool = False,
    include_filtered: bool = False,
) -> None:
    rows = []
    for host in result.targets:
        for port in host.ports:
            if port.status == "closed" and not include_closed:
                continue
            if port.status == "filtered" and not include_filtered:
                continue
            rows.append(
                {
                    "host": host.host,
                    "address": host.address,
                    "port": port.port,
                    "protocol": port.protocol,
                    "status": port.status,
                    "service": port.service or "",
                    "response_time_ms": port.response_time_ms or "",
                    "banner": port.banner or "",
                    "error": port.error or "",
                }
            )

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "host",
                "address",
                "port",
                "protocol",
                "status",
                "service",
                "response_time_ms",
                "banner",
                "error",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)


def scan_result_to_dict(result: ScanResult) -> dict:
    return {
        "started_at": result.started_at,
        "duration_s": round(result.duration_s, 3),
        "summary": dict(result.summary),
        "discovery": dict(result.discovery) if result.discovery else None,
        "targets": [host_result_to_dict(h) for h in result.targets],
    }


def host_result_to_dict(host: HostResult) -> dict:
    return {
        "host": host.host,
        "address": host.address,
        "ports": [port_result_to_dict(p) for p in host.ports],
    }


def port_result_to_dict(port: PortResult) -> dict:
    return {
        "port": port.port,
        "status": port.status,
        "protocol": port.protocol,
        "service": port.service,
        "banner": port.banner,
        "response_time_ms": port.response_time_ms,
        "error": port.error,
    }
