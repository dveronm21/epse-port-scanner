from __future__ import annotations

import argparse
import sys

from .firewall import add_rule, delete_rule, is_windows
from .discovery import discover_targets
from .output import render_console, write_csv, write_json
from .ports import parse_ports
from .scanner import ScanConfig, scan, scan_phased
from .targets import expand_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pscan",
        description="EPSE Port Scanner - authorized use only",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan targets")
    scan_parser.add_argument(
        "targets",
        nargs="+",
        help="Targets: IP/host, CIDR, range 192.168.1.10-20, comma list, or @file",
    )
    scan_parser.add_argument(
        "--ports",
        default="top100",
        help="Ports: 22,80,443 or 1-1024 or top100 or @file (default: top100)",
    )
    scan_parser.add_argument("--timeout", type=float, default=1.0, help="Timeout seconds")
    scan_parser.add_argument(
        "--concurrency", type=int, default=200, help="Max concurrent connections"
    )
    scan_parser.add_argument(
        "--rate", type=float, default=0.0, help="Global rate limit (connections/sec)"
    )
    scan_parser.add_argument(
        "--tcp-mode",
        choices=["connect", "syn"],
        default="connect",
        help="TCP scan mode (connect or syn)",
    )
    scan_parser.add_argument(
        "--udp",
        action="store_true",
        help="Enable UDP scan for selected ports",
    )
    scan_parser.add_argument(
        "--udp-timeout", type=float, default=1.0, help="UDP timeout seconds"
    )
    scan_parser.add_argument(
        "--udp-retries", type=int, default=0, help="UDP retries on timeout"
    )
    scan_parser.add_argument(
        "--phased",
        action="store_true",
        help="Run phased scan (phase ports first, then rest)",
    )
    scan_parser.add_argument(
        "--phase-ports",
        default="top100",
        help="Ports for first phase when --phased is enabled",
    )
    scan_parser.add_argument(
        "--discover",
        default="none",
        help="Host discovery: none, ping, tcp, ping,tcp",
    )
    scan_parser.add_argument(
        "--discover-timeout",
        type=float,
        default=1.0,
        help="Discovery timeout seconds",
    )
    scan_parser.add_argument(
        "--discover-port",
        type=int,
        default=443,
        help="TCP port for discovery probe",
    )
    scan_parser.add_argument(
        "--discover-strict",
        action="store_true",
        help="Do not fall back to all targets if discovery finds none",
    )
    scan_parser.add_argument(
        "--batch-delay",
        type=float,
        default=0.0,
        help="Delay between batches in seconds",
    )
    scan_parser.add_argument(
        "--retries", type=int, default=0, help="Retries on timeout/error (default: 0)"
    )
    scan_parser.add_argument(
        "--retry-delay",
        type=float,
        default=0.0,
        help="Delay between retries in seconds",
    )
    scan_parser.add_argument(
        "--batch-size", type=int, default=2000, help="Batch size for scheduling tasks"
    )
    scan_parser.add_argument("--banner", action="store_true", help="Grab banners")
    scan_parser.add_argument(
        "--banner-bytes", type=int, default=128, help="Banner max bytes"
    )
    scan_parser.add_argument(
        "--banner-timeout", type=float, default=0.5, help="Banner read timeout"
    )
    scan_parser.add_argument(
        "--no-service",
        action="store_true",
        help="Disable simple service naming",
    )
    scan_parser.add_argument(
        "--shuffle",
        action="store_true",
        help="Shuffle target/port order to spread load",
    )
    scan_parser.add_argument(
        "--max-hosts",
        type=int,
        default=4096,
        help="Max CIDR expansion size",
    )
    scan_parser.add_argument(
        "--ipv4-only",
        action="store_true",
        help="Resolve/scan IPv4 only",
    )
    scan_parser.add_argument(
        "--profile",
        choices=["industrial", "default"],
        default="industrial",
        help="Tuning profile (default: industrial)",
    )
    scan_parser.add_argument(
        "--format",
        choices=["console", "json", "csv"],
        default="console",
        help="Output format",
    )
    scan_parser.add_argument("--output", help="Output file (json/csv or console text)")
    scan_parser.add_argument(
        "--show-closed", action="store_true", help="Include closed ports in output"
    )
    scan_parser.add_argument(
        "--show-filtered", action="store_true", help="Include filtered ports in output"
    )

    open_parser = subparsers.add_parser("open", help="Open local firewall ports")
    open_parser.add_argument("--ports", required=True, help="Port list or range")
    open_parser.add_argument(
        "--protocol", choices=["TCP", "UDP"], default="TCP", help="Protocol"
    )
    open_parser.add_argument(
        "--direction", choices=["in", "out"], default="in", help="Direction"
    )
    open_parser.add_argument(
        "--profile",
        choices=["any", "domain", "private", "public"],
        default="any",
        help="Firewall profile",
    )
    open_parser.add_argument(
        "--name",
        default=None,
        help="Base rule name (per-port suffix is always added)",
    )
    open_parser.add_argument("--dry-run", action="store_true", help="Show command only")

    close_parser = subparsers.add_parser("close", help="Delete firewall rule")
    close_parser.add_argument("--name", required=True, help="Rule name")
    close_parser.add_argument("--ports", help="Optional ports to narrow deletion")
    close_parser.add_argument("--protocol", choices=["TCP", "UDP"], help="Protocol")
    close_parser.add_argument("--dry-run", action="store_true", help="Show command only")

    return parser


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        _apply_profile_defaults(args, argv)
        return _run_scan(args)
    if args.command == "open":
        return _run_open(args)
    if args.command == "close":
        return _run_close(args)

    parser.print_help()
    return 2


def _run_scan(args: argparse.Namespace) -> int:
    try:
        ip_version = "ipv4" if args.ipv4_only else "any"
        targets = expand_targets(args.targets, max_hosts=args.max_hosts, ip_version=ip_version)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2

    if args.tcp_mode == "syn":
        try:
            import scapy.all  # type: ignore
        except Exception as exc:
            print(f"Error: --tcp-mode syn requires scapy (and Npcap on Windows): {exc}")
            return 2

    config = ScanConfig(
        timeout=args.timeout,
        concurrency=args.concurrency,
        rate=args.rate,
        batch_delay=args.batch_delay,
        tcp_mode=args.tcp_mode,
        udp=args.udp,
        udp_timeout=args.udp_timeout,
        udp_retries=args.udp_retries,
        banner=args.banner,
        banner_bytes=args.banner_bytes,
        banner_timeout=args.banner_timeout,
        service_detection=not args.no_service,
        shuffle=args.shuffle,
        batch_size=args.batch_size,
        retries=args.retries,
        retry_delay=args.retry_delay,
    )
    discovery_stats = None
    discover_methods = [m.strip() for m in args.discover.split(",") if m.strip()]
    if discover_methods and discover_methods != ["none"]:
        targets, discovery_stats = discover_targets(
            targets,
            discover_methods,
            timeout=args.discover_timeout,
            tcp_port=args.discover_port,
            concurrency=min(args.concurrency, 200),
            fallback_all=not args.discover_strict,
        )

    if args.phased:
        phase_ports = parse_ports(args.phase_ports)
        result = scan_phased(targets, ports, config, phase_ports)
    else:
        result = scan(targets, ports, config)

    if discovery_stats is not None:
        result.discovery = discovery_stats

    if args.format == "json":
        if not args.output:
            print("Error: --output is required for json format")
            return 2
        write_json(args.output, result)
        print(f"Wrote JSON to {args.output}")
        return 0

    if args.format == "csv":
        if not args.output:
            print("Error: --output is required for csv format")
            return 2
        write_csv(
            args.output,
            result,
            include_closed=args.show_closed,
            include_filtered=args.show_filtered,
        )
        print(f"Wrote CSV to {args.output}")
        return 0

    output_text = render_console(
        result,
        show_closed=args.show_closed,
        show_filtered=args.show_filtered,
    )
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_text + "\n")
        print(f"Wrote output to {args.output}")
        return 0

    print(output_text)
    return 0


def _run_open(args: argparse.Namespace) -> int:
    if not is_windows():
        print("Error: firewall open is only supported on Windows")
        return 2

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2

    ok = True
    base_name = args.name or "EPSE PortScan"
    for port in ports:
        name = f"{base_name} {port}/{args.protocol.lower()}"
        result = add_rule(
            name=name,
            port=port,
            protocol=args.protocol,
            direction=args.direction,
            action="allow",
            profile=args.profile,
            dry_run=args.dry_run,
        )
        cmd_text = " ".join(result.command)
        if args.dry_run:
            print(cmd_text)
            continue
        if result.ok:
            print(f"OK: {cmd_text}")
            if result.stdout:
                print(result.stdout)
        else:
            ok = False
            print(f"FAILED: {cmd_text}")
            if result.stderr:
                print(result.stderr)

    return 0 if ok else 1


def _run_close(args: argparse.Namespace) -> int:
    if not is_windows():
        print("Error: firewall close is only supported on Windows")
        return 2

    ports = None
    if args.ports:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            print(f"Error: {exc}")
            return 2

    ok = True
    if ports:
        for port in ports:
            result = delete_rule(
                name=args.name,
                port=port,
                protocol=args.protocol,
                dry_run=args.dry_run,
            )
            cmd_text = " ".join(result.command)
            if args.dry_run:
                print(cmd_text)
                continue
            if result.ok:
                print(f"OK: {cmd_text}")
                if result.stdout:
                    print(result.stdout)
            else:
                ok = False
                print(f"FAILED: {cmd_text}")
                if result.stderr:
                    print(result.stderr)
    else:
        result = delete_rule(
            name=args.name,
            port=None,
            protocol=args.protocol,
            dry_run=args.dry_run,
        )
        cmd_text = " ".join(result.command)
        if args.dry_run:
            print(cmd_text)
            return 0
        if result.ok:
            print(f"OK: {cmd_text}")
            if result.stdout:
                print(result.stdout)
            return 0
        print(f"FAILED: {cmd_text}")
        if result.stderr:
            print(result.stderr)
        return 1

    return 0 if ok else 1


def _apply_profile_defaults(args: argparse.Namespace, argv: list[str]) -> None:
    if args.profile != "industrial":
        return

    if not _arg_in_argv(argv, "--timeout"):
        args.timeout = 3.0
    if not _arg_in_argv(argv, "--ports"):
        args.ports = "ics"
    if not _arg_in_argv(argv, "--concurrency"):
        args.concurrency = 50
    if not _arg_in_argv(argv, "--rate"):
        args.rate = 20.0
    if not _arg_in_argv(argv, "--batch-size"):
        args.batch_size = 1000
    if not _arg_in_argv(argv, "--batch-delay"):
        args.batch_delay = 0.1
    if not _arg_in_argv(argv, "--retries"):
        args.retries = 2
    if not _arg_in_argv(argv, "--retry-delay"):
        args.retry_delay = 0.3
    if not _arg_in_argv(argv, "--shuffle"):
        args.shuffle = True
    if not _arg_in_argv(argv, "--ipv4-only"):
        args.ipv4_only = True
    if not _arg_in_argv(argv, "--discover"):
        args.discover = "ping,tcp"
    if not _arg_in_argv(argv, "--discover-timeout"):
        args.discover_timeout = 1.0
    if not _arg_in_argv(argv, "--discover-port"):
        args.discover_port = 443
    if not _arg_in_argv(argv, "--udp"):
        args.udp = True
    if not _arg_in_argv(argv, "--udp-timeout"):
        args.udp_timeout = 1.0
    if not _arg_in_argv(argv, "--udp-retries"):
        args.udp_retries = 1


def _arg_in_argv(argv: list[str], name: str) -> bool:
    for item in argv:
        if item == name or item.startswith(name + "="):
            return True
    return False


if __name__ == "__main__":
    raise SystemExit(main())
