from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from portscan_epse.discovery import discover_targets
from portscan_epse.firewall import add_rule, delete_rule, is_windows
from portscan_epse.output import render_console, write_csv, write_json
from portscan_epse.ports import parse_ports
from portscan_epse.scanner import ScanConfig, scan, scan_phased
from portscan_epse.targets import expand_targets


class PortScannerGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("EPSE Port Scanner")
        self.root.geometry("1050x750")

        self.queue: queue.Queue[tuple] = queue.Queue()
        self.scan_thread: threading.Thread | None = None
        self.last_result = None

        self._build_ui()
        self.root.after(150, self._poll_queue)

    def _build_ui(self) -> None:
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True)

        self.scan_tab = ttk.Frame(notebook)
        self.fw_tab = ttk.Frame(notebook)
        notebook.add(self.scan_tab, text="Scan")
        notebook.add(self.fw_tab, text="Firewall")

        self._build_scan_tab()
        self._build_firewall_tab()

    def _build_scan_tab(self) -> None:
        main = ttk.Frame(self.scan_tab, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        disclaimer = ttk.Label(
            main,
            text="EPSE. Energía Provincial Sociedad del Estado.",
            foreground="#7a2e2e",
        )
        disclaimer.pack(anchor=tk.W, pady=(0, 8))

        targets_frame = ttk.LabelFrame(main, text="Targets", padding=8)
        targets_frame.pack(fill=tk.X)

        self.targets_text = tk.Text(targets_frame, height=4, wrap=tk.WORD)
        self.targets_text.insert("1.0", "127.0.0.1")
        self.targets_text.pack(fill=tk.X)

        options_frame = ttk.LabelFrame(main, text="Scan Options", padding=8)
        options_frame.pack(fill=tk.X, pady=8)

        self.profile_var = tk.StringVar(value="industrial")
        self.ports_var = tk.StringVar(value="ics")
        self.timeout_var = tk.StringVar(value="3.0")
        self.concurrency_var = tk.StringVar(value="50")
        self.rate_var = tk.StringVar(value="20")
        self.batch_var = tk.StringVar(value="1000")
        self.batch_delay_var = tk.StringVar(value="0.1")
        self.max_hosts_var = tk.StringVar(value="4096")
        self.retries_var = tk.StringVar(value="2")
        self.retry_delay_var = tk.StringVar(value="0.3")
        self.tcp_mode_var = tk.StringVar(value="connect")
        self.udp_var = tk.BooleanVar(value=True)
        self.udp_timeout_var = tk.StringVar(value="1.0")
        self.udp_retries_var = tk.StringVar(value="1")
        self.discover_var = tk.StringVar(value="ping,tcp")
        self.discover_timeout_var = tk.StringVar(value="1.0")
        self.discover_port_var = tk.StringVar(value="443")
        self.discover_strict_var = tk.BooleanVar(value=False)
        self.phased_var = tk.BooleanVar(value=False)
        self.phase_ports_var = tk.StringVar(value="top100")

        self.banner_var = tk.BooleanVar(value=False)
        self.banner_bytes_var = tk.StringVar(value="128")
        self.banner_timeout_var = tk.StringVar(value="0.5")
        self.service_var = tk.BooleanVar(value=True)
        self.shuffle_var = tk.BooleanVar(value=True)
        self.ipv4_only_var = tk.BooleanVar(value=True)

        row = 0
        ttk.Label(options_frame, text="Profile").grid(row=row, column=0, sticky=tk.W)
        ttk.OptionMenu(
            options_frame, self.profile_var, "industrial", "industrial", "default"
        ).grid(row=row, column=1, sticky=tk.W, padx=6)
        ttk.Button(options_frame, text="Apply", command=self._apply_profile).grid(
            row=row, column=2, sticky=tk.W
        )

        row += 1
        ttk.Label(options_frame, text="Ports").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.ports_var, width=32).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(options_frame, text="Timeout (s)").grid(row=row, column=2, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.timeout_var, width=10).grid(
            row=row, column=3, sticky=tk.W, padx=6
        )

        row += 1
        ttk.Label(options_frame, text="Concurrency").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.concurrency_var, width=10).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(options_frame, text="Rate (conn/s)").grid(row=row, column=2, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.rate_var, width=10).grid(
            row=row, column=3, sticky=tk.W, padx=6
        )

        row += 1
        ttk.Label(options_frame, text="Batch size").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.batch_var, width=10).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(options_frame, text="Batch delay (s)").grid(row=row, column=2, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.batch_delay_var, width=10).grid(
            row=row, column=3, sticky=tk.W, padx=6
        )

        row += 1
        ttk.Label(options_frame, text="Max CIDR hosts").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.max_hosts_var, width=10).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )

        row += 1
        ttk.Checkbutton(options_frame, text="Banner grab", variable=self.banner_var).grid(
            row=row, column=0, sticky=tk.W
        )
        ttk.Label(options_frame, text="Banner bytes").grid(row=row, column=1, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.banner_bytes_var, width=10).grid(
            row=row, column=2, sticky=tk.W, padx=6
        )
        ttk.Label(options_frame, text="Banner timeout").grid(row=row, column=3, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.banner_timeout_var, width=10).grid(
            row=row, column=4, sticky=tk.W, padx=6
        )

        row += 1
        ttk.Checkbutton(
            options_frame, text="Service detection", variable=self.service_var
        ).grid(row=row, column=0, sticky=tk.W)
        ttk.Checkbutton(options_frame, text="Shuffle", variable=self.shuffle_var).grid(
            row=row, column=1, sticky=tk.W
        )
        ttk.Checkbutton(options_frame, text="IPv4 only", variable=self.ipv4_only_var).grid(
            row=row, column=2, sticky=tk.W
        )

        row += 1
        ttk.Label(options_frame, text="Retries").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.retries_var, width=10).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(options_frame, text="Retry delay (s)").grid(row=row, column=2, sticky=tk.W)
        ttk.Entry(options_frame, textvariable=self.retry_delay_var, width=10).grid(
            row=row, column=3, sticky=tk.W, padx=6
        )

        advanced_frame = ttk.LabelFrame(main, text="Advanced", padding=8)
        advanced_frame.pack(fill=tk.X, pady=(0, 8))

        adv_row = 0
        ttk.Label(advanced_frame, text="Discovery").grid(row=adv_row, column=0, sticky=tk.W)
        ttk.OptionMenu(
            advanced_frame, self.discover_var, "ping,tcp", "none", "ping", "tcp", "ping,tcp"
        ).grid(row=adv_row, column=1, sticky=tk.W, padx=6)
        ttk.Label(advanced_frame, text="Disc timeout (s)").grid(row=adv_row, column=2, sticky=tk.W)
        ttk.Entry(advanced_frame, textvariable=self.discover_timeout_var, width=10).grid(
            row=adv_row, column=3, sticky=tk.W, padx=6
        )

        adv_row += 1
        ttk.Label(advanced_frame, text="Disc TCP port").grid(row=adv_row, column=0, sticky=tk.W)
        ttk.Entry(advanced_frame, textvariable=self.discover_port_var, width=10).grid(
            row=adv_row, column=1, sticky=tk.W, padx=6
        )
        ttk.Checkbutton(
            advanced_frame, text="Strict", variable=self.discover_strict_var
        ).grid(row=adv_row, column=2, sticky=tk.W)

        adv_row += 1
        ttk.Label(advanced_frame, text="TCP mode").grid(row=adv_row, column=0, sticky=tk.W)
        ttk.OptionMenu(
            advanced_frame, self.tcp_mode_var, "connect", "connect", "syn"
        ).grid(row=adv_row, column=1, sticky=tk.W, padx=6)
        ttk.Checkbutton(advanced_frame, text="UDP", variable=self.udp_var).grid(
            row=adv_row, column=2, sticky=tk.W
        )

        adv_row += 1
        ttk.Label(advanced_frame, text="UDP timeout (s)").grid(row=adv_row, column=0, sticky=tk.W)
        ttk.Entry(advanced_frame, textvariable=self.udp_timeout_var, width=10).grid(
            row=adv_row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(advanced_frame, text="UDP retries").grid(row=adv_row, column=2, sticky=tk.W)
        ttk.Entry(advanced_frame, textvariable=self.udp_retries_var, width=10).grid(
            row=adv_row, column=3, sticky=tk.W, padx=6
        )

        adv_row += 1
        ttk.Checkbutton(advanced_frame, text="Phased scan", variable=self.phased_var).grid(
            row=adv_row, column=0, sticky=tk.W
        )
        ttk.Label(advanced_frame, text="Phase ports").grid(row=adv_row, column=1, sticky=tk.W)
        ttk.Entry(advanced_frame, textvariable=self.phase_ports_var, width=20).grid(
            row=adv_row, column=2, sticky=tk.W, padx=6
        )

        output_frame = ttk.LabelFrame(main, text="Output", padding=8)
        output_frame.pack(fill=tk.X, pady=(0, 8))

        self.format_var = tk.StringVar(value="console")
        ttk.Label(output_frame, text="Format").grid(row=0, column=0, sticky=tk.W)
        ttk.OptionMenu(output_frame, self.format_var, "console", "console", "json", "csv").grid(
            row=0, column=1, sticky=tk.W
        )

        self.output_path_var = tk.StringVar(value="")
        ttk.Label(output_frame, text="File").grid(row=0, column=2, sticky=tk.W, padx=(10, 0))
        ttk.Entry(output_frame, textvariable=self.output_path_var, width=50).grid(
            row=0, column=3, sticky=tk.W, padx=6
        )
        ttk.Button(output_frame, text="Browse", command=self._select_output_file).grid(
            row=0, column=4, sticky=tk.W
        )

        self.show_closed_var = tk.BooleanVar(value=False)
        self.show_filtered_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(output_frame, text="Show closed", variable=self.show_closed_var).grid(
            row=1, column=0, sticky=tk.W, pady=(6, 0)
        )
        ttk.Checkbutton(output_frame, text="Show filtered", variable=self.show_filtered_var).grid(
            row=1, column=1, sticky=tk.W, pady=(6, 0)
        )

        actions_frame = ttk.Frame(main)
        actions_frame.pack(fill=tk.X, pady=(0, 6))

        self.scan_button = ttk.Button(actions_frame, text="Start Scan", command=self._start_scan)
        self.scan_button.pack(side=tk.LEFT)
        ttk.Button(actions_frame, text="Clear Output", command=self._clear_output).pack(
            side=tk.LEFT, padx=6
        )

        self.status_var = tk.StringVar(value="Idle")
        ttk.Label(actions_frame, textvariable=self.status_var).pack(side=tk.RIGHT)

        output_box = ttk.LabelFrame(main, text="Scan Log", padding=6)
        output_box.pack(fill=tk.BOTH, expand=True)

        self.output_text = tk.Text(output_box, height=18, wrap=tk.NONE)
        self.output_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll = ttk.Scrollbar(output_box, orient=tk.VERTICAL, command=self.output_text.yview)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.output_text.configure(yscrollcommand=yscroll.set)

    def _build_firewall_tab(self) -> None:
        main = ttk.Frame(self.fw_tab, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        note = ttk.Label(
            main,
            text="Firewall actions require administrator privileges on Windows.",
            foreground="#7a2e2e",
        )
        note.pack(anchor=tk.W, pady=(0, 8))

        fw_frame = ttk.LabelFrame(main, text="Open/Close Ports", padding=8)
        fw_frame.pack(fill=tk.X)

        self.fw_ports_var = tk.StringVar(value="8080")
        self.fw_protocol_var = tk.StringVar(value="TCP")
        self.fw_direction_var = tk.StringVar(value="in")
        self.fw_profile_var = tk.StringVar(value="any")
        self.fw_name_var = tk.StringVar(value="EPSE PortScan")
        self.fw_dry_run_var = tk.BooleanVar(value=False)

        row = 0
        ttk.Label(fw_frame, text="Ports").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(fw_frame, textvariable=self.fw_ports_var, width=20).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Label(fw_frame, text="Protocol").grid(row=row, column=2, sticky=tk.W)
        ttk.OptionMenu(fw_frame, self.fw_protocol_var, "TCP", "TCP", "UDP").grid(
            row=row, column=3, sticky=tk.W
        )

        row += 1
        ttk.Label(fw_frame, text="Direction").grid(row=row, column=0, sticky=tk.W)
        ttk.OptionMenu(fw_frame, self.fw_direction_var, "in", "in", "out").grid(
            row=row, column=1, sticky=tk.W
        )
        ttk.Label(fw_frame, text="Profile").grid(row=row, column=2, sticky=tk.W)
        ttk.OptionMenu(fw_frame, self.fw_profile_var, "any", "any", "domain", "private", "public").grid(
            row=row, column=3, sticky=tk.W
        )

        row += 1
        ttk.Label(fw_frame, text="Rule base name").grid(row=row, column=0, sticky=tk.W)
        ttk.Entry(fw_frame, textvariable=self.fw_name_var, width=30).grid(
            row=row, column=1, sticky=tk.W, padx=6
        )
        ttk.Checkbutton(fw_frame, text="Dry run", variable=self.fw_dry_run_var).grid(
            row=row, column=2, sticky=tk.W
        )

        actions = ttk.Frame(main)
        actions.pack(fill=tk.X, pady=8)
        ttk.Button(actions, text="Open", command=self._open_ports).pack(side=tk.LEFT)
        ttk.Button(actions, text="Close", command=self._close_ports).pack(side=tk.LEFT, padx=6)

        log_box = ttk.LabelFrame(main, text="Firewall Log", padding=6)
        log_box.pack(fill=tk.BOTH, expand=True)

        self.fw_output_text = tk.Text(log_box, height=16, wrap=tk.NONE)
        self.fw_output_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll = ttk.Scrollbar(log_box, orient=tk.VERTICAL, command=self.fw_output_text.yview)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.fw_output_text.configure(yscrollcommand=yscroll.set)

    def _apply_profile(self) -> None:
        profile = self.profile_var.get()
        if profile == "industrial":
            self.ports_var.set("ics")
            self.timeout_var.set("3.0")
            self.concurrency_var.set("50")
            self.rate_var.set("20")
            self.batch_var.set("1000")
            self.batch_delay_var.set("0.1")
            self.max_hosts_var.set("4096")
            self.retries_var.set("2")
            self.retry_delay_var.set("0.3")
            self.tcp_mode_var.set("connect")
            self.udp_var.set(True)
            self.udp_timeout_var.set("1.0")
            self.udp_retries_var.set("1")
            self.discover_var.set("ping,tcp")
            self.discover_timeout_var.set("1.0")
            self.discover_port_var.set("443")
            self.discover_strict_var.set(False)
            self.phased_var.set(False)
            self.phase_ports_var.set("top100")
            self.banner_var.set(False)
            self.banner_bytes_var.set("128")
            self.banner_timeout_var.set("0.5")
            self.service_var.set(True)
            self.shuffle_var.set(True)
            self.ipv4_only_var.set(True)
            return

        self.ports_var.set("top100")
        self.timeout_var.set("1.0")
        self.concurrency_var.set("200")
        self.rate_var.set("0")
        self.batch_var.set("2000")
        self.batch_delay_var.set("0.0")
        self.max_hosts_var.set("4096")
        self.retries_var.set("0")
        self.retry_delay_var.set("0.0")
        self.tcp_mode_var.set("connect")
        self.udp_var.set(False)
        self.udp_timeout_var.set("1.0")
        self.udp_retries_var.set("0")
        self.discover_var.set("none")
        self.discover_timeout_var.set("1.0")
        self.discover_port_var.set("443")
        self.discover_strict_var.set(False)
        self.phased_var.set(False)
        self.phase_ports_var.set("top100")
        self.banner_var.set(False)
        self.banner_bytes_var.set("128")
        self.banner_timeout_var.set("0.5")
        self.service_var.set(True)
        self.shuffle_var.set(False)
        self.ipv4_only_var.set(False)

    def _select_output_file(self) -> None:
        fmt = self.format_var.get().lower()
        if fmt == "json":
            filetypes = [("JSON", "*.json"), ("All files", "*.*")]
            default_ext = ".json"
        elif fmt == "csv":
            filetypes = [("CSV", "*.csv"), ("All files", "*.*")]
            default_ext = ".csv"
        else:
            filetypes = [("Text", "*.txt"), ("All files", "*.*")]
            default_ext = ".txt"

        path = filedialog.asksaveasfilename(defaultextension=default_ext, filetypes=filetypes)
        if path:
            self.output_path_var.set(path)

    def _clear_output(self) -> None:
        self.output_text.delete("1.0", tk.END)

    def _append_output(self, text: str) -> None:
        self.output_text.insert(tk.END, text + "\n")
        self.output_text.see(tk.END)

    def _append_fw_output(self, text: str) -> None:
        self.fw_output_text.insert(tk.END, text + "\n")
        self.fw_output_text.see(tk.END)

    def _start_scan(self) -> None:
        if self.scan_thread and self.scan_thread.is_alive():
            messagebox.showinfo("Scan", "Scan already running")
            return

        targets_raw = self.targets_text.get("1.0", tk.END).strip()
        if not targets_raw:
            messagebox.showerror("Scan", "Targets are required")
            return

        tokens = targets_raw.split()

        try:
            ip_version = "ipv4" if self.ipv4_only_var.get() else "any"
            targets = expand_targets(
                tokens, max_hosts=int(self.max_hosts_var.get()), ip_version=ip_version
            )
            ports = parse_ports(self.ports_var.get())
        except ValueError as exc:
            messagebox.showerror("Scan", str(exc))
            return

        if self.tcp_mode_var.get() == "syn":
            try:
                import scapy.all  # type: ignore
            except Exception as exc:
                messagebox.showerror(
                    "Scan",
                    f"SYN scan requires scapy and Npcap on Windows: {exc}",
                )
                return

        try:
            config = ScanConfig(
                timeout=float(self.timeout_var.get()),
                concurrency=int(self.concurrency_var.get()),
                rate=float(self.rate_var.get()),
                batch_delay=float(self.batch_delay_var.get()),
                tcp_mode=self.tcp_mode_var.get(),
                udp=bool(self.udp_var.get()),
                udp_timeout=float(self.udp_timeout_var.get()),
                udp_retries=int(self.udp_retries_var.get()),
                banner=bool(self.banner_var.get()),
                banner_bytes=int(self.banner_bytes_var.get()),
                banner_timeout=float(self.banner_timeout_var.get()),
                service_detection=bool(self.service_var.get()),
                shuffle=bool(self.shuffle_var.get()),
                batch_size=int(self.batch_var.get()),
                retries=int(self.retries_var.get()),
                retry_delay=float(self.retry_delay_var.get()),
            )
        except ValueError:
            messagebox.showerror("Scan", "Invalid numeric option")
            return

        output_format = self.format_var.get().lower()
        output_path = self.output_path_var.get().strip()
        if output_format in {"json", "csv"} and not output_path:
            messagebox.showerror("Scan", "Output file is required for json/csv")
            return

        self.scan_button.configure(state=tk.DISABLED)
        self.status_var.set("Scanning...")
        self._append_output("Starting scan...")

        def worker() -> None:
            try:
                discovery_stats = None
                discover_methods = [
                    m.strip() for m in self.discover_var.get().split(",") if m.strip()
                ]
                if discover_methods and discover_methods != ["none"]:
                    targets_found, discovery_stats = discover_targets(
                        targets,
                        discover_methods,
                        timeout=float(self.discover_timeout_var.get()),
                        tcp_port=int(self.discover_port_var.get()),
                        concurrency=min(int(self.concurrency_var.get()), 200),
                        fallback_all=not self.discover_strict_var.get(),
                    )
                else:
                    targets_found = targets

                if self.phased_var.get():
                    phase_ports = parse_ports(self.phase_ports_var.get())
                    result = scan_phased(targets_found, ports, config, phase_ports)
                else:
                    result = scan(targets_found, ports, config)
                if discovery_stats is not None:
                    result.discovery = discovery_stats
                console_output = render_console(
                    result,
                    show_closed=self.show_closed_var.get(),
                    show_filtered=self.show_filtered_var.get(),
                )
                output_msg = ""
                if output_format == "json":
                    write_json(output_path, result)
                    output_msg = f"Saved JSON to {output_path}"
                elif output_format == "csv":
                    write_csv(
                        output_path,
                        result,
                        include_closed=self.show_closed_var.get(),
                        include_filtered=self.show_filtered_var.get(),
                    )
                    output_msg = f"Saved CSV to {output_path}"
                elif output_path:
                    with open(output_path, "w", encoding="utf-8") as f:
                        f.write(console_output + "\n")
                    output_msg = f"Saved output to {output_path}"
                self.queue.put(("scan_done", result, console_output, output_msg))
            except Exception as exc:
                self.queue.put(("scan_error", str(exc)))

        self.scan_thread = threading.Thread(target=worker, daemon=True)
        self.scan_thread.start()

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self.queue.get_nowait()
                if not item:
                    break
                if item[0] == "scan_done":
                    _, result, output_text, output_msg = item
                    self.last_result = result
                    self._append_output(output_text)
                    if output_msg:
                        self._append_output(output_msg)
                    self.status_var.set("Idle")
                    self.scan_button.configure(state=tk.NORMAL)
                elif item[0] == "scan_error":
                    _, msg = item
                    self._append_output(f"Error: {msg}")
                    self.status_var.set("Idle")
                    self.scan_button.configure(state=tk.NORMAL)
        except queue.Empty:
            pass
        self.root.after(150, self._poll_queue)

    def _open_ports(self) -> None:
        if not is_windows():
            messagebox.showerror("Firewall", "Firewall actions are Windows only")
            return
        try:
            ports = parse_ports(self.fw_ports_var.get())
        except ValueError as exc:
            messagebox.showerror("Firewall", str(exc))
            return

        for port in ports:
            name = f"{self.fw_name_var.get().strip() or 'EPSE PortScan'} {port}/{self.fw_protocol_var.get().lower()}"
            result = add_rule(
                name=name,
                port=port,
                protocol=self.fw_protocol_var.get(),
                direction=self.fw_direction_var.get(),
                action="allow",
                profile=self.fw_profile_var.get(),
                dry_run=bool(self.fw_dry_run_var.get()),
            )
            cmd = " ".join(result.command)
            if self.fw_dry_run_var.get():
                self._append_fw_output(cmd)
                continue
            if result.ok:
                self._append_fw_output(f"OK: {cmd}")
                if result.stdout:
                    self._append_fw_output(result.stdout)
            else:
                self._append_fw_output(f"FAILED: {cmd}")
                if result.stderr:
                    self._append_fw_output(result.stderr)

    def _close_ports(self) -> None:
        if not is_windows():
            messagebox.showerror("Firewall", "Firewall actions are Windows only")
            return
        name = self.fw_name_var.get().strip()
        if not name:
            messagebox.showerror("Firewall", "Rule base name is required")
            return

        ports_raw = self.fw_ports_var.get().strip()
        ports = None
        if ports_raw:
            try:
                ports = parse_ports(ports_raw)
            except ValueError as exc:
                messagebox.showerror("Firewall", str(exc))
                return

        protocol = self.fw_protocol_var.get()
        if ports:
            for port in ports:
                result = delete_rule(
                    name=f"{name} {port}/{protocol.lower()}",
                    port=port,
                    protocol=protocol,
                    dry_run=bool(self.fw_dry_run_var.get()),
                )
                cmd = " ".join(result.command)
                if self.fw_dry_run_var.get():
                    self._append_fw_output(cmd)
                    continue
                if result.ok:
                    self._append_fw_output(f"OK: {cmd}")
                    if result.stdout:
                        self._append_fw_output(result.stdout)
                else:
                    self._append_fw_output(f"FAILED: {cmd}")
                    if result.stderr:
                        self._append_fw_output(result.stderr)
        else:
            result = delete_rule(
                name=name,
                port=None,
                protocol=protocol,
                dry_run=bool(self.fw_dry_run_var.get()),
            )
            cmd = " ".join(result.command)
            if self.fw_dry_run_var.get():
                self._append_fw_output(cmd)
                return
            if result.ok:
                self._append_fw_output(f"OK: {cmd}")
                if result.stdout:
                    self._append_fw_output(result.stdout)
            else:
                self._append_fw_output(f"FAILED: {cmd}")
                if result.stderr:
                    self._append_fw_output(result.stderr)


if __name__ == "__main__":
    app = tk.Tk()
    PortScannerGUI(app)
    app.mainloop()
