import datetime
import queue
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Dict

from config_manager import (
    DEFAULT_CONFIG,
    get_app_last_config_path,
    load_config,
    save_config,
)
from engine import TunnelEngine, build_payload_from_options
from v2ray_manager import find_xray_binary, parse_v2ray_uri

# HTTP Custom-inspired dark palette
BG_DARK = "#0E1117"
BG_CARD = "#171C26"
BG_INPUT = "#0A0D12"
BG_BAR = "#121620"
FG_TEXT = "#EEF2F7"
FG_MUTED = "#8893A7"
ACCENT = "#0EA5E9"
ACCENT_HOVER = "#0284C7"
OK_GREEN = "#10B981"
ERR_RED = "#EF4444"
WARN_AMBER = "#F59E0B"
DATA_CYAN = "#38BDF8"


def format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


class PayloadGeneratorDialog(tk.Toplevel):
    def __init__(self, parent, on_apply):
        super().__init__(parent)
        self.title("Payload Generator")
        self.geometry("460x430")
        self.configure(bg=BG_DARK)
        self.resizable(False, False)
        self.on_apply = on_apply
        self.transient(parent)
        self.grab_set()

        frame = tk.Frame(self, bg=BG_DARK, padx=16, pady=14)
        frame.pack(fill="both", expand=True)

        tk.Label(frame, text="URL / Bug Host:", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.host_var = tk.StringVar(value="example.com")
        tk.Entry(frame, textvariable=self.host_var, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Consolas", 10)).pack(fill="x", ipady=4, pady=(2, 8))

        tk.Label(frame, text="WebSocket / Request Path:", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        self.path_var = tk.StringVar(value="/")
        tk.Entry(frame, textvariable=self.path_var, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Consolas", 10)).pack(fill="x", ipady=4, pady=(2, 8))

        row = tk.Frame(frame, bg=BG_DARK)
        row.pack(fill="x", pady=(0, 8))

        c1 = tk.Frame(row, bg=BG_DARK)
        c1.pack(side="left", fill="x", expand=True, padx=(0, 6))
        tk.Label(c1, text="Request Method:", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 9)).pack(anchor="w")
        self.method_var = tk.StringVar(value="GET")
        ttk.Combobox(c1, textvariable=self.method_var, values=["GET", "POST", "CONNECT", "HEAD", "PUT"], state="readonly").pack(fill="x", pady=2)

        c2 = tk.Frame(row, bg=BG_DARK)
        c2.pack(side="left", fill="x", expand=True, padx=(6, 0))
        tk.Label(c2, text="Injection Method:", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 9)).pack(anchor="w")
        self.inject_var = tk.StringVar(value="Normal")
        ttk.Combobox(c2, textvariable=self.inject_var, values=["Normal", "Front Inject", "Back Inject"], state="readonly").pack(fill="x", pady=2)

        tk.Label(frame, text="Split Mode:", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 9)).pack(anchor="w")
        self.split_var = tk.StringVar(value="None")
        ttk.Combobox(frame, textvariable=self.split_var, values=["None", "split", "instant_split", "delay_split"], state="readonly").pack(fill="x", pady=(2, 10))

        self.keep_alive = tk.BooleanVar(value=True)
        self.online_host = tk.BooleanVar(value=True)
        self.forward_host = tk.BooleanVar(value=False)
        self.user_agent = tk.BooleanVar(value=False)
        self.ws_upgrade = tk.BooleanVar(value=True)

        checks = tk.Frame(frame, bg=BG_CARD, padx=10, pady=8)
        checks.pack(fill="x", pady=(0, 12))
        for text, var in [
            ("Keep-Alive", self.keep_alive),
            ("Online Host (Host header)", self.online_host),
            ("Forward Host (X-Forwarded-For / X-Online-Host)", self.forward_host),
            ("User-Agent ([ua])", self.user_agent),
            ("WebSocket Upgrade (Upgrade: websocket)", self.ws_upgrade),
        ]:
            tk.Checkbutton(
                checks, text=text, variable=var,
                bg=BG_CARD, fg=FG_TEXT, selectcolor=BG_INPUT,
                activebackground=BG_CARD, activeforeground=FG_TEXT,
                font=("Segoe UI", 9),
            ).pack(anchor="w", pady=1)

        btns = tk.Frame(frame, bg=BG_DARK)
        btns.pack(fill="x")
        tk.Button(btns, text="Cancel", command=self.destroy, bg=BG_CARD, fg=FG_TEXT, relief="flat", padx=14, pady=6).pack(side="right", padx=(6, 0))
        tk.Button(btns, text="Generate Payload", command=self._apply, bg=ACCENT, fg="white", relief="flat", padx=14, pady=6, font=("Segoe UI", 9, "bold")).pack(side="right")

    def _apply(self):
        p = build_payload_from_options(
            bug_host=self.host_var.get(),
            request_method=self.method_var.get(),
            inject_method=self.inject_var.get(),
            keep_alive=self.keep_alive.get(),
            online_host=self.online_host.get(),
            forward_host=self.forward_host.get(),
            user_agent=self.user_agent.get(),
            ws_upgrade=self.ws_upgrade.get(),
            split_type=self.split_var.get(),
            ws_path=self.path_var.get(),
        )
        self.on_apply(p)
        self.destroy()


class PyCustomTunnelApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("HTTP Custom PC — PyCustom Tunnel v2 (SSH + V2Ray/Xray)")
        self.geometry("500x760")
        self.minsize(460, 680)
        self.configure(bg=BG_DARK)

        self._ui_queue = queue.Queue()
        self._connect_started_at = None
        self._is_connected = False
        self._prev_up = 0
        self._prev_down = 0

        self.engine = TunnelEngine(
            log_cb=lambda m, lvl: self._ui_queue.put(("log", m, lvl)),
            status_cb=lambda s, c: self._ui_queue.put(("status", s, c)),
            stats_cb=lambda u, d, a: self._ui_queue.put(("stats", u, d, a)),
        )

        self._setup_styles()
        self._build_ui()
        self._load_last_config()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._poll_queue)
        self.after(1000, self._tick_timer)

    def _setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=(11, 7), font=("Segoe UI", 8, "bold"))
        style.map("TNotebook.Tab", background=[("selected", ACCENT)], foreground=[("selected", "white")])
        style.configure("TCombobox", fieldbackground=BG_INPUT, background=BG_CARD, foreground=FG_TEXT)

    def _entry(self, parent, var, show=""):
        return tk.Entry(parent, textvariable=var, show=show, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT, relief="flat", font=("Consolas", 9))

    def _build_ui(self):
        # App Header (HTTP Custom mobile-style top bar)
        header = tk.Frame(self, bg=BG_BAR, padx=14, pady=10)
        header.pack(fill="x")

        tk.Label(header, text="HTTP Custom PC", bg=BG_BAR, fg=ACCENT, font=("Segoe UI", 13, "bold")).pack(side="left")
        tk.Button(header, text="Load", command=self._load_profile_dialog, bg=BG_CARD, fg=FG_TEXT, relief="flat", padx=9, pady=4, font=("Segoe UI", 8)).pack(side="right", padx=(4, 0))
        tk.Button(header, text="Save", command=self._save_profile_dialog, bg=BG_CARD, fg=FG_TEXT, relief="flat", padx=9, pady=4, font=("Segoe UI", 8)).pack(side="right")

        # Main Tabs
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=(8, 6))

        self.tab_home = tk.Frame(notebook, bg=BG_DARK, padx=10, pady=10)
        self.tab_ssh = tk.Frame(notebook, bg=BG_DARK, padx=10, pady=10)
        self.tab_v2ray = tk.Frame(notebook, bg=BG_DARK, padx=10, pady=10)
        self.tab_settings = tk.Frame(notebook, bg=BG_DARK, padx=10, pady=10)
        self.tab_log = tk.Frame(notebook, bg=BG_DARK, padx=10, pady=10)

        notebook.add(self.tab_home, text="Home")
        notebook.add(self.tab_ssh, text="SSH/Payload")
        notebook.add(self.tab_v2ray, text="V2Ray/Xray")
        notebook.add(self.tab_settings, text="Proxy")
        notebook.add(self.tab_log, text="Log")

        self._build_home_tab()
        self._build_ssh_tab()
        self._build_v2ray_tab()
        self._build_settings_tab()
        self._build_log_tab()

    def _build_home_tab(self):
        # Engine Switcher Card
        mode_card = tk.Frame(self.tab_home, bg=BG_CARD, padx=14, pady=12)
        mode_card.pack(fill="x", pady=(0, 10))
        tk.Label(mode_card, text="Protocol Engine", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w")

        self.engine_type_var = tk.StringVar(value="SSH")
        sw = tk.Frame(mode_card, bg=BG_CARD)
        sw.pack(fill="x", pady=(6, 0))
        tk.Radiobutton(sw, text="SSH / Payload / SSL / WS", variable=self.engine_type_var, value="SSH",
                       bg=BG_CARD, fg=FG_TEXT, selectcolor=BG_INPUT, activebackground=BG_CARD, activeforeground=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 12))
        tk.Radiobutton(sw, text="V2Ray / Xray (All)", variable=self.engine_type_var, value="V2RAY",
                       bg=BG_CARD, fg=FG_TEXT, selectcolor=BG_INPUT, activebackground=BG_CARD, activeforeground=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")

        # Quick Checkboxes (like HTTP Custom main screen)
        opts_card = tk.Frame(self.tab_home, bg=BG_CARD, padx=14, pady=10)
        opts_card.pack(fill="x", pady=(0, 12))

        self.use_proxy_var = tk.BooleanVar(value=False)
        self.enable_socks_var = tk.BooleanVar(value=True)
        self.enable_http_var = tk.BooleanVar(value=True)
        self.auto_sys_proxy_var = tk.BooleanVar(value=False)
        self.auto_reconnect_var = tk.BooleanVar(value=True)

        for label, var in [
            ("Use Remote HTTP Proxy (SSH)", self.use_proxy_var),
            ("Enable Local SOCKS5 Proxy (127.0.0.1)", self.enable_socks_var),
            ("Enable Local HTTP Proxy (127.0.0.1)", self.enable_http_var),
            ("Auto Windows System Proxy on Connect", self.auto_sys_proxy_var),
            ("Auto-Reconnect on Drop (SSH)", self.auto_reconnect_var),
        ]:
            tk.Checkbutton(opts_card, text=label, variable=var, bg=BG_CARD, fg=FG_TEXT, selectcolor=BG_INPUT,
                           activebackground=BG_CARD, activeforeground=FG_TEXT, font=("Segoe UI", 9)).pack(anchor="w", pady=2)

        # Big Connect Button (HTTP Custom look)
        center = tk.Frame(self.tab_home, bg=BG_DARK, pady=16)
        center.pack(fill="x")

        self.status_dot = tk.Label(center, text="●", bg=BG_DARK, fg=ERR_RED, font=("Segoe UI", 16))
        self.status_dot.pack()
        self.status_label = tk.Label(center, text="Disconnected", bg=BG_DARK, fg=FG_TEXT, font=("Segoe UI", 12, "bold"))
        self.status_label.pack(pady=(2, 10))

        self.connect_btn = tk.Button(
            center, text="CONNECT", command=self._toggle_connect,
            bg=ACCENT, fg="white", activebackground=ACCENT_HOVER, activeforeground="white",
            relief="flat", width=18, height=2, font=("Segoe UI", 12, "bold"), cursor="hand2",
        )
        self.connect_btn.pack(pady=4)

        self.timer_label = tk.Label(center, text="00:00:00", bg=BG_DARK, fg=FG_MUTED, font=("Consolas", 11))
        self.timer_label.pack(pady=(8, 0))

        # Stats Cards
        stats_row = tk.Frame(self.tab_home, bg=BG_DARK)
        stats_row.pack(fill="x", pady=(10, 8))

        up_card = tk.Frame(stats_row, bg=BG_CARD, padx=10, pady=10)
        up_card.pack(side="left", fill="x", expand=True, padx=(0, 5))
        tk.Label(up_card, text="UPLOAD ▲", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 7, "bold")).pack()
        self.up_label = tk.Label(up_card, text="0 B", bg=BG_CARD, fg=DATA_CYAN, font=("Consolas", 11, "bold"))
        self.up_label.pack(pady=(2, 0))

        dn_card = tk.Frame(stats_row, bg=BG_CARD, padx=10, pady=10)
        dn_card.pack(side="left", fill="x", expand=True, padx=5)
        tk.Label(dn_card, text="DOWNLOAD ▼", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 7, "bold")).pack()
        self.dn_label = tk.Label(dn_card, text="0 B", bg=BG_CARD, fg=OK_GREEN, font=("Consolas", 11, "bold"))
        self.dn_label.pack(pady=(2, 0))

        ac_card = tk.Frame(stats_row, bg=BG_CARD, padx=10, pady=10)
        ac_card.pack(side="left", fill="x", expand=True, padx=(5, 0))
        tk.Label(ac_card, text="ACTIVE", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 7, "bold")).pack()
        self.active_label = tk.Label(ac_card, text="0", bg=BG_CARD, fg=WARN_AMBER, font=("Consolas", 11, "bold"))
        self.active_label.pack(pady=(2, 0))

        # Mini Xray Status
        xray_found = find_xray_binary()
        xray_text = f"Xray Core: Ready ({xray_found.split(chr(92))[-1].split('/')[-1]})" if xray_found else "Xray Core: Not found (place xray.exe in /bin for V2Ray)"
        xray_color = OK_GREEN if xray_found else WARN_AMBER
        tk.Label(self.tab_home, text=xray_text, bg=BG_DARK, fg=xray_color, font=("Segoe UI", 8)).pack(anchor="w", pady=(8, 0))

    def _build_ssh_tab(self):
        c = tk.Frame(self.tab_ssh, bg=BG_CARD, padx=12, pady=10)
        c.pack(fill="x", pady=(0, 8))

        tk.Label(c, text="SSH Mode", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")
        self.mode_var = tk.StringVar(value=DEFAULT_CONFIG["mode"])
        ttk.Combobox(c, textvariable=self.mode_var, values=[
            "SSH Direct",
            "SSH + HTTP Payload",
            "SSH + SSL/TLS (SNI)",
            "SSH + SSL/TLS + HTTP Payload",
            "SSH + WebSocket (WS)",
            "SSH + WebSocket (WSS)",
        ], state="readonly").grid(row=1, column=0, columnspan=2, sticky="ew", pady=(2, 8))

        tk.Label(c, text="SSH Host / IP", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=2, column=0, sticky="w")
        tk.Label(c, text="Port", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=2, column=1, sticky="w", padx=(8, 0))
        self.ssh_host_var = tk.StringVar()
        self.ssh_port_var = tk.StringVar(value="22")
        self._entry(c, self.ssh_host_var).grid(row=3, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(c, self.ssh_port_var).grid(row=3, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(c, text="Username", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=4, column=0, sticky="w")
        tk.Label(c, text="Password", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=4, column=1, sticky="w", padx=(8, 0))
        self.ssh_user_var = tk.StringVar()
        self.ssh_pass_var = tk.StringVar()
        self._entry(c, self.ssh_user_var).grid(row=5, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(c, self.ssh_pass_var, show="•").grid(row=5, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(c, text="SNI / Bug Host (SSL)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=6, column=0, sticky="w")
        tk.Label(c, text="WS Path", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=6, column=1, sticky="w", padx=(8, 0))
        self.sni_var = tk.StringVar()
        self.ws_path_var = tk.StringVar(value="/")
        self._entry(c, self.sni_var).grid(row=7, column=0, sticky="ew", ipady=4, pady=(2, 4))
        self._entry(c, self.ws_path_var).grid(row=7, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 4))

        tk.Label(c, text="Remote Proxy Host (optional)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=8, column=0, sticky="w")
        tk.Label(c, text="Proxy Port", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=8, column=1, sticky="w", padx=(8, 0))
        self.proxy_host_var = tk.StringVar()
        self.proxy_port_var = tk.StringVar(value="8080")
        self._entry(c, self.proxy_host_var).grid(row=9, column=0, sticky="ew", ipady=4, pady=(2, 2))
        self._entry(c, self.proxy_port_var).grid(row=9, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 2))

        c.columnconfigure(0, weight=3)
        c.columnconfigure(1, weight=1)

        pbox = tk.Frame(self.tab_ssh, bg=BG_CARD, padx=12, pady=10)
        pbox.pack(fill="both", expand=True)
        hdr = tk.Frame(pbox, bg=BG_CARD)
        hdr.pack(fill="x", pady=(0, 4))
        tk.Label(hdr, text="HTTP / WS Payload", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Button(hdr, text="Generator", command=self._open_payload_generator, bg=ACCENT, fg="white", relief="flat", padx=8, pady=3, font=("Segoe UI", 8, "bold")).pack(side="right")

        self.payload_text = tk.Text(pbox, height=6, bg=BG_INPUT, fg="#E2E8F0", insertbackground=FG_TEXT, relief="flat", font=("Consolas", 9), wrap="word", padx=6, pady=6)
        self.payload_text.pack(fill="both", expand=True)

    def _build_v2ray_tab(self):
        top = tk.Frame(self.tab_v2ray, bg=BG_CARD, padx=12, pady=10)
        top.pack(fill="x", pady=(0, 8))
        tk.Label(top, text="Import URI (vmess://  vless://  trojan://  ss://)", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self.v2ray_uri_var = tk.StringVar()
        self._entry(top, self.v2ray_uri_var).pack(fill="x", ipady=4, pady=(4, 6))
        br = tk.Frame(top, bg=BG_CARD)
        br.pack(fill="x")
        tk.Button(br, text="Paste & Parse", command=self._paste_and_parse_v2ray, bg=ACCENT, fg="white", relief="flat", padx=10, pady=4, font=("Segoe UI", 8, "bold")).pack(side="left")
        tk.Button(br, text="Parse Box", command=self._parse_v2ray_box, bg=BG_INPUT, fg=FG_TEXT, relief="flat", padx=10, pady=4, font=("Segoe UI", 8)).pack(side="left", padx=6)

        f = tk.Frame(self.tab_v2ray, bg=BG_CARD, padx=12, pady=10)
        f.pack(fill="both", expand=True)

        tk.Label(f, text="Protocol", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=0, column=0, sticky="w")
        tk.Label(f, text="Network", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=0, column=1, sticky="w", padx=(8, 0))
        self.v2_proto_var = tk.StringVar(value="vless")
        self.v2_net_var = tk.StringVar(value="ws")
        ttk.Combobox(f, textvariable=self.v2_proto_var, values=["vless", "vmess", "trojan", "shadowsocks"], state="readonly").grid(row=1, column=0, sticky="ew", pady=(2, 6))
        ttk.Combobox(f, textvariable=self.v2_net_var, values=["tcp", "ws", "grpc", "httpupgrade"], state="readonly").grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="Address / Host", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=2, column=0, sticky="w")
        tk.Label(f, text="Port", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=2, column=1, sticky="w", padx=(8, 0))
        self.v2_addr_var = tk.StringVar()
        self.v2_port_var = tk.StringVar(value="443")
        self._entry(f, self.v2_addr_var).grid(row=3, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(f, self.v2_port_var).grid(row=3, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="UUID (VMess / VLESS)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=4, column=0, columnspan=2, sticky="w")
        self.v2_id_var = tk.StringVar()
        self._entry(f, self.v2_id_var).grid(row=5, column=0, columnspan=2, sticky="ew", ipady=4, pady=(2, 6))

        tk.Label(f, text="Password (Trojan / SS)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=6, column=0, sticky="w")
        tk.Label(f, text="SS Method", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=6, column=1, sticky="w", padx=(8, 0))
        self.v2_pass_var = tk.StringVar()
        self.v2_method_var = tk.StringVar(value="aes-256-gcm")
        self._entry(f, self.v2_pass_var).grid(row=7, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(f, self.v2_method_var).grid(row=7, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="Security (TLS / REALITY / None)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=8, column=0, sticky="w")
        tk.Label(f, text="Fingerprint (fp)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=8, column=1, sticky="w", padx=(8, 0))
        self.v2_tls_var = tk.StringVar(value="tls")
        self.v2_fp_var = tk.StringVar(value="chrome")
        ttk.Combobox(f, textvariable=self.v2_tls_var, values=["tls", "reality", "none"], state="readonly").grid(row=9, column=0, sticky="ew", pady=(2, 6))
        self._entry(f, self.v2_fp_var).grid(row=9, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="SNI / Bug Host", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=10, column=0, sticky="w")
        tk.Label(f, text="WS Path / gRPC Name", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=10, column=1, sticky="w", padx=(8, 0))
        self.v2_sni_var = tk.StringVar()
        self.v2_path_var = tk.StringVar(value="/")
        self._entry(f, self.v2_sni_var).grid(row=11, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(f, self.v2_path_var).grid(row=11, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="REALITY Public Key (pbk)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=12, column=0, sticky="w")
        tk.Label(f, text="Short ID (sid)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=12, column=1, sticky="w", padx=(8, 0))
        self.v2_pbk_var = tk.StringVar()
        self.v2_sid_var = tk.StringVar()
        self._entry(f, self.v2_pbk_var).grid(row=13, column=0, sticky="ew", ipady=4, pady=(2, 6))
        self._entry(f, self.v2_sid_var).grid(row=13, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 6))

        tk.Label(f, text="Host Header", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=14, column=0, sticky="w")
        tk.Label(f, text="Flow (e.g. xtls-rprx-vision)", bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 8)).grid(row=14, column=1, sticky="w", padx=(8, 0))
        self.v2_host_var = tk.StringVar()
        self.v2_flow_var = tk.StringVar()
        self._entry(f, self.v2_host_var).grid(row=15, column=0, sticky="ew", ipady=4, pady=(2, 4))
        self._entry(f, self.v2_flow_var).grid(row=15, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 4))

        f.columnconfigure(0, weight=2)
        f.columnconfigure(1, weight=1)

    def _build_settings_tab(self):
        c = tk.Frame(self.tab_settings, bg=BG_CARD, padx=14, pady=12)
        c.pack(fill="x", pady=(0, 10))

        tk.Label(c, text="Local SOCKS5 Host / Port", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")
        self.socks_host_var = tk.StringVar(value="127.0.0.1")
        self.socks_port_var = tk.StringVar(value="10808")
        self._entry(c, self.socks_host_var).grid(row=1, column=0, sticky="ew", ipady=4, pady=(2, 10))
        self._entry(c, self.socks_port_var).grid(row=1, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 10))

        tk.Label(c, text="Local HTTP Proxy Host / Port", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, columnspan=2, sticky="w")
        self.http_host_var = tk.StringVar(value="127.0.0.1")
        self.http_port_var = tk.StringVar(value="10809")
        self._entry(c, self.http_host_var).grid(row=3, column=0, sticky="ew", ipady=4, pady=(2, 10))
        self._entry(c, self.http_port_var).grid(row=3, column=1, sticky="ew", ipady=4, padx=(8, 0), pady=(2, 10))

        tk.Label(c, text="DNS Server (for Xray/V2Ray)", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).grid(row=4, column=0, columnspan=2, sticky="w")
        self.dns_var = tk.StringVar(value="1.1.1.1")
        self._entry(c, self.dns_var).grid(row=5, column=0, columnspan=2, sticky="ew", ipady=4, pady=(2, 10))

        tk.Label(c, text="Custom xray.exe / v2ray.exe Path (optional)", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).grid(row=6, column=0, columnspan=2, sticky="w")
        self.xray_path_var = tk.StringVar()
        self._entry(c, self.xray_path_var).grid(row=7, column=0, sticky="ew", ipady=4, pady=(2, 2))
        tk.Button(c, text="Browse", command=self._browse_xray, bg=BG_INPUT, fg=FG_TEXT, relief="flat", padx=10, pady=4).grid(row=7, column=1, padx=(8, 0))

        tk.Label(c, text="SSH Keep-Alive Interval (sec, 0 = off)", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).grid(row=8, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.keepalive_var = tk.StringVar(value="15")
        self._entry(c, self.keepalive_var).grid(row=9, column=0, columnspan=2, sticky="ew", ipady=4, pady=(2, 2))

        c.columnconfigure(0, weight=3)
        c.columnconfigure(1, weight=1)

    def _build_log_tab(self):
        tb = tk.Frame(self.tab_log, bg=BG_DARK)
        tb.pack(fill="x", pady=(0, 6))
        tk.Button(tb, text="Clear", command=self._clear_logs, bg=BG_CARD, fg=FG_TEXT, relief="flat", padx=10, pady=4).pack(side="left")
        tk.Button(tb, text="Save .txt", command=self._export_logs, bg=BG_CARD, fg=FG_TEXT, relief="flat", padx=10, pady=4).pack(side="left", padx=6)

        self.log_box = tk.Text(self.tab_log, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 8), relief="flat", state="disabled", wrap="word", padx=6, pady=6)
        self.log_box.pack(fill="both", expand=True)
        self.log_box.tag_config("INFO", foreground=FG_TEXT)
        self.log_box.tag_config("OK", foreground=OK_GREEN)
        self.log_box.tag_config("WARN", foreground=WARN_AMBER)
        self.log_box.tag_config("ERROR", foreground=ERR_RED)
        self.log_box.tag_config("DATA", foreground=DATA_CYAN)

    def _browse_xray(self):
        p = filedialog.askopenfilename(title="Select xray.exe / v2ray.exe", filetypes=[("Executable", "*.exe"), ("All", "*.*")])
        if p:
            self.xray_path_var.set(p)

    def _paste_and_parse_v2ray(self):
        try:
            clip = self.clipboard_get().strip()
        except Exception:
            messagebox.showwarning("Clipboard", "Clipboard is empty.")
            return
        self.v2ray_uri_var.set(clip)
        self._parse_v2ray_box()

    def _parse_v2ray_box(self):
        uri = self.v2ray_uri_var.get().strip()
        try:
            node = parse_v2ray_uri(uri)
        except Exception as exc:
            messagebox.showerror("URI Parse Error", str(exc))
            return

        self.engine_type_var.set("V2RAY")
        self.v2_proto_var.set(node.get("protocol", "vless"))
        self.v2_net_var.set(node.get("network", "tcp"))
        self.v2_addr_var.set(node.get("address", ""))
        self.v2_port_var.set(str(node.get("port", 443)))
        self.v2_id_var.set(node.get("id", ""))
        self.v2_pass_var.set(node.get("password", ""))
        self.v2_method_var.set(node.get("method", "aes-256-gcm"))
        self.v2_tls_var.set(node.get("tls", "tls") or "none")
        self.v2_fp_var.set(node.get("fp", "chrome"))
        self.v2_sni_var.set(node.get("sni", ""))
        self.v2_host_var.set(node.get("host", ""))
        self.v2_path_var.set(node.get("path", "/") or node.get("service_name", ""))
        self.v2_pbk_var.set(node.get("pbk", ""))
        self.v2_sid_var.set(node.get("sid", ""))
        self.v2_flow_var.set(node.get("flow", ""))

        self._append_log(f"Imported {node.get('protocol', '').upper()} node: {node.get('remarks', '')}", "OK")

    def _open_payload_generator(self):
        def apply(p):
            self.payload_text.delete("1.0", "end")
            self.payload_text.insert("1.0", p)
        PayloadGeneratorDialog(self, apply)

    def _int_or(self, val: str, default: int) -> int:
        try:
            return int((val or "").strip())
        except ValueError:
            return default

    def _collect_config(self) -> Dict:
        return {
            **DEFAULT_CONFIG,
            "engine_type": self.engine_type_var.get(),
            "mode": self.mode_var.get(),
            "ssh_host": self.ssh_host_var.get().strip(),
            "ssh_port": self._int_or(self.ssh_port_var.get(), 22),
            "ssh_user": self.ssh_user_var.get().strip(),
            "ssh_pass": self.ssh_pass_var.get(),
            "use_proxy": self.use_proxy_var.get(),
            "proxy_host": self.proxy_host_var.get().strip(),
            "proxy_port": self._int_or(self.proxy_port_var.get(), 8080),
            "sni": self.sni_var.get().strip(),
            "ws_path": self.ws_path_var.get().strip() or "/",
            "payload": self.payload_text.get("1.0", "end").strip(),
            "v2ray_protocol": self.v2_proto_var.get(),
            "v2ray_uri": self.v2ray_uri_var.get().strip(),
            "v2ray_address": self.v2_addr_var.get().strip(),
            "v2ray_port": self._int_or(self.v2_port_var.get(), 443),
            "v2ray_id": self.v2_id_var.get().strip(),
            "v2ray_password": self.v2_pass_var.get(),
            "v2ray_method": self.v2_method_var.get().strip(),
            "v2ray_network": self.v2_net_var.get(),
            "v2ray_tls": self.v2_tls_var.get(),
            "v2ray_sni": self.v2_sni_var.get().strip(),
            "v2ray_host": self.v2_host_var.get().strip(),
            "v2ray_path": self.v2_path_var.get().strip() or "/",
            "v2ray_flow": self.v2_flow_var.get().strip(),
            "v2ray_fp": self.v2_fp_var.get().strip() or "chrome",
            "v2ray_pbk": self.v2_pbk_var.get().strip(),
            "v2ray_sid": self.v2_sid_var.get().strip(),
            "v2ray_service_name": self.v2_path_var.get().strip(),
            "xray_path": self.xray_path_var.get().strip(),
            "local_socks_host": self.socks_host_var.get().strip() or "127.0.0.1",
            "local_socks_port": self._int_or(self.socks_port_var.get(), 10808),
            "local_http_host": self.http_host_var.get().strip() or "127.0.0.1",
            "local_http_port": self._int_or(self.http_port_var.get(), 10809),
            "enable_socks": self.enable_socks_var.get(),
            "enable_http_proxy": self.enable_http_var.get(),
            "auto_sys_proxy": self.auto_sys_proxy_var.get(),
            "auto_reconnect": self.auto_reconnect_var.get(),
            "dns_server": self.dns_var.get().strip() or "1.1.1.1",
            "keepalive_interval": self._int_or(self.keepalive_var.get(), 15),
        }

    def _apply_config(self, cfg: Dict):
        self.engine_type_var.set(cfg.get("engine_type", "SSH"))
        self.mode_var.set(cfg.get("mode", DEFAULT_CONFIG["mode"]))
        self.ssh_host_var.set(cfg.get("ssh_host", ""))
        self.ssh_port_var.set(str(cfg.get("ssh_port", 22)))
        self.ssh_user_var.set(cfg.get("ssh_user", ""))
        self.ssh_pass_var.set(cfg.get("ssh_pass", ""))
        self.use_proxy_var.set(bool(cfg.get("use_proxy", False)))
        self.proxy_host_var.set(cfg.get("proxy_host", ""))
        self.proxy_port_var.set(str(cfg.get("proxy_port", 8080)))
        self.sni_var.set(cfg.get("sni", ""))
        self.ws_path_var.set(cfg.get("ws_path", "/"))
        self.payload_text.delete("1.0", "end")
        self.payload_text.insert("1.0", cfg.get("payload", DEFAULT_CONFIG["payload"]))
        self.v2_proto_var.set(cfg.get("v2ray_protocol", "vless"))
        self.v2ray_uri_var.set(cfg.get("v2ray_uri", ""))
        self.v2_addr_var.set(cfg.get("v2ray_address", ""))
        self.v2_port_var.set(str(cfg.get("v2ray_port", 443)))
        self.v2_id_var.set(cfg.get("v2ray_id", ""))
        self.v2_pass_var.set(cfg.get("v2ray_password", ""))
        self.v2_method_var.set(cfg.get("v2ray_method", "aes-256-gcm"))
        self.v2_net_var.set(cfg.get("v2ray_network", "ws"))
        self.v2_tls_var.set(cfg.get("v2ray_tls", "tls"))
        self.v2_sni_var.set(cfg.get("v2ray_sni", ""))
        self.v2_host_var.set(cfg.get("v2ray_host", ""))
        self.v2_path_var.set(cfg.get("v2ray_path", "/"))
        self.v2_flow_var.set(cfg.get("v2ray_flow", ""))
        self.v2_fp_var.set(cfg.get("v2ray_fp", "chrome"))
        self.v2_pbk_var.set(cfg.get("v2ray_pbk", ""))
        self.v2_sid_var.set(cfg.get("v2ray_sid", ""))
        self.xray_path_var.set(cfg.get("xray_path", ""))
        self.socks_host_var.set(cfg.get("local_socks_host", "127.0.0.1"))
        self.socks_port_var.set(str(cfg.get("local_socks_port", 10808)))
        self.http_host_var.set(cfg.get("local_http_host", "127.0.0.1"))
        self.http_port_var.set(str(cfg.get("local_http_port", 10809)))
        self.enable_socks_var.set(bool(cfg.get("enable_socks", True)))
        self.enable_http_var.set(bool(cfg.get("enable_http_proxy", True)))
        self.auto_sys_proxy_var.set(bool(cfg.get("auto_sys_proxy", False)))
        self.auto_reconnect_var.set(bool(cfg.get("auto_reconnect", True)))
        self.dns_var.set(cfg.get("dns_server", "1.1.1.1"))
        self.keepalive_var.set(str(cfg.get("keepalive_interval", 15)))

    def _load_last_config(self):
        try:
            self._apply_config(load_config(get_app_last_config_path()))
        except Exception:
            self._apply_config(DEFAULT_CONFIG)

    def _save_profile_dialog(self):
        path = filedialog.asksaveasfilename(defaultextension=".pct", filetypes=[("Profile", "*.pct"), ("JSON", "*.json")])
        if not path:
            return
        pw = simpledialog.askstring("Optional Lock", "Password to lock profile (empty = plain):", show="•", parent=self)
        try:
            save_config(path, self._collect_config(), lock_password=pw or "")
            self._append_log(f"Saved profile: {path}", "OK")
        except Exception as exc:
            messagebox.showerror("Save Error", str(exc))

    def _load_profile_dialog(self):
        path = filedialog.askopenfilename(filetypes=[("Profile", "*.pct"), ("JSON", "*.json"), ("All", "*.*")])
        if not path:
            return
        try:
            cfg = load_config(path)
        except ValueError as ve:
            if str(ve) == "LOCKED_CONFIG":
                pw = simpledialog.askstring("Locked Config", "Enter password:", show="•", parent=self)
                if not pw:
                    return
                try:
                    cfg = load_config(path, lock_password=pw)
                except Exception:
                    messagebox.showerror("Error", "Invalid password or corrupted file.")
                    return
            else:
                messagebox.showerror("Error", str(ve))
                return
        except Exception as exc:
            messagebox.showerror("Load Error", str(exc))
            return
        self._apply_config(cfg)
        self._append_log(f"Loaded profile: {path}", "OK")

    def _toggle_connect(self):
        if self._is_connected or self.connect_btn.cget("text") == "DISCONNECT":
            self.engine.stop()
            return
        cfg = self._collect_config()
        try:
            save_config(get_app_last_config_path(), cfg)
        except Exception:
            pass
        self.connect_btn.config(text="DISCONNECT", bg=ERR_RED)
        self.engine.start(cfg)

    def _append_log(self, msg: str, level: str = "INFO"):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{ts}] [{level}] {msg}\n", level)
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_logs(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _export_logs(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")])
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.log_box.get("1.0", "end"))
        self._append_log(f"Logs exported: {path}", "OK")

    def _poll_queue(self):
        try:
            while True:
                item = self._ui_queue.get_nowait()
                if item[0] == "log":
                    self._append_log(item[1], item[2])
                elif item[0] == "status":
                    text, connected = item[1], item[2]
                    self.status_label.config(text=text)
                    self._is_connected = connected
                    if connected:
                        self.status_dot.config(fg=OK_GREEN)
                        self.connect_btn.config(text="DISCONNECT", bg=ERR_RED)
                        self._connect_started_at = time.time()
                    elif "Connecting" in text or "Disconnecting" in text:
                        self.status_dot.config(fg=WARN_AMBER)
                    else:
                        self.status_dot.config(fg=ERR_RED)
                        self.connect_btn.config(text="CONNECT", bg=ACCENT)
                        self._connect_started_at = None
                elif item[0] == "stats":
                    up, down, active = item[1], item[2], item[3]
                    self.up_label.config(text=format_bytes(up))
                    self.dn_label.config(text=format_bytes(down))
                    self.active_label.config(text=str(active))
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _tick_timer(self):
        if self._is_connected and self._connect_started_at:
            elapsed = int(time.time() - self._connect_started_at)
            h, rem = divmod(elapsed, 3600)
            m, s = divmod(rem, 60)
            self.timer_label.config(text=f"{h:02d}:{m:02d}:{s:02d}")
        elif not self._is_connected:
            self.timer_label.config(text="00:00:00")
        self.after(1000, self._tick_timer)

    def _on_close(self):
        try:
            save_config(get_app_last_config_path(), self._collect_config())
        except Exception:
            pass
        self.engine.stop()
        self.destroy()
