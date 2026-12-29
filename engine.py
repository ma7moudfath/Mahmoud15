import logging
import random
import re
import select
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

try:
    import paramiko
except ImportError:
    paramiko = None

from v2ray_manager import XrayRunner, build_xray_config

LogCallback = Callable[[str, str], None]
StatusCallback = Callable[[str, bool], None]
StatsCallback = Callable[[int, int, int], None]


def render_payload(
    template: str,
    target_host: str,
    target_port: int,
    protocol: str = "HTTP/1.1",
    method: str = "GET",
    user_agent: str = "Mozilla/5.0",
    ws_path: str = "/",
) -> List[Tuple[bytes, float]]:
    if not template:
        return []

    def _rotate_repl(match: re.Match) -> str:
        options = [item.strip() for item in match.group(1).split(";") if item.strip()]
        return random.choice(options) if options else target_host

    text = re.sub(r"\[rotate=([^\]]+)\]", _rotate_repl, template, flags=re.IGNORECASE)

    host_port = f"{target_host}:{target_port}"
    net_data = f"{method} {host_port} {protocol}"

    replacements = {
        "[host_port]": host_port,
        "[host]": target_host,
        "[port]": str(target_port),
        "[protocol]": protocol,
        "[method]": method,
        "[ua]": user_agent,
        "[path]": ws_path or "/",
        "[netData]": net_data,
        "[raw]": f"{net_data}\r\nHost: {target_host}\r\n\r\n",
        "[crlf]": "\r\n",
        "[lfcr]": "\n\r",
        "[cr]": "\r",
        "[lf]": "\n",
    }

    for token, value in replacements.items():
        text = re.sub(re.escape(token), lambda _, v=value: v, text, flags=re.IGNORECASE)

    pattern = re.compile(r"(\[(?:split|instant_split|delay_split)\])", re.IGNORECASE)
    parts = pattern.split(text)

    chunks: List[Tuple[bytes, float]] = []
    pending_delay = 0.0

    for part in parts:
        lower = part.lower()
        if lower == "[split]":
            pending_delay = 0.25
        elif lower == "[instant_split]":
            pending_delay = 0.01
        elif lower == "[delay_split]":
            pending_delay = 1.0
        elif part:
            chunks.append((part.encode("utf-8", errors="replace"), pending_delay))
            pending_delay = 0.0

    return chunks


def build_payload_from_options(
    bug_host: str,
    request_method: str = "GET",
    inject_method: str = "Normal",
    keep_alive: bool = True,
    online_host: bool = True,
    forward_host: bool = False,
    user_agent: bool = False,
    ws_upgrade: bool = False,
    split_type: str = "None",
    ws_path: str = "/",
) -> str:
    bug_host = bug_host.strip() or "example.com"
    ws_path = ws_path.strip() or "/"

    def _headers() -> List[str]:
        lines = []
        if online_host:
            lines.append(f"Host: {bug_host}")
        if forward_host:
            lines.append(f"X-Forwarded-For: {bug_host}")
            lines.append(f"X-Online-Host: {bug_host}")
        if user_agent:
            lines.append("User-Agent: [ua]")
        if ws_upgrade:
            lines.append("Upgrade: websocket")
            lines.append("Connection: Upgrade")
        elif keep_alive:
            lines.append("Connection: Keep-Alive")
        return lines

    if inject_method == "Front Inject":
        prefix = "[crlf]".join([f"{request_method} {ws_path} [protocol]"] + _headers()) + "[crlf][crlf]"
        connect_part = "CONNECT [host_port] [protocol][crlf][crlf]"
        return f"{prefix}[{split_type}]{connect_part}" if split_type != "None" else f"{prefix}{connect_part}"

    if inject_method == "Back Inject":
        connect_part = "CONNECT [host_port] [protocol][crlf][crlf]"
        suffix = "[crlf]".join([f"{request_method} {ws_path} [protocol]"] + _headers()) + "[crlf][crlf]"
        return f"{connect_part}[{split_type}]{suffix}" if split_type != "None" else f"{connect_part}{suffix}"

    first = f"CONNECT [host_port] [protocol]" if request_method == "CONNECT" else f"{request_method} {ws_path} [protocol]"
    return "[crlf]".join([first] + _headers()) + "[crlf][crlf]"


class SystemProxyHelper:
    def __init__(self):
        self._original_enabled: Optional[int] = None
        self._original_server: Optional[str] = None
        self._applied = False

    def is_supported(self) -> bool:
        return sys.platform.startswith("win")

    def enable(self, host: str, port: int) -> Tuple[bool, str]:
        if not self.is_supported():
            return False, "System proxy toggle is only supported on Windows."
        try:
            import winreg
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
                if not self._applied:
                    try:
                        self._original_enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                    except FileNotFoundError:
                        self._original_enabled = 0
                    try:
                        self._original_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                    except FileNotFoundError:
                        self._original_server = ""

                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}")
                self._applied = True
            self._notify_windows()
            return True, f"Windows proxy enabled: {host}:{port}"
        except Exception as exc:
            return False, f"Failed to enable system proxy: {exc}"

    def restore(self) -> Tuple[bool, str]:
        if not self.is_supported() or not self._applied:
            return True, ""
        try:
            import winreg
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_WRITE) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(self._original_enabled or 0))
                if self._original_server is not None:
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(self._original_server))
            self._applied = False
            self._notify_windows()
            return True, "Windows proxy restored."
        except Exception as exc:
            return False, f"Failed to restore system proxy: {exc}"

    @staticmethod
    def _notify_windows() -> None:
        try:
            import ctypes
            wininet = ctypes.windll.Wininet
            wininet.InternetSetOptionW(0, 39, 0, 0)
            wininet.InternetSetOptionW(0, 37, 0, 0)
        except Exception:
            pass



class _ParamikoLogHandler(logging.Handler):
    def __init__(self, log_cb: LogCallback):
        super().__init__()
        self._log_cb = log_cb

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
            # Only surface informative/warning/error lines
            if record.levelno >= logging.ERROR:
                self._log_cb(f"[SSH] {msg}", "ERROR")
            elif record.levelno >= logging.WARNING:
                self._log_cb(f"[SSH] {msg}", "WARN")
            elif any(k in msg.lower() for k in ("disconnect", "eof", "reset", "closed", "reject", "banner", "timeout")):
                self._log_cb(f"[SSH] {msg}", "INFO")
        except Exception:
            pass


class _ThreadSafeTLSBridge:
    """
    Fixes Python OpenSSL TLSv1.3 thread-safety crash with Paramiko!
    OpenSSL SSLSocket cannot safely run concurrent recv() (Paramiko reader thread)
    and send() (Paramiko writer/relay threads) from different threads at the same time.
    This bridge owns the SSLSocket in ONE single thread and exposes a normal full-duplex
    OS socketpair endpoint to Paramiko so heavy simultaneous upload/download never drops.
    """

    def __init__(self, tls_sock: ssl.SSLSocket, stop_event: threading.Event):
        self.tls_sock = tls_sock
        self.stop_event = stop_event
        self._closed = False
        self.local_paramiko_sock, self._bridge_sock = socket.socketpair()
        self.local_paramiko_sock.setblocking(True)
        self._bridge_sock.setblocking(False)
        self.tls_sock.setblocking(False)
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        to_tls = bytearray()
        to_plain = bytearray()
        tls_eof = False
        plain_eof = False

        try:
            while not self.stop_event.is_set() and not self._closed:
                rlist = []
                wlist = []

                if not tls_eof and len(to_plain) < 262144:
                    rlist.append(self.tls_sock)
                if not plain_eof and len(to_tls) < 262144:
                    rlist.append(self._bridge_sock)

                if to_tls:
                    wlist.append(self.tls_sock)
                if to_plain:
                    wlist.append(self._bridge_sock)

                # If TLS has buffered decrypted bytes internally, drain immediately
                pending = 0
                try:
                    pending = self.tls_sock.pending()
                except Exception:
                    pending = 0

                if pending > 0 and len(to_plain) < 262144:
                    try:
                        chunk = self.tls_sock.recv(32768)
                        if chunk:
                            to_plain.extend(chunk)
                        else:
                            tls_eof = True
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                        pass
                    except Exception:
                        break
                    continue

                if not rlist and not wlist:
                    break
                if (tls_eof and not to_plain) or (plain_eof and not to_tls):
                    break

                try:
                    readable, writable, _ = select.select(rlist, wlist, [], 0.25)
                except Exception:
                    break

                if self.tls_sock in readable:
                    try:
                        chunk = self.tls_sock.recv(32768)
                        if chunk:
                            to_plain.extend(chunk)
                        else:
                            tls_eof = True
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                        pass
                    except Exception:
                        break

                if self._bridge_sock in readable:
                    try:
                        chunk = self._bridge_sock.recv(32768)
                        if chunk:
                            to_tls.extend(chunk)
                        else:
                            plain_eof = True
                    except BlockingIOError:
                        pass
                    except Exception:
                        break

                if self.tls_sock in writable and to_tls:
                    try:
                        sent = self.tls_sock.send(to_tls)
                        if sent > 0:
                            del to_tls[:sent]
                    except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                        pass
                    except Exception:
                        break

                if self._bridge_sock in writable and to_plain:
                    try:
                        sent = self._bridge_sock.send(to_plain)
                        if sent > 0:
                            del to_plain[:sent]
                    except BlockingIOError:
                        pass
                    except Exception:
                        break
        finally:
            self.close()

    def close(self) -> None:
        self._closed = True
        for s in (self._bridge_sock, self.tls_sock):
            try:
                s.close()
            except Exception:
                pass

class _TunnelSocketWrapper:
    @staticmethod
    def relay(
        client_sock: socket.socket,
        remote_chan,
        stop_event: threading.Event,
        on_bytes: Callable[[int, int], None],
    ) -> None:
        try:
            while not stop_event.is_set():
                rlist, _, _ = select.select([client_sock, remote_chan], [], [], 1.0)
                if client_sock in rlist:
                    data = client_sock.recv(16384)
                    if not data:
                        break
                    remote_chan.sendall(data)
                    on_bytes(len(data), 0)
                if remote_chan in rlist:
                    data = remote_chan.recv(16384)
                    if not data:
                        break
                    client_sock.sendall(data)
                    on_bytes(0, len(data))
        except Exception:
            pass
        finally:
            try:
                remote_chan.close()
            except Exception:
                pass
            try:
                client_sock.close()
            except Exception:
                pass


class TunnelEngine:
    def __init__(
        self,
        log_cb: LogCallback,
        status_cb: StatusCallback,
        stats_cb: StatsCallback,
    ):
        self.log_cb = log_cb
        self.status_cb = status_cb
        self.stats_cb = stats_cb
        self.sys_proxy = SystemProxyHelper()
        self.xray = XrayRunner(log_cb=self._log)

        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._transport = None
        self._raw_sock: Optional[socket.socket] = None
        self._tls_bridge: Optional[_ThreadSafeTLSBridge] = None
        self._proxy_servers: List[socket.socket] = []

        self._stats_lock = threading.Lock()
        self._bytes_up = 0
        self._bytes_down = 0
        self._active_conns = 0
        self.connected = False

    def _log(self, msg: str, level: str = "INFO") -> None:
        self.log_cb(msg, level)

    def _add_bytes(self, up: int, down: int) -> None:
        with self._stats_lock:
            self._bytes_up += up
            self._bytes_down += down
            u, d, a = self._bytes_up, self._bytes_down, self._active_conns
        self.stats_cb(u, d, a)

    def _change_active(self, delta: int) -> None:
        with self._stats_lock:
            self._active_conns = max(0, self._active_conns + delta)
            u, d, a = self._bytes_up, self._bytes_down, self._active_conns
        self.stats_cb(u, d, a)

    def start(self, config: Dict) -> None:
        if self._worker_thread and self._worker_thread.is_alive():
            self._log("Already connecting or connected.", "WARN")
            return
        self._stop_event.clear()
        with self._stats_lock:
            self._bytes_up = 0
            self._bytes_down = 0
            self._active_conns = 0
        self.stats_cb(0, 0, 0)

        engine_type = config.get("engine_type", "SSH")
        target = self._run_v2ray if engine_type == "V2RAY" else self._run_ssh
        self._worker_thread = threading.Thread(target=target, args=(dict(config),), daemon=True)
        self._worker_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.connected = False
        self.status_cb("Disconnecting...", False)

        ok, msg = self.sys_proxy.restore()
        if msg:
            self._log(msg, "INFO" if ok else "WARN")

        self.xray.stop()

        for srv in self._proxy_servers:
            try:
                srv.close()
            except Exception:
                pass
        self._proxy_servers.clear()

        if self._transport:
            try:
                self._transport.close()
            except Exception:
                pass
            self._transport = None

        if self._tls_bridge:
            try:
                self._tls_bridge.close()
            except Exception:
                pass
            self._tls_bridge = None

        if self._raw_sock:
            try:
                self._raw_sock.close()
            except Exception:
                pass
            self._raw_sock = None

        self.status_cb("Disconnected", False)
        self._log("Tunnel stopped.", "INFO")

    # ---------------- V2Ray / Xray Mode ----------------
    def _run_v2ray(self, config: Dict) -> None:
        self.status_cb("Connecting V2Ray...", False)
        node = {
            "protocol": config.get("v2ray_protocol", "vless"),
            "address": config.get("v2ray_address", "").strip(),
            "port": int(config.get("v2ray_port", 443)),
            "id": config.get("v2ray_id", "").strip(),
            "password": config.get("v2ray_password", ""),
            "method": config.get("v2ray_method", "aes-256-gcm"),
            "network": config.get("v2ray_network", "ws"),
            "tls": config.get("v2ray_tls", "tls"),
            "sni": config.get("v2ray_sni", "").strip(),
            "host": config.get("v2ray_host", "").strip(),
            "path": config.get("v2ray_path", "/").strip(),
            "flow": config.get("v2ray_flow", "").strip(),
            "fp": config.get("v2ray_fp", "chrome").strip(),
            "pbk": config.get("v2ray_pbk", "").strip(),
            "sid": config.get("v2ray_sid", "").strip(),
            "service_name": config.get("v2ray_service_name", "").strip(),
        }
        if not node["address"]:
            self._log("عنوان سيرفر V2Ray مطلوب.", "ERROR")
            self.status_cb("Disconnected", False)
            return

        socks_host = config.get("local_socks_host", "127.0.0.1")
        socks_port = int(config.get("local_socks_port", 10808))
        http_host = config.get("local_http_host", "127.0.0.1")
        http_port = int(config.get("local_http_port", 10809))
        dns_server = config.get("dns_server", "1.1.1.1")

        try:
            xray_cfg = build_xray_config(
                node,
                socks_host=socks_host,
                socks_port=socks_port,
                http_host=http_host,
                http_port=http_port,
                dns_server=dns_server,
            )
            ok, msg = self.xray.start(xray_cfg, config.get("xray_path", ""))
            if not ok:
                self._log(msg, "ERROR")
                self.status_cb("Disconnected", False)
                return

            self._log(msg, "OK")
            self._log(f"V2Ray ({node['protocol'].upper()}) -> {node['address']}:{node['port']}", "INFO")
            self._log(f"Local SOCKS5: {socks_host}:{socks_port} | Local HTTP: {http_host}:{http_port}", "OK")

            if config.get("auto_sys_proxy", False):
                ok_p, msg_p = self.sys_proxy.enable(http_host, http_port)
                self._log(msg_p, "OK" if ok_p else "WARN")

            self.connected = True
            self.status_cb("Connected (V2Ray)", True)

            while not self._stop_event.is_set():
                if not self.xray.is_running():
                    self._log("Xray/V2Ray core process exited.", "ERROR")
                    break
                time.sleep(0.5)
        except Exception as exc:
            if not self._stop_event.is_set():
                self._log(f"V2Ray error: {exc}", "ERROR")
        finally:
            if not self._stop_event.is_set():
                self.stop()

    # ---------------- SSH / Payload / SSL Mode ----------------
    def _open_tcp(self, host: str, port: int, timeout: int) -> socket.socket:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except Exception:
            pass
        return sock

    def _wrap_ssl(self, sock: socket.socket, sni: str, fallback_host: str) -> socket.socket:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        server_name = sni.strip() or fallback_host
        self._log(f"Starting TLS/SSL handshake (SNI: {server_name})...", "INFO")
        tls_sock = ctx.wrap_socket(sock, server_hostname=server_name)
        self._log(f"TLS established ({tls_sock.version()}).", "OK")
        return tls_sock

    def _inject_payload(self, sock: socket.socket, config: Dict, target_host: str, target_port: int) -> None:
        payload_tpl = config.get("payload", "")
        if not payload_tpl.strip():
            return

        chunks = render_payload(
            payload_tpl,
            target_host=target_host,
            target_port=target_port,
            user_agent=config.get("custom_ua", "Mozilla/5.0"),
            ws_path=config.get("ws_path", "/"),
        )
        for data, delay in chunks:
            if self._stop_event.is_set():
                return
            if delay > 0:
                self._log(f"Payload split delay: {delay:.2f}s", "INFO")
                time.sleep(delay)
            preview = data.decode("utf-8", errors="replace").replace("\r\n", "\\r\\n")
            if len(preview) > 200:
                preview = preview[:200] + "..."
            self._log(f"Sending payload: {preview}", "DATA")
            sock.sendall(data)

        sock.settimeout(4.0)
        try:
            peek = sock.recv(4096)
            if peek:
                text = peek.decode("utf-8", errors="replace")
                first_line = text.splitlines()[0] if text.splitlines() else ""
                if text.startswith("HTTP/"):
                    self._log(f"Server response: {first_line}", "OK" if ("200" in first_line or "101" in first_line) else "WARN")
                else:
                    self._log(f"Initial response ({len(peek)} bytes): {first_line}", "DATA")
        except socket.timeout:
            self._log("No HTTP banner before SSH handshake (continuing).", "INFO")
        finally:
            sock.settimeout(config.get("connect_timeout", 15))

    def _run_ssh(self, config: Dict) -> None:
        if paramiko is None:
            self._log("Missing dependency 'paramiko'. Run: pip install paramiko", "ERROR")
            self.status_cb("Missing paramiko", False)
            return

        ssh_host = config.get("ssh_host", "").strip()
        ssh_port = int(config.get("ssh_port", 22))
        ssh_user = config.get("ssh_user", "").strip()
        ssh_pass = config.get("ssh_pass", "")
        mode = config.get("mode", "SSH Direct")
        timeout = int(config.get("connect_timeout", 15))
        keepalive = int(config.get("keepalive_interval", 10))
        auto_reconnect = bool(config.get("auto_reconnect", True))

        if not ssh_host or not ssh_user:
            self._log("SSH Host and Username are required.", "ERROR")
            self.status_cb("Disconnected", False)
            return

        use_proxy = bool(config.get("use_proxy")) and bool(config.get("proxy_host", "").strip())
        connect_host = config["proxy_host"].strip() if use_proxy else ssh_host
        connect_port = int(config.get("proxy_port", 8080)) if use_proxy else ssh_port

        self.status_cb("Connecting SSH...", False)
        self._log(f"Mode: {mode}", "INFO")
        self._log(f"Connecting to {connect_host}:{connect_port}...", "INFO")

        try:
            sock = self._open_tcp(connect_host, connect_port, timeout)
            self._raw_sock = sock

            if mode == "SSH + SSL/TLS (SNI)":
                sock = self._wrap_ssl(sock, config.get("sni", ""), ssh_host)
                self._raw_sock = sock
            elif mode == "SSH + HTTP Payload":
                self._inject_payload(sock, config, ssh_host, ssh_port)
            elif mode in ("SSH + SSL/TLS + HTTP Payload", "SSH + WebSocket (WSS)"):
                sock = self._wrap_ssl(sock, config.get("sni", ""), ssh_host)
                self._raw_sock = sock
                self._inject_payload(sock, config, ssh_host, ssh_port)
            elif mode == "SSH + WebSocket (WS)":
                self._inject_payload(sock, config, ssh_host, ssh_port)

            if self._stop_event.is_set():
                return

            p_logger = logging.getLogger("paramiko.transport")
            if not any(isinstance(h, _ParamikoLogHandler) for h in p_logger.handlers):
                p_logger.setLevel(logging.INFO)
                p_logger.addHandler(_ParamikoLogHandler(self._log))

            if isinstance(sock, ssl.SSLSocket):
                self._log("Enabling thread-safe TLS bridge for SSH...", "INFO")
                self._tls_bridge = _ThreadSafeTLSBridge(sock, self._stop_event)
                sock = self._tls_bridge.local_paramiko_sock

            self._log("Starting SSH handshake...", "INFO")
            transport = paramiko.Transport(sock)
            transport.banner_timeout = timeout
            transport.auth_timeout = timeout
            transport.start_client(timeout=timeout)
            transport.auth_password(username=ssh_user, password=ssh_pass)

            if not transport.is_authenticated():
                raise RuntimeError("SSH authentication failed.")

            # CRITICAL FIX: Remove handshake timeout from the live tunnel socket.
            # Keeping a 15s read timeout on ssl.SSLSocket causes Paramiko to drop cleanly (EOF/None)
            # during quiet periods even when the server is still alive.
            try:
                sock.settimeout(None)
            except Exception:
                pass
            try:
                if transport.sock:
                    transport.sock.settimeout(None)
            except Exception:
                pass

            if keepalive > 0:
                transport.set_keepalive(keepalive)

            self._transport = transport
            self._log(f"SSH authentication successful! (keepalive={keepalive}s, timeout=none)", "OK")

            if config.get("enable_socks", True):
                sh = config.get("local_socks_host", "127.0.0.1")
                sp = int(config.get("local_socks_port", 10808))
                self._start_socks5_server(sh, sp)

            if config.get("enable_http_proxy", True):
                hh = config.get("local_http_host", "127.0.0.1")
                hp = int(config.get("local_http_port", 10809))
                self._start_http_proxy_server(hh, hp)
                if config.get("auto_sys_proxy", False):
                    ok, msg = self.sys_proxy.enable(hh, hp)
                    self._log(msg, "OK" if ok else "WARN")

            self.connected = True
            self.status_cb("Connected (SSH)", True)
            self._log("Tunnel is live and ready.", "OK")

            while not self._stop_event.is_set():
                if not transport.is_active():
                    texc = None
                    try:
                        texc = transport.get_exception()
                    except Exception:
                        pass
                    reason = f" ({texc})" if texc else ""
                    self._log(f"SSH transport dropped{reason}.", "ERROR")
                    break
                time.sleep(0.5)

        except Exception as exc:
            if not self._stop_event.is_set():
                self._log(f"Connection failed: {exc}", "ERROR")
        finally:
            # Close old transport/sockets cleanly before deciding to reconnect
            for srv in list(self._proxy_servers):
                try:
                    srv.close()
                except Exception:
                    pass
            self._proxy_servers.clear()
            if self._transport:
                try:
                    self._transport.close()
                except Exception:
                    pass
                self._transport = None
            if self._raw_sock:
                try:
                    self._raw_sock.close()
                except Exception:
                    pass
                self._raw_sock = None

            if not self._stop_event.is_set():
                if auto_reconnect:
                    self.connected = False
                    self.status_cb("Reconnecting...", False)
                    self._log("Auto-reconnect in 3s...", "WARN")
                    for _ in range(6):
                        if self._stop_event.is_set():
                            return
                        time.sleep(0.5)
                    if not self._stop_event.is_set():
                        self._run_ssh(config)
                else:
                    self.stop()

    def _start_socks5_server(self, host: str, port: int) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(64)
        self._proxy_servers.append(srv)
        self._log(f"Local SOCKS5 listening on {host}:{port}", "OK")

        def accept_loop():
            while not self._stop_event.is_set():
                try:
                    client, addr = srv.accept()
                except OSError:
                    break
                threading.Thread(target=self._handle_socks5_client, args=(client, addr), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()

    def _handle_socks5_client(self, client: socket.socket, addr) -> None:
        self._change_active(1)
        try:
            header = client.recv(2)
            if len(header) < 2 or header[0] != 0x05:
                client.close()
                return
            client.recv(header[1])
            client.sendall(b"\x05\x00")
            req = client.recv(4)
            if len(req) < 4 or req[1] != 0x01:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                client.close()
                return
            atyp = req[3]
            if atyp == 0x01:
                dest_addr = socket.inet_ntoa(client.recv(4))
            elif atyp == 0x03:
                dest_addr = client.recv(client.recv(1)[0]).decode("utf-8", errors="ignore")
            elif atyp == 0x04:
                dest_addr = socket.inet_ntop(socket.AF_INET6, client.recv(16))
            else:
                client.close()
                return
            dest_port = struct.unpack("!H", client.recv(2))[0]
            if not self._transport or not self._transport.is_active():
                client.close()
                return
            chan = self._transport.open_channel("direct-tcpip", (dest_addr, dest_port), addr)
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            _TunnelSocketWrapper.relay(client, chan, self._stop_event, self._add_bytes)
        except Exception:
            try:
                client.close()
            except Exception:
                pass
        finally:
            self._change_active(-1)

    def _start_http_proxy_server(self, host: str, port: int) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(64)
        self._proxy_servers.append(srv)
        self._log(f"Local HTTP proxy listening on {host}:{port}", "OK")

        def accept_loop():
            while not self._stop_event.is_set():
                try:
                    client, addr = srv.accept()
                except OSError:
                    break
                threading.Thread(target=self._handle_http_client, args=(client, addr), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()

    def _handle_http_client(self, client: socket.socket, addr) -> None:
        self._change_active(1)
        try:
            data = client.recv(8192)
            if not data:
                client.close()
                return
            parts = data.split(b"\r\n", 1)[0].decode("utf-8", errors="ignore").split()
            if len(parts) < 2:
                client.close()
                return
            method, target = parts[0].upper(), parts[1]
            if not self._transport or not self._transport.is_active():
                client.close()
                return
            if method == "CONNECT":
                if ":" in target:
                    dest_host, dest_port_s = target.rsplit(":", 1)
                    dest_port = int(dest_port_s)
                else:
                    dest_host, dest_port = target, 443
                chan = self._transport.open_channel("direct-tcpip", (dest_host, dest_port), addr)
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                _TunnelSocketWrapper.relay(client, chan, self._stop_event, self._add_bytes)
            else:
                url = target[7:] if target.startswith("http://") else target
                host_port = url.split("/", 1)[0]
                if ":" in host_port:
                    dest_host, dest_port_s = host_port.rsplit(":", 1)
                    dest_port = int(dest_port_s)
                else:
                    dest_host, dest_port = host_port, 80
                chan = self._transport.open_channel("direct-tcpip", (dest_host, dest_port), addr)
                chan.sendall(data)
                self._add_bytes(len(data), 0)
                _TunnelSocketWrapper.relay(client, chan, self._stop_event, self._add_bytes)
        except Exception:
            try:
                client.close()
            except Exception:
                pass
        finally:
            self._change_active(-1)
