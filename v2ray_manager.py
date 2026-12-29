import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from typing import Any, Callable, Dict, Optional, Tuple


LogCallback = Callable[[str, str], None]


def _b64_decode_padded(data: str) -> bytes:
    data = data.strip().replace("-", "+").replace("_", "/")
    pad = (-len(data)) % 4
    if pad:
        data += "=" * pad
    return base64.b64decode(data)


def parse_v2ray_uri(uri: str) -> Dict[str, Any]:
    """
    Parses vmess://, vless://, trojan://, and ss:// URIs into a normalized dict.
    """
    uri = uri.strip()
    if not uri:
        raise ValueError("الرابط فارغ.")

    if uri.startswith("vmess://"):
        raw = _b64_decode_padded(uri[8:]).decode("utf-8", errors="replace")
        j = json.loads(raw)
        return {
            "protocol": "vmess",
            "remarks": j.get("ps", "VMess Node"),
            "address": j.get("add", ""),
            "port": int(j.get("port", 443)),
            "id": j.get("id", ""),
            "alter_id": int(j.get("aid", 0)),
            "security": j.get("scy", "auto"),
            "network": j.get("net", "tcp"),
            "tls": (j.get("tls", "") or "").lower(),
            "sni": j.get("sni", "") or j.get("host", ""),
            "host": j.get("host", ""),
            "path": j.get("path", "/"),
            "type": j.get("type", "none"),
            "fp": j.get("fp", "chrome"),
            "alpn": j.get("alpn", ""),
        }

    elif uri.startswith("vless://"):
        p = urllib.parse.urlparse(uri)
        q = urllib.parse.parse_qs(p.query)
        g = lambda k, d="": (q.get(k, [d])[0] or d)
        return {
            "protocol": "vless",
            "remarks": urllib.parse.unquote(p.fragment) if p.fragment else "VLESS Node",
            "address": p.hostname or "",
            "port": int(p.port or 443),
            "id": urllib.parse.unquote(p.username or ""),
            "encryption": g("encryption", "none"),
            "flow": g("flow", ""),
            "network": g("type", "tcp"),
            "tls": g("security", "none").lower(),
            "sni": g("sni", "") or g("host", ""),
            "host": g("host", ""),
            "path": urllib.parse.unquote(g("path", "/")),
            "service_name": g("serviceName", ""),
            "fp": g("fp", "chrome"),
            "pbk": g("pbk", ""),
            "sid": g("sid", ""),
            "alpn": g("alpn", ""),
        }

    elif uri.startswith("trojan://"):
        p = urllib.parse.urlparse(uri)
        q = urllib.parse.parse_qs(p.query)
        g = lambda k, d="": (q.get(k, [d])[0] or d)
        return {
            "protocol": "trojan",
            "remarks": urllib.parse.unquote(p.fragment) if p.fragment else "Trojan Node",
            "address": p.hostname or "",
            "port": int(p.port or 443),
            "password": urllib.parse.unquote(p.username or ""),
            "network": g("type", "tcp"),
            "tls": g("security", "tls").lower(),
            "sni": g("sni", "") or g("peer", "") or g("host", ""),
            "host": g("host", ""),
            "path": urllib.parse.unquote(g("path", "/")),
            "service_name": g("serviceName", ""),
            "fp": g("fp", "chrome"),
            "alpn": g("alpn", ""),
        }

    elif uri.startswith("ss://"):
        body = uri[5:]
        remarks = "Shadowsocks Node"
        if "#" in body:
            body, frag = body.split("#", 1)
            remarks = urllib.parse.unquote(frag)
        if "?" in body:
            body, _ = body.split("?", 1)

        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = _b64_decode_padded(userinfo).decode("utf-8", errors="replace")
            method, password = userinfo.split(":", 1)
        else:
            decoded = _b64_decode_padded(body).decode("utf-8", errors="replace")
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)

        host, port_s = hostport.rsplit(":", 1)
        host = host.strip("[]")
        return {
            "protocol": "shadowsocks",
            "remarks": remarks,
            "address": host,
            "port": int(port_s),
            "method": method,
            "password": password,
            "network": "tcp",
            "tls": "none",
        }

    raise ValueError("صيغة الرابط غير مدعومة. يدعم: vmess://, vless://, trojan://, ss://")


def build_xray_config(
    node: Dict[str, Any],
    socks_host: str = "127.0.0.1",
    socks_port: int = 10808,
    http_host: str = "127.0.0.1",
    http_port: int = 10809,
    dns_server: str = "1.1.1.1",
) -> Dict[str, Any]:
    proto = (node.get("protocol") or "vmess").lower()
    address = node.get("address", "").strip()
    port = int(node.get("port", 443))

    if proto == "vmess":
        outbound: Dict[str, Any] = {
            "protocol": "vmess",
            "tag": "proxy",
            "settings": {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [{
                        "id": node.get("id", "").strip(),
                        "alterId": int(node.get("alter_id", 0)),
                        "security": node.get("security", "auto") or "auto",
                    }],
                }]
            },
        }
    elif proto == "vless":
        user_obj: Dict[str, Any] = {
            "id": node.get("id", "").strip(),
            "encryption": node.get("encryption", "none") or "none",
        }
        flow = (node.get("flow") or "").strip()
        if flow:
            user_obj["flow"] = flow
        outbound = {
            "protocol": "vless",
            "tag": "proxy",
            "settings": {
                "vnext": [{
                    "address": address,
                    "port": port,
                    "users": [user_obj],
                }]
            },
        }
    elif proto == "trojan":
        outbound = {
            "protocol": "trojan",
            "tag": "proxy",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "password": node.get("password", ""),
                }]
            },
        }
    elif proto == "shadowsocks":
        outbound = {
            "protocol": "shadowsocks",
            "tag": "proxy",
            "settings": {
                "servers": [{
                    "address": address,
                    "port": port,
                    "method": node.get("method", "aes-256-gcm"),
                    "password": node.get("password", ""),
                }]
            },
        }
    else:
        raise ValueError(f"Unsupported protocol: {proto}")

    # Stream settings (for vmess / vless / trojan)
    if proto in ("vmess", "vless", "trojan"):
        network = (node.get("network") or "tcp").lower()
        tls = (node.get("tls") or "none").lower()
        sni = (node.get("sni") or "").strip() or address
        host_hdr = (node.get("host") or "").strip() or sni
        path = (node.get("path") or "/").strip() or "/"

        stream: Dict[str, Any] = {"network": network}

        if tls == "tls":
            stream["security"] = "tls"
            tls_settings: Dict[str, Any] = {
                "serverName": sni,
                "allowInsecure": True,
                "fingerprint": (node.get("fp") or "chrome").strip(),
            }
            alpn = (node.get("alpn") or "").strip()
            if alpn:
                tls_settings["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
            stream["tlsSettings"] = tls_settings
        elif tls == "reality":
            stream["security"] = "reality"
            stream["realitySettings"] = {
                "serverName": sni,
                "fingerprint": (node.get("fp") or "chrome").strip(),
                "publicKey": (node.get("pbk") or "").strip(),
                "shortId": (node.get("sid") or "").strip(),
                "spiderX": "/",
            }
        else:
            stream["security"] = "none"

        if network == "ws":
            stream["wsSettings"] = {
                "path": path,
                "headers": {"Host": host_hdr},
            }
        elif network == "httpupgrade":
            stream["httpupgradeSettings"] = {
                "path": path,
                "host": host_hdr,
            }
        elif network == "grpc":
            stream["grpcSettings"] = {
                "serviceName": (node.get("service_name") or "").strip(),
            }
        elif network == "tcp" and (node.get("type") or "none") == "http":
            stream["tcpSettings"] = {
                "header": {
                    "type": "http",
                    "request": {
                        "version": "1.1",
                        "method": "GET",
                        "path": [path],
                        "headers": {
                            "Host": [host_hdr],
                            "Connection": ["keep-alive"],
                        },
                    },
                }
            }

        outbound["streamSettings"] = stream

    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": [dns_server or "1.1.1.1", "8.8.8.8"]},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": int(socks_port),
                "listen": socks_host,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
            {
                "tag": "http-in",
                "port": int(http_port),
                "listen": http_host,
                "protocol": "http",
                "settings": {},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            },
        ],
        "outbounds": [
            outbound,
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
    }


def find_xray_binary() -> Optional[str]:
    """Looks for xray.exe / v2ray.exe in bin/, app folder, or PATH."""
    base_dir = os.path.dirname(os.path.abspath(sys.argv[0]))
    names = ["xray.exe", "v2ray.exe", "xray", "v2ray"]
    candidates = []
    for n in names:
        candidates.append(os.path.join(base_dir, "bin", n))
        candidates.append(os.path.join(base_dir, n))
        candidates.append(os.path.join(os.getcwd(), "bin", n))
        candidates.append(os.path.join(os.getcwd(), n))

    for c in candidates:
        if os.path.isfile(c):
            return c

    import shutil
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    return None


class XrayRunner:
    def __init__(self, log_cb: LogCallback):
        self.log_cb = log_cb
        self._proc: Optional[subprocess.Popen] = None
        self._tmp_config: Optional[str] = None

    def start(self, config_dict: Dict[str, Any], binary_path: str = "") -> Tuple[bool, str]:
        exe = binary_path.strip() if binary_path.strip() else (find_xray_binary() or "")
        if not exe or not os.path.isfile(exe):
            return (
                False,
                "لم يتم العثور على xray.exe أو v2ray.exe. ضعه داخل مجلد bin بجانب البرنامج أو حدد مساره من الإعدادات.",
            )

        fd, tmp_path = tempfile.mkstemp(prefix="pct_xray_", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config_dict, f, indent=2)
        self._tmp_config = tmp_path

        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform.startswith("win") else 0
        try:
            self._proc = subprocess.Popen(
                [exe, "run", "-c", tmp_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=creationflags,
            )
        except Exception:
            try:
                self._proc = subprocess.Popen(
                    [exe, "-config", tmp_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    creationflags=creationflags,
                )
            except Exception as exc:
                self.stop()
                return False, f"فشل تشغيل Xray/V2Ray: {exc}"

        threading.Thread(target=self._read_output, daemon=True).start()
        return True, f"تم تشغيل Core: {os.path.basename(exe)}"

    def _read_output(self) -> None:
        if not self._proc or not self._proc.stdout:
            return
        for line in self._proc.stdout:
            line = line.strip()
            if line:
                level = "WARN" if "warning" in line.lower() else ("ERROR" if "error" in line.lower() or "failed" in line.lower() else "INFO")
                self.log_cb(f"[Xray] {line}", level)

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def stop(self) -> None:
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

        if self._tmp_config and os.path.isfile(self._tmp_config):
            try:
                os.remove(self._tmp_config)
            except Exception:
                pass
            self._tmp_config = None
