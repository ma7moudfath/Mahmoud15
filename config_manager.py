import base64
import hashlib
import json
import os
from typing import Any, Dict

DEFAULT_CONFIG: Dict[str, Any] = {
    "profile_name": "Default",
    "engine_type": "SSH",  # "SSH" or "V2RAY"
    # SSH settings
    "mode": "SSH + HTTP Payload",
    "ssh_host": "",
    "ssh_port": 22,
    "ssh_user": "",
    "ssh_pass": "",
    "use_proxy": False,
    "proxy_host": "",
    "proxy_port": 8080,
    "sni": "",
    "payload": "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
    "ws_path": "/",
    # V2Ray / Xray settings
    "v2ray_protocol": "vless",
    "v2ray_uri": "",
    "v2ray_address": "",
    "v2ray_port": 443,
    "v2ray_id": "",
    "v2ray_password": "",
    "v2ray_method": "aes-256-gcm",
    "v2ray_network": "ws",
    "v2ray_tls": "tls",
    "v2ray_sni": "",
    "v2ray_host": "",
    "v2ray_path": "/",
    "v2ray_flow": "",
    "v2ray_fp": "chrome",
    "v2ray_pbk": "",
    "v2ray_sid": "",
    "v2ray_service_name": "",
    "xray_path": "",
    # Local Proxy & Network
    "local_socks_host": "127.0.0.1",
    "local_socks_port": 10808,
    "local_http_host": "127.0.0.1",
    "local_http_port": 10809,
    "enable_socks": True,
    "enable_http_proxy": True,
    "auto_sys_proxy": False,
    "dns_server": "1.1.1.1",
    "connect_timeout": 15,
    "keepalive_interval": 10,
    "auto_reconnect": True,
    "custom_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
}

LOCK_MAGIC = "PCT2:"


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def save_config(path: str, config: Dict[str, Any], lock_password: str = "") -> None:
    payload = json.dumps(config, ensure_ascii=False, indent=2).encode("utf-8")
    if lock_password:
        key = hashlib.sha256(lock_password.encode("utf-8")).digest()
        encoded = base64.b64encode(_xor_bytes(payload, key)).decode("ascii")
        content = LOCK_MAGIC + encoded
    else:
        content = payload.decode("utf-8")

    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def load_config(path: str, lock_password: str = "") -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read().strip()

    if raw.startswith(LOCK_MAGIC) or raw.startswith("PCT1:"):
        if not lock_password:
            raise ValueError("LOCKED_CONFIG")
        key = hashlib.sha256(lock_password.encode("utf-8")).digest()
        enc = base64.b64decode(raw[5:].encode("ascii"))
        dec = _xor_bytes(enc, key).decode("utf-8")
        data = json.loads(dec)
    else:
        data = json.loads(raw)

    merged = dict(DEFAULT_CONFIG)
    merged.update(data)
    return merged


def get_app_last_config_path() -> str:
    home = os.path.expanduser("~")
    folder = os.path.join(home, ".pycustom_tunnel")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "last_config_v2.pct")
