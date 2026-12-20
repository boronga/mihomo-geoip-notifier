#!/usr/bin/env python3
"""
Clash Verge Google Exit IP & GeoIP Notifier

Monitors Clash Verge Rev (Mihomo) routing changes for Google traffic without
modifying any Clash configuration, probes Google Maps GeoIP (matching incognito
Google Search footer localization) and exit IP (Google STUN + same-leaf HTTPS
fallback), and presents live status in the Windows system tray or macOS menu bar.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
import glob
import http.client
import io
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Optional
import urllib.error
import urllib.parse
import urllib.request


# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

APP_NAME = "Clash Verge Google IP Notifier"
WINDOW_CLASS_NAME = "ClashVergeGoogleIpNotifierWindow"
DEFAULT_TARGET_DOMAIN = "www.google.com"
CLOUDFLARE_PROBE_DOMAIN = "www.cloudflare.com"

POLL_INTERVAL_SEC = 1.0
RULES_REFRESH_SEC = 12.0
DEBOUNCE_SEC = 0.6
INITIAL_DELAY_SEC = 0.3
DISCONNECTED_RETRY_SEC = 2.0

STUN_HOSTS = ("stun.l.google.com", "stun1.l.google.com")
STUN_PORT = 19302
STUN_MAGIC_COOKIE = 0x2112A442

GOOGLE_MAPS_URL = "https://www.google.com/maps?hl=zh-CN"
YOUTUBE_URL = "https://www.youtube.com/?hl=zh-CN"
GOOGLE_SEARCH_URL = "https://www.google.com/search?q=my+ip&hl=zh-CN"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
ANON_SOCS_COOKIE = "SOCS=CAESHAgBEhJnd3NfMjAyNDAxMDEtMF9SQzEaAnpoIAEaBgiA_LyaBg"

BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "notifier.log"
PID_PATH = BASE_DIR / "notifier.pid"

COUNTRY_NAMES_ZH: dict[str, str] = {
    "AE": "阿联酋",
    "AR": "阿根廷",
    "AT": "奥地利",
    "AU": "澳大利亚",
    "BE": "比利时",
    "BG": "保加利亚",
    "BR": "巴西",
    "CA": "加拿大",
    "CH": "瑞士",
    "CL": "智利",
    "CN": "中国",
    "CO": "哥伦比亚",
    "CZ": "捷克",
    "DE": "德国",
    "DK": "丹麦",
    "EE": "爱沙尼亚",
    "EG": "埃及",
    "ES": "西班牙",
    "FI": "芬兰",
    "FR": "法国",
    "GB": "英国",
    "GR": "希腊",
    "HK": "中国香港",
    "HU": "匈牙利",
    "ID": "印度尼西亚",
    "IE": "爱尔兰",
    "IL": "以色列",
    "IN": "印度",
    "IS": "冰岛",
    "IT": "意大利",
    "JP": "日本",
    "KH": "柬埔寨",
    "KR": "韩国",
    "KZ": "哈萨克斯坦",
    "LU": "卢森堡",
    "LV": "拉脱维亚",
    "MO": "中国澳门",
    "MX": "墨西哥",
    "MY": "马来西亚",
    "NG": "尼日利亚",
    "NL": "荷兰",
    "NO": "挪威",
    "NZ": "新西兰",
    "PE": "秘鲁",
    "PH": "菲律宾",
    "PK": "巴基斯坦",
    "PL": "波兰",
    "PT": "葡萄牙",
    "RO": "罗马尼亚",
    "RU": "俄罗斯",
    "SA": "沙特阿拉伯",
    "SE": "瑞典",
    "SG": "新加坡",
    "TH": "泰国",
    "TR": "土耳其",
    "TW": "中国台湾",
    "UA": "乌克兰",
    "US": "美国",
    "VN": "越南",
    "ZA": "南非",
}

BUILTIN_LEAF_TARGETS = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS"})
GENERIC_FALLBACK_GROUPS = (
    "Proxy",
    "PROXY",
    "Proxies",
    "节点选择",
    "选择节点",
    "手动切换",
    "Select",
    "Auto",
    "GLOBAL",
)


# ---------------------------------------------------------------------------
# Logging & Helpers
# ---------------------------------------------------------------------------

logger = logging.getLogger("google_ip_notifier")


def setup_logging(debug: bool = False, console: bool = False) -> None:
    """Configure rotating file logging and optional stderr logging."""
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    try:
        fh = RotatingFileHandler(
            LOG_PATH,
            maxBytes=1_000_000,
            backupCount=2,
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass

    if console or debug:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        logger.addHandler(sh)


def truncate_text(text: str, max_len: int) -> str:
    """Truncate text cleanly to fit OS tray/tooltip limits."""
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return text[: max_len - 1] + "…"


def country_flag_emoji(code: str) -> str:
    """Convert an ISO alpha-2 code into a Unicode regional indicator flag."""
    c = (code or "").strip().upper()
    if len(c) != 2 or not c.isascii() or not c.isalpha():
        return ""
    return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))


def clean_geo_segment(value: str) -> str:
    """Normalize multilingual geo segments (e.g. Nominatim 'A;B' strings)."""
    if not value:
        return ""
    first = value.split(";")[0].strip()
    return first


def format_location(parts: list[str], gl: str = "") -> str:
    """Deduplicate and join geographic hierarchy parts cleanly."""
    cleaned: list[str] = []
    for raw in parts:
        seg = clean_geo_segment(raw)
        if not seg:
            continue
        if seg in cleaned:
            continue
        if cleaned and seg in cleaned[-1]:
            continue
        cleaned.append(seg)
    if cleaned:
        return " ".join(cleaned)
    gl_up = (gl or "").strip().upper()
    if gl_up:
        return COUNTRY_NAMES_ZH.get(gl_up, gl_up)
    return ""


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class RouteInfo:
    mode: str
    chain: list[str]
    leaf: str
    udp: Optional[bool] = None
    node_type: str = ""
    tun_enabled: bool = False
    sysproxy_enabled: bool = False
    mixed_port: int = 0
    http_port: int = 0
    socks_port: int = 0
    auth: Optional[tuple[str, str]] = None

    @property
    def chain_display(self) -> str:
        return " → ".join(self.chain) if self.chain else self.leaf

    @property
    def use_clash_http_proxy(self) -> bool:
        return (
            (not self.tun_enabled)
            and (self.http_port > 0)
            and (self.sysproxy_enabled or self.leaf != "DIRECT")
        )

    @property
    def use_clash_socks_udp(self) -> bool:
        return (
            (not self.tun_enabled)
            and (self.socks_port > 0)
            and (self.sysproxy_enabled or self.leaf != "DIRECT")
        )

    @property
    def transport_label(self) -> str:
        if self.tun_enabled:
            return "TUN"
        if self.use_clash_http_proxy:
            return f"ClashProxy(:{self.http_port})"
        return "SystemDirect"

    @property
    def state_key(self) -> tuple[str, bool, bool, str]:
        return (self.mode, self.tun_enabled, self.sysproxy_enabled, self.leaf)


@dataclass
class ProbeResult:
    timestamp: str
    route: RouteInfo
    google_gl: str = ""
    google_location: str = ""
    lat: Optional[float] = None
    lng: Optional[float] = None
    exit_ip: str = ""
    ip_source: str = ""
    ip_note: str = ""
    is_cn_warning: bool = False
    error: str = ""
    geo_source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "mode": self.route.mode,
            "google_route": self.route.chain_display,
            "leaf": self.route.leaf,
            "tun": self.route.tun_enabled,
            "sysproxy": self.route.sysproxy_enabled,
            "transport": self.route.transport_label,
            "udp": self.route.udp,
            "google_gl": self.google_gl,
            "google_location": self.google_location,
            "lat": self.lat,
            "lng": self.lng,
            "exit_ip": self.exit_ip,
            "ip_source": self.ip_source,
            "ip_note": self.ip_note,
            "geo_source": self.geo_source,
            "is_cn_warning": self.is_cn_warning,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Clash Verge Rev / Mihomo IPC Client
# ---------------------------------------------------------------------------


class MihomoError(RuntimeError):
    """Transport or protocol error talking to Mihomo controller."""


class ProxyNotFoundError(MihomoError):
    """Raised when Mihomo returns HTTP 404 for a proxy/group name."""


class _BytesSocketAdapter:
    """Adapts raw HTTP response bytes so http.client.HTTPResponse parses chunked encoding."""

    def __init__(self, raw: bytes) -> None:
        self._bio = io.BytesIO(raw)

    def makefile(self, mode: str, buffering: Optional[int] = None) -> io.BytesIO:
        return self._bio

    def close(self) -> None:
        pass


def find_clash_verge_config_dir() -> Optional[Path]:
    """Locate the default Clash Verge Rev user data directory."""
    candidates: list[Path] = []
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev")
        candidates.append(
            Path.home() / "AppData/Roaming/io.github.clash-verge-rev.clash-verge-rev"
        )
    elif sys.platform == "darwin":
        candidates.append(
            Path.home()
            / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
        )
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            candidates.append(Path(xdg) / "io.github.clash-verge-rev.clash-verge-rev")
        candidates.append(
            Path.home() / ".config/io.github.clash-verge-rev.clash-verge-rev"
        )

    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def find_flclash_config_dir() -> Optional[Path]:
    """Locate the default FlClash user data directory."""
    candidates: list[Path] = []
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "com.follow/clash")
        candidates.append(Path.home() / "AppData/Roaming/com.follow/clash")
    elif sys.platform == "darwin":
        candidates.append(
            Path.home() / "Library/Application Support/com.follow/clash"
        )
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg:
            candidates.append(Path(xdg) / "com.follow/clash")
        candidates.append(Path.home() / ".config/com.follow/clash")

    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _normalize_controller_host_port(ctrl: str) -> str:
    ctrl = str(ctrl or "").strip()
    if not ctrl:
        return ""
    scheme, separator, address = ctrl.partition("://")
    prefix = ""
    if separator:
        if scheme.lower() not in ("http", "https"):
            return ""
        if scheme.lower() == "https":
            prefix = "https://"
        ctrl = address
    ctrl = ctrl.rstrip("/")
    if not ctrl or any(char in ctrl for char in "@/?#"):
        return ""
    if ctrl.startswith(":"):
        ctrl = "127.0.0.1" + ctrl
    elif ctrl.startswith("0.0.0.0:"):
        ctrl = "127.0.0.1:" + ctrl.split(":", 1)[1]
    return prefix + ctrl


def parse_flclash_config(config_dir: Optional[Path]) -> dict[str, Any]:
    """Extract controller and auth settings from FlClash shared_preferences.json and config.yaml."""
    info = parse_clash_config_yaml(config_dir)
    if not config_dir:
        return info

    prefs_file = config_dir / "shared_preferences.json"
    if prefs_file.is_file():
        try:
            raw = json.loads(prefs_file.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(raw, dict):
                return info
            fcfg_raw = raw.get("flutter.config")
            fcfg = json.loads(fcfg_raw) if isinstance(fcfg_raw, str) else fcfg_raw
            if isinstance(fcfg, dict):
                patch = fcfg.get("patchClashConfig")
                if isinstance(patch, dict):
                    ec = str(patch.get("external-controller") or "").strip()
                    sec = str(patch.get("secret") or "").strip()
                    if ec:
                        info["external-controller"] = ec
                    if sec:
                        info["secret"] = sec
        except (OSError, ValueError, TypeError):
            pass
    return info


def parse_clash_config_yaml(config_dir: Optional[Path]) -> dict[str, Any]:
    """Extract controller and auth settings from Mihomo config.yaml without PyYAML."""
    info: dict[str, Any] = {
        "external-controller": "",
        "secret": "",
        "external-controller-pipe": "",
        "external-controller-unix": "",
        "authentication": [],
    }
    if not config_dir:
        return info
    cfg_file = config_dir / "config.yaml"
    if not cfg_file.is_file():
        return info

    try:
        text = cfg_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return info

    in_auth = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if not raw_line[0].isspace():
            in_auth = False
            m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip()
            # Strip inline comments outside quotes
            if val and not (val.startswith("'") or val.startswith('"')):
                val = val.split("#", 1)[0].strip()
            val = val.strip("\"'")
            if key in info and key != "authentication":
                info[key] = val
            elif key == "authentication":
                in_auth = True
        elif in_auth and stripped.startswith("-"):
            entry = stripped[1:].strip().strip("\"'")
            if ":" in entry:
                info["authentication"].append(entry)

    return info


_VERGE_SYSPROXY_CACHE: tuple[str, int, bool] = ("", -1, False)


def is_system_proxy_enabled_for_clash(http_port: int) -> bool:
    """Check whether OS system proxy is active and points to local Clash."""
    global _VERGE_SYSPROXY_CACHE

    if sys.platform == "win32":
        import winreg

        reg_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                proxy_enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
                if int(proxy_enable) != 1:
                    return False
                proxy_server, _ = winreg.QueryValueEx(key, "ProxyServer")
        except (OSError, ValueError, TypeError):
            return False

        server_l = str(proxy_server or "").lower()
        is_local = "127.0.0.1" in server_l or "localhost" in server_l
        if http_port > 0:
            return f":{http_port}" in server_l and is_local
        return is_local

    if sys.platform == "darwin":
        cfg_dir = find_clash_verge_config_dir()
        if not cfg_dir:
            return False
        verge_yaml = cfg_dir / "verge.yaml"
        try:
            st = verge_yaml.stat()
            cache_key = str(verge_yaml)
            if (
                _VERGE_SYSPROXY_CACHE[0] == cache_key
                and _VERGE_SYSPROXY_CACHE[1] == st.st_mtime_ns
            ):
                return _VERGE_SYSPROXY_CACHE[2]
            text = verge_yaml.read_text(encoding="utf-8", errors="replace")
            enabled = False
            for line in text.splitlines():
                m = re.match(
                    r"^\s*enable_system_proxy\s*:\s*(true|false)\b",
                    line,
                    re.IGNORECASE,
                )
                if m:
                    enabled = m.group(1).lower() == "true"
                    break
            _VERGE_SYSPROXY_CACHE = (cache_key, st.st_mtime_ns, enabled)
            return enabled
        except OSError:
            return False

    return False


def _init_win32_pipe_api():
    import ctypes
    import ctypes.wintypes as wt

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.argtypes = [
        wt.LPCWSTR,
        wt.DWORD,
        wt.DWORD,
        ctypes.c_void_p,
        wt.DWORD,
        wt.DWORD,
        wt.HANDLE,
    ]
    k32.CreateFileW.restype = wt.HANDLE
    k32.WaitNamedPipeW.argtypes = [wt.LPCWSTR, wt.DWORD]
    k32.WaitNamedPipeW.restype = wt.BOOL
    k32.WriteFile.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = wt.BOOL
    k32.ReadFile.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(wt.DWORD),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = wt.BOOL
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.CloseHandle.restype = wt.BOOL
    return ctypes, wt, k32


class MihomoClient:
    """Thread-safe cross-platform Mihomo REST client (Named Pipe / Unix Socket / TCP)."""

    def __init__(self, timeout: float = 4.0) -> None:
        self.timeout = timeout
        self._lock = threading.Lock()
        self._transport: Optional[tuple[str, str, str, str, Optional[tuple[str, str]]]] = None
        self._secret: str = ""
        self._yaml_auth: Optional[tuple[str, str]] = None
        self._client_name: str = ""
        self._last_priority_check: float = 0.0
        self._win_api = _init_win32_pipe_api() if sys.platform == "win32" else None

    @property
    def yaml_auth(self) -> Optional[tuple[str, str]]:
        return self._yaml_auth

    @property
    def client_name(self) -> str:
        return self._client_name

    @staticmethod
    def _extract_auth(cfg: dict[str, Any]) -> Optional[tuple[str, str]]:
        auth_list = cfg.get("authentication") or []
        if auth_list and ":" in auth_list[0]:
            user_part, pass_part = auth_list[0].split(":", 1)
            return (user_part, pass_part)
        return None

    def _discover_endpoints(
        self,
    ) -> list[tuple[str, str, str, str, Optional[tuple[str, str]]]]:
        """Discover Mihomo controller endpoints with default priority: FlClash > Clash Verge."""
        endpoints: list[tuple[str, str, str, str, Optional[tuple[str, str]]]] = []
        seen: set[tuple[str, str, str]] = set()

        def add(
            client_name: str,
            kind: str,
            target: str,
            secret: str,
            yaml_auth: Optional[tuple[str, str]],
        ) -> None:
            key = (client_name, kind, target)
            if target and key not in seen:
                seen.add(key)
                endpoints.append((client_name, kind, target, secret, yaml_auth))

        # 1. FlClash (highest priority when both clients exist)
        fl_dir = find_flclash_config_dir()
        if fl_dir:
            fl_cfg = parse_flclash_config(fl_dir)
            fl_secret = str(fl_cfg.get("secret") or "")
            fl_auth = self._extract_auth(fl_cfg)
            fl_ctrl = _normalize_controller_host_port(
                str(fl_cfg.get("external-controller") or "")
            )
            if fl_ctrl:
                add("flclash", "tcp", fl_ctrl, fl_secret, fl_auth)

        # 2. Clash Verge Rev
        cfg_dir = find_clash_verge_config_dir()
        cfg = parse_clash_config_yaml(cfg_dir)
        verge_secret = str(cfg.get("secret") or "")
        verge_auth = self._extract_auth(cfg)

        if sys.platform == "win32":
            try:
                pipes = [
                    name
                    for name in os.listdir(r"\\.\pipe")
                    if "verge-mihomo" in name.lower()
                ]
                # Prefer production service pipe over sidecar/other pipes
                pipes.sort(
                    key=lambda n: (
                        0 if "production" in n.lower() else 1,
                        0 if "sidecar" in n.lower() else 1,
                        n.lower(),
                    )
                )
                for name in pipes:
                    add("clash-verge", "pipe", r"\\.\pipe\\" + name, verge_secret, verge_auth)
            except OSError:
                pass
            add(
                "clash-verge",
                "pipe",
                str(cfg.get("external-controller-pipe") or ""),
                verge_secret,
                verge_auth,
            )
        else:
            add(
                "clash-verge",
                "unix",
                str(cfg.get("external-controller-unix") or ""),
                verge_secret,
                verge_auth,
            )
            for sock_path in sorted(glob.glob("/tmp/verge/verge-mihomo*.sock")):
                add("clash-verge", "unix", sock_path, verge_secret, verge_auth)

        configured_ctrl = str(cfg.get("external-controller") or "").strip()
        ctrl = _normalize_controller_host_port(configured_ctrl or "127.0.0.1:9097")
        if ctrl:
            add("clash-verge", "tcp", ctrl, verge_secret, verge_auth)

        return endpoints

    def _request_pipe(
        self, pipe_path: str, endpoint: str, secret: str
    ) -> tuple[int, bytes]:
        ctypes, wt, k32 = self._win_api
        invalid = ctypes.c_void_p(-1).value
        handle = k32.CreateFileW(
            pipe_path, 0xC0000000, 0, None, 3, 0, None
        )
        if handle == invalid:
            err = ctypes.GetLastError()
            if err == 231:  # ERROR_PIPE_BUSY
                k32.WaitNamedPipeW(pipe_path, 1500)
                handle = k32.CreateFileW(
                    pipe_path, 0xC0000000, 0, None, 3, 0, None
                )
            if handle == invalid:
                raise MihomoError(f"Pipe open failed ({ctypes.GetLastError()}): {pipe_path}")

        try:
            headers = [
                f"GET {endpoint} HTTP/1.1",
                "Host: localhost",
                "Connection: close",
            ]
            if secret:
                headers.append(f"Authorization: Bearer {secret}")
            req_bytes = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8")

            written = wt.DWORD(0)
            ok = k32.WriteFile(
                handle, req_bytes, len(req_bytes), ctypes.byref(written), None
            )
            if not ok:
                raise MihomoError(f"Pipe write failed ({ctypes.GetLastError()})")

            chunks: list[bytes] = []
            buf = ctypes.create_string_buffer(65536)
            read_n = wt.DWORD(0)
            while True:
                ok = k32.ReadFile(handle, buf, 65536, ctypes.byref(read_n), None)
                if ok:
                    if read_n.value == 0:
                        break
                    chunks.append(buf.raw[: read_n.value])
                else:
                    err = ctypes.GetLastError()
                    if err in (109, 232) and chunks:  # ERROR_BROKEN_PIPE / ERROR_NO_DATA
                        break
                    raise MihomoError(f"Pipe read failed ({err})")
        finally:
            k32.CloseHandle(handle)

        raw = b"".join(chunks)
        if not raw:
            raise MihomoError("Empty response from named pipe")
        resp = http.client.HTTPResponse(_BytesSocketAdapter(raw))
        resp.begin()
        return resp.status, resp.read()

    def _request_unix(
        self, sock_path: str, endpoint: str, secret: str
    ) -> tuple[int, bytes]:
        if not hasattr(socket, "AF_UNIX"):
            raise MihomoError("AF_UNIX not supported on this platform")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(sock_path)
            headers = [
                f"GET {endpoint} HTTP/1.1",
                "Host: localhost",
                "Connection: close",
            ]
            if secret:
                headers.append(f"Authorization: Bearer {secret}")
            req_bytes = ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8")
            sock.sendall(req_bytes)
            resp = http.client.HTTPResponse(sock)
            resp.begin()
            return resp.status, resp.read()
        except OSError as exc:
            raise MihomoError(f"Unix socket error ({sock_path}): {exc}") from exc
        finally:
            sock.close()

    def _request_tcp(
        self, host_port: str, endpoint: str, secret: str
    ) -> tuple[int, bytes]:
        use_tls = host_port.startswith("https://")
        if use_tls:
            host_port = host_port[len("https://") :]
        if ":" in host_port:
            host, port_str = host_port.rsplit(":", 1)
            port = int(port_str)
        else:
            host, port = host_port, 443 if use_tls else 9097
        connection = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
        conn = connection(host, port, timeout=self.timeout)
        try:
            headers = {"Connection": "close"}
            if secret:
                headers["Authorization"] = f"Bearer {secret}"
            conn.request("GET", endpoint, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        except OSError as exc:
            raise MihomoError(f"TCP controller error ({host_port}): {exc}") from exc
        finally:
            conn.close()

    def _perform_raw(
        self,
        transport: tuple[str, str, str, str, Optional[tuple[str, str]]],
        endpoint: str,
    ) -> tuple[int, bytes]:
        _, kind, target, secret, _ = transport
        if kind == "pipe":
            return self._request_pipe(target, endpoint, secret)
        if kind == "unix":
            return self._request_unix(target, endpoint, secret)
        if kind == "tcp":
            return self._request_tcp(target, endpoint, secret)
        raise MihomoError(f"Unknown transport kind: {kind}")

    @staticmethod
    def _is_endpoint_actively_routing(cfg_data: dict[str, Any]) -> bool:
        tun = cfg_data.get("tun")
        if isinstance(tun, dict) and bool(tun.get("enable")):
            return True
        http_port = int(cfg_data.get("mixed-port") or cfg_data.get("port") or 0)
        if http_port > 0 and is_system_proxy_enabled_for_clash(http_port):
            return True
        return False

    def _apply_transport_locked(
        self, ep: tuple[str, str, str, str, Optional[tuple[str, str]]]
    ) -> None:
        changed = self._transport is None or self._transport[:3] != ep[:3]
        self._transport = ep
        self._client_name = ep[0]
        self._secret = ep[3]
        self._yaml_auth = ep[4]
        self._last_priority_check = time.monotonic()
        if changed:
            logger.info(
                "Connected to Mihomo controller [%s] via %s", ep[0], ep[1]
            )

    def connect(self) -> tuple[str, str]:
        """Discover and verify a working Mihomo IPC endpoint."""
        with self._lock:
            ep = self._connect_locked()
            return (ep[1], ep[2])

    def request_json(self, endpoint: str) -> Any:
        """Perform a GET request returning decoded JSON, auto-reconnecting once on error."""
        with self._lock:
            if self._transport is None:
                self._transport = self._connect_locked()
            elif (
                endpoint == "/configs"
                and time.monotonic() - self._last_priority_check >= 15.0
            ):
                previous = self._transport
                try:
                    self._connect_locked()
                except MihomoError:
                    self._transport = previous
                    self._last_priority_check = time.monotonic()
            try:
                status, body = self._perform_raw(self._transport, endpoint)
            except MihomoError:
                self._transport = self._connect_locked()
                status, body = self._perform_raw(self._transport, endpoint)

        if status == 404:
            raise ProxyNotFoundError(f"Not found: {endpoint}")
        if status >= 400:
            raise MihomoError(f"Mihomo HTTP {status} for {endpoint}")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MihomoError(f"Invalid JSON from {endpoint}: {exc}") from exc

    def _connect_locked(
        self,
    ) -> tuple[str, str, str, str, Optional[tuple[str, str]]]:
        endpoints = self._discover_endpoints()
        last_err: Optional[Exception] = None
        first_reachable: Optional[
            tuple[str, str, str, str, Optional[tuple[str, str]]]
        ] = None
        checked_clients: set[str] = set()

        for ep in endpoints:
            client_name = ep[0]
            if client_name in checked_clients:
                continue
            try:
                status, body = self._perform_raw(ep, "/configs")
                if status == 200 and body:
                    checked_clients.add(client_name)
                    if first_reachable is None:
                        first_reachable = ep
                    try:
                        cfg_data = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        cfg_data = {}
                    if isinstance(cfg_data, dict) and self._is_endpoint_actively_routing(
                        cfg_data
                    ):
                        self._apply_transport_locked(ep)
                        return ep
                    continue
                last_err = MihomoError(f"HTTP {status} from {client_name} via {ep[1]}")
            except Exception as exc:
                last_err = exc

        if first_reachable is not None:
            self._apply_transport_locked(first_reachable)
            return first_reachable

        self._transport = None
        raise MihomoError(f"Unable to connect to Mihomo controller: {last_err}")

    def get_configs(self) -> dict[str, Any]:
        data = self.request_json("/configs")
        return data if isinstance(data, dict) else {}

    def get_rules(self) -> list[dict[str, Any]]:
        data = self.request_json("/rules")
        rules = data.get("rules", []) if isinstance(data, dict) else []
        return rules if isinstance(rules, list) else []

    def get_proxy(self, name: str) -> dict[str, Any]:
        encoded = urllib.parse.quote(name, safe="")
        data = self.request_json(f"/proxies/{encoded}")
        return data if isinstance(data, dict) else {}

    def get_all_proxies(self) -> dict[str, Any]:
        data = self.request_json("/proxies")
        proxies = data.get("proxies", {}) if isinstance(data, dict) else {}
        return proxies if isinstance(proxies, dict) else {}


# ---------------------------------------------------------------------------
# Generic Rule Matching & Route Chain Resolution
# ---------------------------------------------------------------------------

_EXCLUDE_RULESET_TOKENS = frozenset(
    {
        "cn",
        "china",
        "direct",
        "lan",
        "private",
        "reject",
        "ad",
        "ads",
        "advertising",
        "block",
        "cncidr",
        "lancidr",
        "applications",
        "apple",
        "icloud",
        "microsoft",
        "telegram",
        "github",
        "gitlab",
        "atlassian",
        "youtube",
        "netflix",
        "disney",
        "tiktok",
        "steam",
        "ai",
        "openai",
        "claude",
        "spotify",
        "twitter",
        "facebook",
        "instagram",
        "games",
        "game",
        "hk",
        "broker",
    }
)
_OVERSEAS_RULESET_TOKENS = frozenset(
    {"gfw", "proxy", "global", "overseas", "foreign", "international", "intl"}
)


def _tokenize_payload(payload: str) -> set[str]:
    return {tok for tok in re.split(r"[-_./\s]+", payload.lower()) if tok}


def _host_family(host: str) -> str:
    h = host.lower()
    if "google" in h or "gstatic" in h or "googleapis" in h:
        return "google"
    if "cloudflare" in h:
        return "cloudflare"
    return "other"


def _geosite_matches(payload_l: str, host: str) -> bool:
    if payload_l in ("cn", "private", "geolocation-cn", "google-cn", "google@cn"):
        return False
    if payload_l.startswith("category-ads") or payload_l in ("ads", "ad"):
        return False
    family = _host_family(host)
    if family == "google" and payload_l == "google":
        return True
    if family == "cloudflare" and payload_l == "cloudflare":
        return True
    if payload_l == "geolocation-!cn":
        return True
    return False


def _ruleset_matches(payload_l: str, host: str) -> bool:
    tokens = _tokenize_payload(payload_l)
    has_not_cn = "!cn" in payload_l or "noncn" in payload_l or "notcn" in payload_l
    if not has_not_cn:
        if "google-cn" in payload_l or "google_cn" in payload_l:
            return False
        if tokens & _EXCLUDE_RULESET_TOKENS:
            return False

    family = _host_family(host)
    if family == "google" and ("google" in tokens or payload_l == "google"):
        return True
    if family == "cloudflare" and ("cloudflare" in tokens or payload_l == "cloudflare"):
        return True
    if has_not_cn or (tokens & _OVERSEAS_RULESET_TOKENS):
        return True
    return False


def _wildcard_to_regex(pattern: str) -> str:
    # Support Clash DomainWildcard (* single label, + multi-label, +. domain+subdomains)
    if pattern.startswith("+."):
        rest = re.escape(pattern[2:])
        return rf"^(?:.+\.)?{rest}$"
    out = ["^"]
    for ch in pattern:
        if ch == "*":
            out.append(r"[^.]+")
        elif ch == "+":
            out.append(r".+")
        elif ch == "?":
            out.append(r"[^.]")
        else:
            out.append(re.escape(ch))
    out.append("$")
    return "".join(out)


def match_rule_target(rules: list[dict[str, Any]], target_host: str) -> Optional[str]:
    """Match a target domain against Mihomo /rules in priority order."""
    host = target_host.lower().strip(".")
    for rule in rules:
        extra = rule.get("extra")
        if isinstance(extra, dict) and extra.get("disabled"):
            continue

        rtype = str(rule.get("type") or "")
        payload = str(rule.get("payload") or "")
        proxy = str(rule.get("proxy") or "")
        if not proxy:
            continue

        payload_l = payload.lower().strip()

        if rtype == "Domain":
            if host == payload_l:
                return proxy
        elif rtype == "DomainSuffix":
            suf = payload_l.lstrip(".")
            if suf and (host == suf or host.endswith("." + suf)):
                return proxy
        elif rtype == "DomainKeyword":
            if payload_l and payload_l in host:
                return proxy
        elif rtype == "DomainRegex":
            try:
                if payload and re.search(payload, host, re.IGNORECASE):
                    return proxy
            except re.error:
                continue
        elif rtype == "DomainWildcard":
            try:
                if payload_l and re.match(_wildcard_to_regex(payload_l), host):
                    return proxy
            except re.error:
                continue
        elif rtype == "GeoSite":
            if _geosite_matches(payload_l, host):
                return proxy
        elif rtype == "RuleSet":
            if _ruleset_matches(payload_l, host):
                return proxy
        elif rtype in ("Match", "Final"):
            return proxy

    return None


def pick_fallback_group(client: MihomoClient) -> str:
    """Generic fallback when no rule matched, avoiding hardcoded personal group names."""
    try:
        proxies = client.get_all_proxies()
    except MihomoError:
        return "GLOBAL"

    for name in GENERIC_FALLBACK_GROUPS:
        entry = proxies.get(name)
        if isinstance(entry, dict) and "all" in entry:
            return name

    for name, entry in proxies.items():
        if name in BUILTIN_LEAF_TARGETS or name in ("GLOBAL", "COMPATIBLE"):
            continue
        if isinstance(entry, dict) and entry.get("type") == "Selector" and "all" in entry:
            return name

    if "GLOBAL" in proxies:
        return "GLOBAL"
    return "DIRECT"


def resolve_route_chain(
    client: MihomoClient,
    cfg: dict[str, Any],
    rules: list[dict[str, Any]],
    target_host: str = DEFAULT_TARGET_DOMAIN,
    override_group: Optional[str] = None,
) -> RouteInfo:
    """Resolve the full proxy chain and final leaf node for target_host."""
    mode = str(cfg.get("mode") or "rule").lower()
    tun_cfg = cfg.get("tun") if isinstance(cfg.get("tun"), dict) else {}
    tun_enabled = bool(tun_cfg.get("enable", False))

    mixed_port = int(cfg.get("mixed-port") or 0)
    port = int(cfg.get("port") or 0)
    socks_port = int(cfg.get("socks-port") or 0)
    http_port = mixed_port or port
    effective_socks_port = mixed_port or socks_port

    auth: Optional[tuple[str, str]] = client.yaml_auth
    cfg_auth = cfg.get("authentication")
    if isinstance(cfg_auth, list) and cfg_auth:
        first = str(cfg_auth[0])
        if ":" in first:
            u, p = first.split(":", 1)
            auth = (u, p)

    sysproxy_enabled = is_system_proxy_enabled_for_clash(http_port)

    base_kwargs = {
        "tun_enabled": tun_enabled,
        "sysproxy_enabled": sysproxy_enabled,
        "mixed_port": mixed_port,
        "http_port": http_port,
        "socks_port": effective_socks_port,
        "auth": auth,
    }

    if mode == "direct":
        return RouteInfo(
            mode=mode,
            chain=["DIRECT"],
            leaf="DIRECT",
            udp=True,
            node_type="Direct",
            **base_kwargs,
        )

    if override_group:
        root = override_group
    elif mode == "global":
        root = "GLOBAL"
    else:
        root = match_rule_target(rules, target_host) or pick_fallback_group(client)

    chain: list[str] = []
    visited: set[str] = set()
    current = root
    leaf_udp: Optional[bool] = None
    leaf_type = ""

    for _ in range(15):
        chain.append(current)
        if current in BUILTIN_LEAF_TARGETS:
            leaf_type = current.title()
            leaf_udp = current == "DIRECT"
            break
        if current in visited:
            break
        visited.add(current)
        try:
            info = client.get_proxy(current)
        except ProxyNotFoundError:
            if len(chain) == 1:
                raise
            break
        leaf_type = str(info.get("type") or "")
        leaf_udp = info.get("udp")
        nxt = info.get("now")
        if not nxt or str(nxt) == current:
            break
        current = str(nxt)

    leaf = chain[-1] if chain else "DIRECT"
    return RouteInfo(
        mode=mode,
        chain=chain,
        leaf=leaf,
        udp=leaf_udp,
        node_type=leaf_type,
        **base_kwargs,
    )


# ---------------------------------------------------------------------------
# Network Probing (Google Maps GeoIP + Reverse Geocode + STUN / HTTPS IP)
# ---------------------------------------------------------------------------


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "OP_IGNORE_UNEXPECTED_EOF"):
        ctx.options |= ssl.OP_IGNORE_UNEXPECTED_EOF
    return ctx


def _build_opener(route: RouteInfo) -> urllib.request.OpenerDirector:
    ctx = _build_ssl_context()
    if not route.use_clash_http_proxy:
        proxy_handler = urllib.request.ProxyHandler({})
    else:
        if route.auth:
            u = urllib.parse.quote(route.auth[0], safe="")
            p = urllib.parse.quote(route.auth[1], safe="")
            proxy_url = f"http://{u}:{p}@127.0.0.1:{route.http_port}"
        else:
            proxy_url = f"http://127.0.0.1:{route.http_port}"
        proxy_handler = urllib.request.ProxyHandler(
            {"http": proxy_url, "https": proxy_url}
        )
    return urllib.request.build_opener(
        proxy_handler, urllib.request.HTTPSHandler(context=ctx)
    )


def _interruptible_sleep(
    seconds: float, is_stale: Optional[Callable[[], bool]] = None
) -> bool:
    """Sleep in small slices; returns True if interrupted by is_stale()."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if is_stale and is_stale():
            return True
        time.sleep(min(0.1, max(0.01, deadline - time.monotonic())))
    return bool(is_stale and is_stale())


def parse_google_maps_html(html: str, final_url: str = "") -> dict[str, Any]:
    """Parse gl country code and (lat, lng) from Google Maps HTML response."""
    lower_url = (final_url or "").lower()
    if (
        "/sorry/" in lower_url
        or "gs_captcha" in html
        or "Our systems have detected unusual traffic" in html
    ):
        return {"error": "Google 返回了人机验证页面"}

    gl = ""
    head_slice = html[:150_000]
    gl_patterns = (
        r'gl(?:=|\\u003d|%3D)([a-zA-Z]{2})(?:\\u0026|&|"|\'|,|\s|$)',
        r'"gl"\s*:\s*"([a-zA-Z]{2})"',
    )
    for pat in gl_patterns:
        m = re.search(pat, head_slice) or re.search(pat, html)
        if m:
            gl = m.group(1).upper()
            break

    lat: Optional[float] = None
    lng: Optional[float] = None
    # Note: Google Maps APP_INITIALIZATION_STATE starts with [[[altitude, lng, lat], ...]
    coord_patterns = (
        r"window\.APP_INITIALIZATION_STATE\s*=\s*\[\[\[\s*[-+]?\d+(?:\.\d+)?\s*,\s*([-+]?\d+(?:\.\d+)?)\s*,\s*([-+]?\d+(?:\.\d+)?)\s*\]",
        r"APP_INITIALIZATION_STATE\s*=\s*\[\[\[[^,\]]+,\s*([-+]?\d+\.\d+)\s*,\s*([-+]?\d+\.\d+)\s*\]",
    )
    for pat in coord_patterns:
        m = re.search(pat, html)
        if m:
            try:
                cand_lng = float(m.group(1))
                cand_lat = float(m.group(2))
                if -90.0 <= cand_lat <= 90.0 and -180.0 <= cand_lng <= 180.0:
                    lat = cand_lat
                    lng = cand_lng
                    break
            except ValueError:
                continue

    return {"gl": gl, "lat": lat, "lng": lng, "error": ""}


def _reverse_geocode_coords(
    opener: urllib.request.OpenerDirector,
    lat: float,
    lng: float,
    gl_hint: str = "",
) -> tuple[str, str]:
    """Reverse-geocode (lat, lng) via BigDataCloud with Nominatim fallback."""
    # 1. BigDataCloud (Chinese locality)
    try:
        bdc_url = (
            "https://api.bigdatacloud.net/data/reverse-geocode-client"
            f"?latitude={lat:.6f}&longitude={lng:.6f}&localityLanguage=zh"
        )
        req = urllib.request.Request(bdc_url, headers={"User-Agent": USER_AGENT})
        with opener.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        cc = str(data.get("countryCode") or gl_hint).upper()
        loc = format_location(
            [
                str(data.get("countryName") or ""),
                str(data.get("principalSubdivision") or ""),
                str(data.get("city") or ""),
                str(data.get("locality") or ""),
            ],
            gl=cc,
        )
        if loc:
            return cc, loc
    except Exception as exc:
        logger.debug("BigDataCloud reverse-geocode failed: %s", exc)

    # 2. Nominatim fallback
    try:
        nom_url = (
            "https://nominatim.openstreetmap.org/reverse"
            f"?format=jsonv2&lat={lat:.6f}&lon={lng:.6f}&accept-language=zh-CN&zoom=10"
        )
        req = urllib.request.Request(
            nom_url,
            headers={"User-Agent": "clash-verge-google-ip-notifier/1.0"},
        )
        with opener.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        addr = data.get("address") if isinstance(data.get("address"), dict) else {}
        cc = str(addr.get("country_code") or gl_hint).upper()
        loc = format_location(
            [
                str(addr.get("country") or ""),
                str(addr.get("state") or ""),
                str(addr.get("city") or addr.get("town") or addr.get("county") or ""),
            ],
            gl=cc,
        )
        if loc:
            return cc, loc
    except Exception as exc:
        logger.debug("Nominatim reverse-geocode failed: %s", exc)

    cc = (gl_hint or "").upper()
    return cc, COUNTRY_NAMES_ZH.get(cc, cc)


def probe_google_maps_geo(
    opener: urllib.request.OpenerDirector,
    is_direct: bool,
    is_stale: Optional[Callable[[], bool]] = None,
) -> dict[str, Any]:
    """Probe Google Maps for gl + coordinates, with retries and YouTube GL fallback."""
    max_attempts = 2 if is_direct else 3
    timeout = 6.5 if is_direct else 8.0
    last_err = ""
    parsed: dict[str, Any] = {}

    for attempt in range(max_attempts):
        if is_stale and is_stale():
            return {"stale": True}
        req = urllib.request.Request(
            GOOGLE_MAPS_URL,
            headers={
                "User-Agent": USER_AGENT,
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                "Cookie": ANON_SOCS_COOKIE,
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                html = resp.read().decode("utf-8", "replace")
                final_url = resp.geturl()
            parsed = parse_google_maps_html(html, final_url)
            if parsed.get("error"):
                last_err = parsed["error"]
                break
            if parsed.get("gl") or (
                parsed.get("lat") is not None and parsed.get("lng") is not None
            ):
                last_err = ""
                break
            last_err = "Google Maps 响应中未解析到位置信息"
        except (
            urllib.error.URLError,
            ssl.SSLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            last_err = f"Google 定位检测失败: {exc}"
            logger.debug("Maps attempt %d/%d failed: %s", attempt + 1, max_attempts, exc)

        if attempt + 1 < max_attempts:
            backoff = (0.6 if is_direct else 0.8) * (attempt + 1)
            if _interruptible_sleep(backoff, is_stale):
                return {"stale": True}

    if is_stale and is_stale():
        return {"stale": True}

    gl = str(parsed.get("gl") or "")
    lat = parsed.get("lat")
    lng = parsed.get("lng")

    if gl or (lat is not None and lng is not None):
        if lat is not None and lng is not None:
            cc, loc = _reverse_geocode_coords(opener, lat, lng, gl_hint=gl)
            gl = gl or cc
        else:
            loc = COUNTRY_NAMES_ZH.get(gl, gl)
        return {
            "gl": gl,
            "location": loc,
            "lat": lat,
            "lng": lng,
            "geo_source": "Google Maps",
            "error": "",
        }

    # YouTube GL fallback for proxy nodes when Google Maps fails
    if not is_direct and not (is_stale and is_stale()):
        try:
            yt_req = urllib.request.Request(
                YOUTUBE_URL,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept-Language": "zh-CN,zh;q=0.9",
                    "Cookie": ANON_SOCS_COOKIE,
                },
            )
            with opener.open(yt_req, timeout=6.0) as resp:
                yt_html = resp.read().decode("utf-8", "replace")
            m = re.search(r'"GL"\s*:\s*"([A-Z]{2})"', yt_html) or re.search(
                r'"countryCode"\s*:\s*"([A-Z]{2})"', yt_html
            )
            if m:
                yt_gl = m.group(1).upper()
                return {
                    "gl": yt_gl,
                    "location": COUNTRY_NAMES_ZH.get(yt_gl, yt_gl),
                    "lat": None,
                    "lng": None,
                    "geo_source": "YouTube GL",
                    "error": "",
                }
        except Exception as exc:
            logger.debug("YouTube GL fallback failed: %s", exc)

    return {
        "gl": "",
        "location": "",
        "lat": None,
        "lng": None,
        "geo_source": "",
        "error": last_err or "Google 定位检测失败",
    }


def build_stun_binding_request(tid: Optional[bytes] = None) -> tuple[bytes, bytes]:
    """Build an RFC 5389 STUN Binding Request packet."""
    tx_id = tid if tid is not None else os.urandom(12)
    packet = struct.pack("!HHI12s", 0x0001, 0, STUN_MAGIC_COOKIE, tx_id)
    return packet, tx_id


def parse_stun_response(data: bytes, expected_tid: bytes) -> Optional[str]:
    """Extract reflexive IPv4/IPv6 address from a STUN Binding Response."""
    if len(data) < 20:
        return None
    msg_type, msg_len, cookie, tid = struct.unpack("!HHI12s", data[:20])
    if msg_type != 0x0101 or cookie != STUN_MAGIC_COOKIE or tid != expected_tid:
        return None

    end = min(len(data), 20 + msg_len)
    pos = 20
    mapped_fallback: Optional[str] = None
    cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)

    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[pos : pos + 4])
        val_start = pos + 4
        val_end = val_start + attr_len
        if val_end > end:
            break
        val = data[val_start:val_end]

        if attr_type == 0x0020 and attr_len >= 8:  # XOR-MAPPED-ADDRESS
            family = val[1]
            if family == 0x01 and attr_len >= 8:
                raw_ip = bytes(b ^ c for b, c in zip(val[4:8], cookie_bytes))
                return socket.inet_ntop(socket.AF_INET, raw_ip)
            if family == 0x02 and attr_len >= 20:
                mask = cookie_bytes + expected_tid
                raw_ip = bytes(b ^ c for b, c in zip(val[4:20], mask))
                return socket.inet_ntop(socket.AF_INET6, raw_ip)
        elif attr_type == 0x0001 and attr_len >= 8 and mapped_fallback is None:
            family = val[1]
            if family == 0x01 and attr_len >= 8:
                mapped_fallback = socket.inet_ntop(socket.AF_INET, val[4:8])
            elif family == 0x02 and attr_len >= 20:
                mapped_fallback = socket.inet_ntop(socket.AF_INET6, val[4:20])

        # STUN attributes are padded to 4-byte boundaries
        pos = val_end + ((4 - (attr_len % 4)) % 4)

    return mapped_fallback


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("Unexpected EOF on SOCKS5 stream")
        buf.extend(chunk)
    return bytes(buf)


def _stun_via_socks5_udp(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    pkt: bytes,
    tid: bytes,
    auth: Optional[tuple[str, str]] = None,
    timeout: float = 3.5,
) -> Optional[str]:
    tcp = socket.create_connection((socks_host, socks_port), timeout=timeout)
    udp: Optional[socket.socket] = None
    try:
        tcp.settimeout(timeout)
        if auth:
            tcp.sendall(b"\x05\x02\x00\x02")
        else:
            tcp.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(tcp, 2)
        if ver != 5 or method == 0xFF:
            return None
        if method == 0x02:
            if not auth:
                return None
            ub = auth[0].encode("utf-8")
            pb = auth[1].encode("utf-8")
            tcp.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            _, status = _recv_exact(tcp, 2)
            if status != 0:
                return None

        # UDP ASSOCIATE 0.0.0.0:0
        tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        head = _recv_exact(tcp, 4)
        if head[0] != 5 or head[1] != 0:
            return None
        atyp = head[3]
        if atyp == 1:
            relay_ip = socket.inet_ntop(socket.AF_INET, _recv_exact(tcp, 4))
            family = socket.AF_INET
        elif atyp == 4:
            relay_ip = socket.inet_ntop(socket.AF_INET6, _recv_exact(tcp, 16))
            family = socket.AF_INET6
        elif atyp == 3:
            alen = _recv_exact(tcp, 1)[0]
            relay_ip = _recv_exact(tcp, alen).decode("ascii", "replace")
            family = socket.AF_INET
        else:
            return None
        relay_port = struct.unpack("!H", _recv_exact(tcp, 2))[0]
        if relay_ip in ("0.0.0.0", "::"):
            relay_ip = socks_host

        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        host_b = target_host.encode("ascii")
        udp_hdr = (
            b"\x00\x00\x00\x03"
            + bytes([len(host_b)])
            + host_b
            + struct.pack("!H", target_port)
        )
        udp.sendto(udp_hdr + pkt, (relay_ip, relay_port))
        reply, _ = udp.recvfrom(4096)
        if len(reply) < 10:
            return None
        r_atyp = reply[3]
        if r_atyp == 1:
            offset = 4 + 4 + 2
        elif r_atyp == 4:
            offset = 4 + 16 + 2
        elif r_atyp == 3:
            offset = 4 + 1 + reply[4] + 2
        else:
            return None
        if len(reply) <= offset:
            return None
        return parse_stun_response(reply[offset:], tid)
    finally:
        if udp is not None:
            udp.close()
        tcp.close()


def probe_stun_ip(
    route: RouteInfo, is_stale: Optional[Callable[[], bool]] = None
) -> Optional[str]:
    """Query Google STUN directly (TUN) or via SOCKS5 UDP ASSOCIATE (non-TUN)."""
    for host in STUN_HOSTS:
        if is_stale and is_stale():
            return None
        pkt, tid = build_stun_binding_request()
        try:
            if route.use_clash_socks_udp:
                ip = _stun_via_socks5_udp(
                    "127.0.0.1",
                    route.socks_port,
                    host,
                    STUN_PORT,
                    pkt,
                    tid,
                    auth=route.auth,
                    timeout=3.5,
                )
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(3.0)
                try:
                    sock.sendto(pkt, (host, STUN_PORT))
                    data, _ = sock.recvfrom(4096)
                    ip = parse_stun_response(data, tid)
                finally:
                    sock.close()
            if ip:
                ipaddress.ip_address(ip)
                return ip
        except Exception as exc:
            logger.debug("STUN probe (%s) failed: %s", host, exc)
    return None


def probe_https_ip(opener: urllib.request.OpenerDirector) -> Optional[str]:
    """Fallback HTTPS exit IP probe via Cloudflare trace or ipify."""
    try:
        req = urllib.request.Request(
            "https://www.cloudflare.com/cdn-cgi/trace",
            headers={"User-Agent": USER_AGENT},
        )
        with opener.open(req, timeout=5.0) as resp:
            text = resp.read().decode("utf-8", "replace")
        for line in text.splitlines():
            if line.startswith("ip="):
                cand = line[3:].strip()
                ipaddress.ip_address(cand)
                return cand
    except Exception as exc:
        logger.debug("Cloudflare trace IP probe failed: %s", exc)

    try:
        req = urllib.request.Request(
            "https://api.ipify.org?format=json",
            headers={"User-Agent": USER_AGENT},
        )
        with opener.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        cand = str(data.get("ip") or "").strip()
        if cand:
            ipaddress.ip_address(cand)
            return cand
    except Exception as exc:
        logger.debug("ipify IP probe failed: %s", exc)

    return None


def probe_exit(
    client: MihomoClient,
    route: RouteInfo,
    target_host: str = DEFAULT_TARGET_DOMAIN,
    override_group: Optional[str] = None,
    is_stale: Optional[Callable[[], bool]] = None,
) -> Optional[ProbeResult]:
    """Probe Google location and exit IP concurrently with anti-mix verification."""
    if is_stale and is_stale():
        return None

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if route.leaf in ("REJECT", "REJECT-DROP"):
        return ProbeResult(
            timestamp=now_str,
            route=route,
            error=f"Google 流量被规则拦截 ({route.leaf})",
        )

    is_direct = route.leaf == "DIRECT" or route.mode == "direct"
    opener = _build_opener(route)

    def _run_ip_probe() -> tuple[str, str, str]:
        if is_stale and is_stale():
            return "", "", ""

        ip = ""
        if route.udp is not False:
            ip = probe_stun_ip(route, is_stale) or ""
            if ip:
                return ip, "Google STUN", ""

        if is_stale and is_stale():
            return "", "", ""

        # Decide whether HTTPS fallback shares the exact same leaf node as Google
        can_https = False
        cf_leaf = ""
        if route.mode in ("direct", "global") or override_group:
            can_https = True
        else:
            try:
                cfg_now = client.get_configs()
                rules_now = client.get_rules()
                cf_route = resolve_route_chain(
                    client, cfg_now, rules_now, CLOUDFLARE_PROBE_DOMAIN
                )
                cf_leaf = cf_route.leaf
                can_https = cf_leaf == route.leaf
            except Exception as exc:
                logger.debug("Failed to verify Cloudflare fallback leaf: %s", exc)
                can_https = False

        if can_https:
            https_ip = probe_https_ip(opener)
            if https_ip:
                note = (
                    "节点未开 UDP，已通过同节点 HTTPS 获取"
                    if route.udp is False
                    else "STUN 不可达，已通过同节点 HTTPS 获取"
                )
                return https_ip, "HTTPS 兜底", note
            note = (
                "节点未开 UDP 且 HTTPS 兜底失败"
                if route.udp is False
                else "STUN 与 HTTPS 出口 IP 获取均失败"
            )
            return "", "", note

        note = (
            f"节点 UDP 未通且默认分流({cf_leaf or '未知'})与 Google({route.leaf})不同，跳过 HTTPS 防串线"
        )
        return "", "", note

    with ThreadPoolExecutor(max_workers=2) as pool:
        geo_fut = pool.submit(probe_google_maps_geo, opener, is_direct, is_stale)
        ip_fut = pool.submit(_run_ip_probe)
        geo = geo_fut.result()
        exit_ip, ip_source, ip_note = ip_fut.result()

    if geo.get("stale") or (is_stale and is_stale()):
        logger.info("Probe discarded (superseded before completion)")
        return None

    # Double anti-mix barrier: verify mode/tun/leaf did not change while probing
    try:
        cfg_after = client.get_configs()
        rules_after = client.get_rules()
        latest_route = resolve_route_chain(
            client,
            cfg_after,
            rules_after,
            target_host=target_host,
            override_group=override_group,
        )
        if latest_route.state_key != route.state_key:
            logger.info(
                "Probe discarded due to state change mid-probe: %s -> %s",
                route.state_key,
                latest_route.state_key,
            )
            return None
    except Exception as exc:
        logger.debug("Post-probe route re-verification failed: %s", exc)

    gl = str(geo.get("gl") or "").upper()
    loc = str(geo.get("location") or "")
    is_cn_warn = gl == "CN" and route.leaf != "DIRECT"

    result = ProbeResult(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        route=route,
        google_gl=gl,
        google_location=loc,
        lat=geo.get("lat"),
        lng=geo.get("lng"),
        exit_ip=exit_ip,
        ip_source=ip_source,
        ip_note=ip_note,
        is_cn_warning=is_cn_warn,
        error=str(geo.get("error") or ""),
        geo_source=str(geo.get("geo_source") or ""),
    )
    logger.info(
        "Probe done | mode=%s | route=%s | tun=%s | sysproxy=%s | via=%s | gl=%s | loc=%s | ip=%s (%s) | cn_warn=%s | err=%s",
        route.mode,
        route.chain_display,
        route.tun_enabled,
        route.sysproxy_enabled,
        route.transport_label,
        result.google_gl,
        result.google_location,
        result.exit_ip,
        result.ip_source or result.ip_note,
        result.is_cn_warning,
        result.error,
    )
    return result


# ---------------------------------------------------------------------------
# UI Update Descriptor & Notification Formatting
# ---------------------------------------------------------------------------


@dataclass
class TrayDisplayState:
    badge_code: str
    badge_color: str
    tooltip: str
    notify: bool = False
    notify_title: str = ""
    notify_body: str = ""
    notify_warning: bool = False
    result: Optional[ProbeResult] = None
    route: Optional[RouteInfo] = None


def build_display_state(
    result: Optional[ProbeResult] = None,
    route: Optional[RouteInfo] = None,
    detecting: bool = False,
    disconnected: bool = False,
    notify: bool = False,
) -> TrayDisplayState:
    """Convert probe/route status into badge, tooltip, and notification text."""
    if disconnected:
        return TrayDisplayState(
            badge_code="--",
            badge_color="#64748B",
            tooltip="Google 出口监控: 未检测到 Clash Verge 核心",
            notify=False,
        )

    if detecting and route is not None:
        return TrayDisplayState(
            badge_code="..",
            badge_color="#F59E0B",
            tooltip=truncate_text(f"正在检测 Google 出口...\n路径: {route.chain_display}", 120),
            notify=False,
            route=route,
        )

    if result is None:
        return TrayDisplayState(
            badge_code="--",
            badge_color="#64748B",
            tooltip="Google 出口监控: 初始化中",
        )

    r = result.route
    is_direct = r.leaf == "DIRECT" or r.mode == "direct"
    gl = result.google_gl

    if result.is_cn_warning:
        code = "CN"
        color = "#DC2626"
    elif is_direct:
        code = gl if gl else "DI"
        color = "#475569"
    elif gl:
        code = gl
        color = "#2563EB" if gl == "US" else "#0891B2"
    else:
        code = "??"
        color = "#7C3AED"

    loc_text = result.google_location or ("位置未知" if result.error else "未获取到位置")
    ip_text = result.exit_ip or (result.ip_note or "IP 未获取")
    gl_tag = f" ({gl})" if gl else ""

    tooltip = truncate_text(
        f"Google: {loc_text}{gl_tag}\nIP: {ip_text}\n路径: {r.chain_display}",
        120,
    )

    if result.is_cn_warning:
        title = truncate_text(f"⚠️ 归属地异常 (CN) | {r.leaf}", 60)
    elif is_direct:
        title = truncate_text(f"Google 直连 (DIRECT) | {loc_text}", 60)
    elif gl:
        title = truncate_text(f"Google [{gl}] {loc_text}", 60)
    else:
        title = truncate_text(f"Google 出口检测 | {r.leaf}", 60)

    body_lines = [
        f"归属地: {loc_text}{gl_tag}",
        f"出口 IP: {result.exit_ip} ({result.ip_source})"
        if result.exit_ip
        else f"出口 IP: {ip_text}",
        f"路由: {r.chain_display}",
    ]
    if result.error:
        body_lines.append(f"提示: {result.error}")

    return TrayDisplayState(
        badge_code=code,
        badge_color=color,
        tooltip=tooltip,
        notify=notify,
        notify_title=title,
        notify_body=truncate_text("\n".join(body_lines), 240),
        notify_warning=bool(result.is_cn_warning or result.error),
        result=result,
        route=r,
    )


# ---------------------------------------------------------------------------
# Background Route Monitor Controller
# ---------------------------------------------------------------------------


class RouteMonitor:
    """Polls Mihomo /configs every 1s and triggers debounced probes on route changes."""

    def __init__(
        self,
        client: MihomoClient,
        on_update: Callable[[TrayDisplayState], None],
        target_domain: str = DEFAULT_TARGET_DOMAIN,
        override_group: Optional[str] = None,
        poll_interval: float = POLL_INTERVAL_SEC,
        silent_startup: bool = False,
    ) -> None:
        self.client = client
        self.on_update = on_update
        self.target_domain = target_domain
        self.override_group = override_group
        self.poll_interval = max(0.5, poll_interval)
        self.silent_startup = silent_startup

        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()
        self._gen = 0
        self._has_notified_or_probed = False
        self._last_state_key: Optional[tuple[str, bool, bool, str]] = None
        self._last_mode: Optional[str] = None
        self._last_result: Optional[ProbeResult] = None
        self._last_route: Optional[RouteInfo] = None
        self._rules: list[dict[str, Any]] = []
        self._last_rules_ts: float = 0.0
        self._debounce_timer: Optional[threading.Timer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._loop, name="RouteMonitor", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._state_lock:
            self._gen += 1
            if self._debounce_timer is not None:
                self._debounce_timer.cancel()
                self._debounce_timer = None

    def get_last_result(self) -> Optional[ProbeResult]:
        with self._state_lock:
            return self._last_result

    def get_last_route(self) -> Optional[RouteInfo]:
        with self._state_lock:
            return self._last_route

    def trigger_manual_probe(self) -> None:
        """Immediately re-resolve route and probe Google exit with notification."""
        threading.Thread(
            target=self._manual_probe_worker, name="ManualProbe", daemon=True
        ).start()

    def _manual_probe_worker(self) -> None:
        try:
            cfg = self.client.get_configs()
            rules = self.client.get_rules()
            route = resolve_route_chain(
                self.client,
                cfg,
                rules,
                target_host=self.target_domain,
                override_group=self.override_group,
            )
            with self._state_lock:
                self._rules = rules
                self._last_rules_ts = time.monotonic()
                self._last_route = route
                self._last_state_key = route.state_key
                self._last_mode = route.mode
                if self._debounce_timer is not None:
                    self._debounce_timer.cancel()
                    self._debounce_timer = None
                self._gen += 1
                gen = self._gen
                self._has_notified_or_probed = True
            self.on_update(build_display_state(route=route, detecting=True))
            self._run_probe_for_gen(gen, route, notify=True)
        except Exception as exc:
            logger.warning("Manual probe failed: %s", exc)
            self.on_update(build_display_state(disconnected=True))

    def _loop(self) -> None:
        was_connected = False
        while not self._stop_event.is_set():
            try:
                cfg = self.client.get_configs()
                now = time.monotonic()
                mode_now = str(cfg.get("mode") or "rule").lower()
                need_rules = (
                    not was_connected
                    or not self._rules
                    or mode_now != self._last_mode
                    or (now - self._last_rules_ts) >= RULES_REFRESH_SEC
                )
                if need_rules:
                    self._rules = self.client.get_rules()
                    self._last_rules_ts = now

                try:
                    route = resolve_route_chain(
                        self.client,
                        cfg,
                        self._rules,
                        target_host=self.target_domain,
                        override_group=self.override_group,
                    )
                except ProxyNotFoundError:
                    self._rules = self.client.get_rules()
                    self._last_rules_ts = time.monotonic()
                    route = resolve_route_chain(
                        self.client,
                        cfg,
                        self._rules,
                        target_host=self.target_domain,
                        override_group=self.override_group,
                    )

                was_connected = True
                self._last_mode = mode_now
                state_key = route.state_key

                with self._state_lock:
                    self._last_route = route
                    changed = state_key != self._last_state_key
                    if changed:
                        is_initial = not self._has_notified_or_probed
                        self._has_notified_or_probed = True
                        self._last_state_key = state_key
                        self._gen += 1
                        gen = self._gen
                        if self._debounce_timer is not None:
                            self._debounce_timer.cancel()
                            self._debounce_timer = None
                        delay = INITIAL_DELAY_SEC if is_initial else DEBOUNCE_SEC
                        notify = not (is_initial and self.silent_startup)
                        timer = threading.Timer(
                            delay,
                            self._on_debounce_fired,
                            args=(gen, route, notify),
                        )
                        timer.daemon = True
                        self._debounce_timer = timer
                        timer.start()
                    else:
                        gen = -1

                if changed:
                    logger.info(
                        "Route change detected (gen=%d): mode=%s tun=%s sysproxy=%s via=%s chain=%s",
                        gen,
                        route.mode,
                        route.tun_enabled,
                        route.sysproxy_enabled,
                        route.transport_label,
                        route.chain_display,
                    )
                    self.on_update(build_display_state(route=route, detecting=True))

                self._stop_event.wait(self.poll_interval)
            except Exception as exc:
                if was_connected:
                    logger.warning("Lost connection to Mihomo controller: %s", exc)
                    was_connected = False
                    with self._state_lock:
                        self._last_state_key = None
                        self._gen += 1
                        if self._debounce_timer is not None:
                            self._debounce_timer.cancel()
                            self._debounce_timer = None
                    self.on_update(build_display_state(disconnected=True))
                elif self._last_state_key is None:
                    self.on_update(build_display_state(disconnected=True))
                self._stop_event.wait(DISCONNECTED_RETRY_SEC)

    def _on_debounce_fired(self, gen: int, route: RouteInfo, notify: bool) -> None:
        if self._stop_event.is_set() or self._is_stale(gen):
            return
        self._run_probe_for_gen(gen, route, notify=notify)

    def _is_stale(self, gen: int) -> bool:
        if self._stop_event.is_set():
            return True
        with self._state_lock:
            return gen != self._gen

    def _run_probe_for_gen(self, gen: int, route: RouteInfo, notify: bool) -> None:
        result = probe_exit(
            self.client,
            route,
            target_host=self.target_domain,
            override_group=self.override_group,
            is_stale=lambda: self._is_stale(gen),
        )
        if result is None or self._is_stale(gen):
            return
        with self._state_lock:
            self._last_result = result
        self.on_update(build_display_state(result=result, notify=notify))


# ---------------------------------------------------------------------------
# Cross-Platform Actions (Clipboard, Incognito Browser, Logs)
# ---------------------------------------------------------------------------


def format_copy_text(result: Optional[ProbeResult]) -> str:
    if result is None:
        return ""
    loc = result.google_location or "未知"
    gl = f" ({result.google_gl})" if result.google_gl else ""
    ip = result.exit_ip or "未获取"
    return (
        f"Google 出口 IP: {ip}\n"
        f"归属地: {loc}{gl}\n"
        f"路由: {result.route.chain_display}"
    )


def open_google_incognito() -> bool:
    """Open Google Search in an incognito/inprivate browser window for manual check."""
    if sys.platform == "win32":
        candidates = [
            (
                Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
                / "Google/Chrome/Application/chrome.exe",
                "--incognito",
            ),
            (
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
                / "Google/Chrome/Application/chrome.exe",
                "--incognito",
            ),
            (
                Path(os.environ.get("LOCALAPPDATA", ""))
                / "Google/Chrome/Application/chrome.exe",
                "--incognito",
            ),
            (
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
                / "Microsoft/Edge/Application/msedge.exe",
                "--inprivate",
            ),
            (
                Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
                / "Microsoft/Edge/Application/msedge.exe",
                "--inprivate",
            ),
            (
                Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
                / "BraveSoftware/Brave-Browser/Application/brave.exe",
                "--incognito",
            ),
        ]
        for exe, flag in candidates:
            if exe.is_file():
                subprocess.Popen([str(exe), flag, GOOGLE_SEARCH_URL])
                return True
        os.startfile(GOOGLE_SEARCH_URL)
        return True

    if sys.platform == "darwin":
        mac_browsers = [
            ("/Applications/Google Chrome.app", ["--incognito"]),
            ("/Applications/Microsoft Edge.app", ["--inprivate"]),
            ("/Applications/Brave Browser.app", ["--incognito"]),
        ]
        for app_path, args in mac_browsers:
            if Path(app_path).exists():
                subprocess.Popen(
                    ["open", "-na", app_path, "--args", *args, GOOGLE_SEARCH_URL]
                )
                return True
        subprocess.Popen(["open", GOOGLE_SEARCH_URL])
        return True

    return False


def open_log_file() -> None:
    if not LOG_PATH.exists():
        LOG_PATH.touch()
    if sys.platform == "win32":
        os.startfile(str(LOG_PATH))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(LOG_PATH)])


# ---------------------------------------------------------------------------
# Windows Tray UI
# ---------------------------------------------------------------------------


def create_badge_hicon(code: str, bg_hex: str) -> int:
    """Render a crisp 32x32 rounded badge HICON via Pillow + CreateIconFromResourceEx."""
    import ctypes
    import ctypes.wintypes as wt
    from PIL import Image, ImageDraw, ImageFont

    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    bg_hex_clean = bg_hex.lstrip("#")
    r = int(bg_hex_clean[0:2], 16)
    g = int(bg_hex_clean[2:4], 16)
    b = int(bg_hex_clean[4:6], 16)
    draw.rounded_rectangle((2, 2, size - 3, size - 3), radius=14, fill=(r, g, b, 255))

    label = (code or "--")[:2].upper()
    font = None
    font_size = 30 if len(label) <= 2 else 24
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    for fname in ("segoeuib.ttf", "arialbd.ttf", "calibrib.ttf", "msyhbd.ttc"):
        fpath = win_fonts / fname
        if fpath.is_file():
            try:
                font = ImageFont.truetype(str(fpath), font_size)
                break
            except OSError:
                continue
    if font is None:
        try:
            font = ImageFont.load_default(size=font_size)
        except TypeError:
            font = ImageFont.load_default()

    bbox = draw.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    tx = (size - tw) / 2.0 - bbox[0]
    ty = (size - th) / 2.0 - bbox[1] - 1.0
    draw.text((tx, ty), label, font=font, fill=(255, 255, 255, 255))

    icon_img = img.resize((32, 32), Image.Resampling.LANCZOS)
    bio = io.BytesIO()
    icon_img.save(bio, format="PNG")
    png_bytes = bio.getvalue()

    user32 = ctypes.windll.user32
    user32.CreateIconFromResourceEx.argtypes = [
        ctypes.c_void_p,
        wt.DWORD,
        wt.BOOL,
        wt.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        wt.UINT,
    ]
    user32.CreateIconFromResourceEx.restype = wt.HICON

    buf = ctypes.create_string_buffer(png_bytes)
    hicon = user32.CreateIconFromResourceEx(
        buf, len(png_bytes), True, 0x00030000, 32, 32, 0
    )
    if not hicon:
        raise OSError(f"CreateIconFromResourceEx failed ({ctypes.GetLastError()})")
    return int(hicon)


class WindowsTrayApp:
    """Win32 system tray icon and notification manager."""

    WM_TRAYICON = 0x0400 + 20  # WM_USER + 20
    WM_APP_UPDATE = 0x8000 + 1  # WM_APP + 1
    CLICK_TIMER_ID = 1001

    ID_SHOW_STATUS = 101
    ID_REPROBE = 102
    ID_COPY = 103
    ID_INCOGNITO = 104
    ID_OPEN_LOG = 105
    ID_EXIT = 106

    def __init__(
        self,
        client: MihomoClient,
        target_domain: str,
        override_group: Optional[str],
        poll_interval: float,
        silent_startup: bool,
    ) -> None:
        import ctypes
        import win32api
        import win32con
        import win32gui

        self._ctypes = ctypes
        self._win32api = win32api
        self._win32con = win32con
        self._win32gui = win32gui

        self._queue: queue.Queue[TrayDisplayState] = queue.Queue()
        self._hwnd: int = 0
        self._hicon: int = 0
        self._icon_added = False
        self._taskbar_created_msg = win32gui.RegisterWindowMessage("TaskbarCreated")
        self._current_state = build_display_state(disconnected=True)

        self.monitor = RouteMonitor(
            client=client,
            on_update=self._enqueue_update,
            target_domain=target_domain,
            override_group=override_group,
            poll_interval=poll_interval,
            silent_startup=silent_startup,
        )

    def _enqueue_update(self, state: TrayDisplayState) -> None:
        self._queue.put(state)
        if self._hwnd:
            try:
                self._win32gui.PostMessage(self._hwnd, self.WM_APP_UPDATE, 0, 0)
            except Exception:
                pass

    def _destroy_current_icon(self) -> None:
        if self._hicon:
            try:
                self._win32gui.DestroyIcon(self._hicon)
            except Exception:
                pass
            self._hicon = 0

    def _apply_state(self, state: TrayDisplayState) -> None:
        win32gui = self._win32gui
        self._current_state = state

        old_hicon = self._hicon
        try:
            new_hicon = create_badge_hicon(state.badge_code, state.badge_color)
        except Exception as exc:
            logger.error("Failed to create tray icon: %s", exc)
            new_hicon = win32gui.LoadIcon(0, self._win32con.IDI_APPLICATION)

        self._hicon = new_hicon

        flags = win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP
        tip = truncate_text(state.tooltip, 120)
        info_body = ""
        info_title = ""
        info_flags = 0

        if state.notify and state.notify_body:
            flags |= win32gui.NIF_INFO
            info_title = truncate_text(state.notify_title, 60)
            info_body = truncate_text(state.notify_body, 240)
            info_flags = (
                win32gui.NIIF_WARNING if state.notify_warning else win32gui.NIIF_INFO
            )

        nid = (
            self._hwnd,
            1,
            flags,
            self.WM_TRAYICON,
            new_hicon,
            tip,
            info_body,
            10,
            info_title,
            info_flags,
        )
        msg = win32gui.NIM_MODIFY if self._icon_added else win32gui.NIM_ADD
        try:
            win32gui.Shell_NotifyIcon(msg, nid)
            self._icon_added = True
        except Exception:
            try:
                win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
                self._icon_added = True
            except Exception as exc:
                logger.error("Shell_NotifyIcon failed: %s", exc)

        if old_hicon and old_hicon != new_hicon:
            try:
                win32gui.DestroyIcon(old_hicon)
            except Exception:
                pass

    def _show_cached_notification(self) -> None:
        res = self.monitor.get_last_result()
        if res is not None:
            st = build_display_state(result=res, notify=True)
            self._apply_state(st)
        else:
            st = TrayDisplayState(
                badge_code=self._current_state.badge_code,
                badge_color=self._current_state.badge_color,
                tooltip=self._current_state.tooltip,
                notify=True,
                notify_title="Google 出口监控",
                notify_body=self._current_state.tooltip,
            )
            self._apply_state(st)

    def _copy_current_info(self) -> None:
        import win32clipboard

        text = format_copy_text(self.monitor.get_last_result())
        if not text:
            text = self._current_state.tooltip
        try:
            win32clipboard.OpenClipboard()
            try:
                win32clipboard.EmptyClipboard()
                win32clipboard.SetClipboardText(text, win32clipboard.CF_UNICODETEXT)
            finally:
                win32clipboard.CloseClipboard()
        except Exception as exc:
            logger.warning("Clipboard copy failed: %s", exc)

    def _show_context_menu(self) -> None:
        win32gui = self._win32gui
        win32con = self._win32con
        menu = win32gui.CreatePopupMenu()

        res = self.monitor.get_last_result()
        if res is not None:
            gl_tag = f" ({res.google_gl})" if res.google_gl else ""
            loc = res.google_location or "未知"
            ip = res.exit_ip or "未获取"
            header1 = truncate_text(f"Google: {loc}{gl_tag}", 64)
            header2 = truncate_text(f"IP: {ip} | {res.route.chain_display}", 64)
        else:
            header1 = truncate_text(self._current_state.tooltip.splitlines()[0], 64)
            header2 = "等待检测结果..."

        win32gui.AppendMenu(menu, win32con.MF_STRING | win32con.MF_GRAYED, 0, header1)
        win32gui.AppendMenu(menu, win32con.MF_STRING | win32con.MF_GRAYED, 0, header2)
        win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
        win32gui.AppendMenu(menu, win32con.MF_STRING, self.ID_SHOW_STATUS, "显示当前状态")
        win32gui.AppendMenu(menu, win32con.MF_STRING, self.ID_REPROBE, "立即重新检测")
        win32gui.AppendMenu(menu, win32con.MF_STRING, self.ID_COPY, "复制 IP 与归属地")
        win32gui.AppendMenu(
            menu, win32con.MF_STRING, self.ID_INCOGNITO, "无痕浏览器打开 Google 核对"
        )
        win32gui.AppendMenu(menu, win32con.MF_STRING, self.ID_OPEN_LOG, "查看运行日志")
        win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
        win32gui.AppendMenu(menu, win32con.MF_STRING, self.ID_EXIT, "退出")

        pos = win32gui.GetCursorPos()
        win32gui.SetForegroundWindow(self._hwnd)
        win32gui.TrackPopupMenu(
            menu,
            win32con.TPM_LEFTALIGN | win32con.TPM_BOTTOMALIGN,
            pos[0],
            pos[1],
            0,
            self._hwnd,
            None,
        )
        win32gui.PostMessage(self._hwnd, win32con.WM_NULL, 0, 0)
        win32gui.DestroyMenu(menu)

    def _wnd_proc(self, hwnd: int, msg: int, wparam: int, lparam: int) -> int:
        win32gui = self._win32gui
        win32con = self._win32con

        if msg == self._taskbar_created_msg:
            self._icon_added = False
            self._apply_state(self._current_state)
            return 0

        if msg == self.WM_APP_UPDATE:
            latest: Optional[TrayDisplayState] = None
            while True:
                try:
                    latest = self._queue.get_nowait()
                except queue.Empty:
                    break
                if latest.notify:
                    self._apply_state(latest)
                    latest = None
            if latest is not None:
                self._apply_state(latest)
            return 0

        if msg == self.WM_TRAYICON:
            if lparam == win32con.WM_LBUTTONUP:
                dbl_ms = min(
                    int(self._ctypes.windll.user32.GetDoubleClickTime()), 320
                )
                win32gui.SetTimer(hwnd, self.CLICK_TIMER_ID, max(180, dbl_ms), None)
            elif lparam == win32con.WM_LBUTTONDBLCLK:
                try:
                    win32gui.KillTimer(hwnd, self.CLICK_TIMER_ID)
                except Exception:
                    pass
                self.monitor.trigger_manual_probe()
            elif lparam in (win32con.WM_RBUTTONUP, win32con.WM_CONTEXTMENU):
                self._show_context_menu()
            return 0

        if msg == win32con.WM_TIMER and wparam == self.CLICK_TIMER_ID:
            try:
                win32gui.KillTimer(hwnd, self.CLICK_TIMER_ID)
            except Exception:
                pass
            self._show_cached_notification()
            return 0

        if msg == win32con.WM_COMMAND:
            cmd = self._win32api.LOWORD(wparam)
            if cmd == self.ID_SHOW_STATUS:
                self._show_cached_notification()
            elif cmd == self.ID_REPROBE:
                self.monitor.trigger_manual_probe()
            elif cmd == self.ID_COPY:
                self._copy_current_info()
            elif cmd == self.ID_INCOGNITO:
                open_google_incognito()
            elif cmd == self.ID_OPEN_LOG:
                open_log_file()
            elif cmd == self.ID_EXIT:
                win32gui.DestroyWindow(hwnd)
            return 0

        if msg == win32con.WM_CLOSE:
            win32gui.DestroyWindow(hwnd)
            return 0

        if msg == win32con.WM_DESTROY:
            self.monitor.stop()
            if self._icon_added:
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd, 1))
                except Exception:
                    pass
                self._icon_added = False
            self._destroy_current_icon()
            win32gui.PostQuitMessage(0)
            return 0

        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def run(self) -> int:
        win32gui = self._win32gui
        win32con = self._win32con
        win32api = self._win32api

        wc = win32gui.WNDCLASS()
        wc.hInstance = win32api.GetModuleHandle(None)
        wc.lpszClassName = WINDOW_CLASS_NAME
        wc.lpfnWndProc = self._wnd_proc
        try:
            class_atom = win32gui.RegisterClass(wc)
        except win32gui.error:
            class_atom = WINDOW_CLASS_NAME

        self._hwnd = win32gui.CreateWindow(
            class_atom,
            APP_NAME,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            wc.hInstance,
            None,
        )
        PID_PATH.write_text(str(os.getpid()), encoding="utf-8")
        logger.info("Windows tray started (pid=%d, hwnd=%s)", os.getpid(), self._hwnd)

        self._apply_state(self._current_state)
        self.monitor.start()

        try:
            win32gui.PumpMessages()
        finally:
            self.monitor.stop()
            try:
                if PID_PATH.exists() and PID_PATH.read_text(encoding="utf-8").strip() == str(
                    os.getpid()
                ):
                    PID_PATH.unlink()
            except OSError:
                pass
            logger.info("Windows tray exited cleanly")
        return 0


# ---------------------------------------------------------------------------
# macOS Menu Bar UI
# ---------------------------------------------------------------------------


def run_macos_app(
    client: MihomoClient,
    target_domain: str,
    override_group: Optional[str],
    poll_interval: float,
    silent_startup: bool,
) -> int:
    import rumps

    class MacOSTrayApp(rumps.App):
        def __init__(self) -> None:
            super().__init__(APP_NAME, title="⚪ --", quit_button=None)
            self._queue: queue.Queue[TrayDisplayState] = queue.Queue()
            self._current_state = build_display_state(disconnected=True)

            self._status_item = rumps.MenuItem("状态: 初始化中")
            self._route_item = rumps.MenuItem("路由: -")
            self.menu = [
                self._status_item,
                self._route_item,
                None,
                rumps.MenuItem("立即重新检测", callback=self._on_reprobe),
                rumps.MenuItem("复制 IP 与归属地", callback=self._on_copy),
                rumps.MenuItem("无痕浏览器打开 Google 核对", callback=self._on_incognito),
                rumps.MenuItem("查看运行日志", callback=self._on_open_log),
                None,
                rumps.MenuItem("退出", callback=self._on_quit),
            ]

            self.monitor = RouteMonitor(
                client=client,
                on_update=self._queue.put,
                target_domain=target_domain,
                override_group=override_group,
                poll_interval=poll_interval,
                silent_startup=silent_startup,
            )
            PID_PATH.write_text(str(os.getpid()), encoding="utf-8")
            self._timer = rumps.Timer(self._drain_queue, 0.25)
            self._timer.start()
            self.monitor.start()

        def _drain_queue(self, _: Any) -> None:
            while True:
                try:
                    st = self._queue.get_nowait()
                except queue.Empty:
                    break
                self._apply_state(st)

        def _apply_state(self, st: TrayDisplayState) -> None:
            self._current_state = st
            code = st.badge_code
            if st.notify_warning and code == "CN":
                self.title = "🔴 CN"
            elif code in ("--", ".."):
                self.title = f"⏳ {code}" if code == ".." else "⚪ --"
            elif code == "DI":
                self.title = "DIRECT"
            else:
                flag = country_flag_emoji(code)
                self.title = f"{flag} {code}".strip()

            res = st.result
            if res is not None:
                gl_tag = f" ({res.google_gl})" if res.google_gl else ""
                loc = res.google_location or "未知"
                ip = res.exit_ip or "未获取"
                self._status_item.title = f"Google: {loc}{gl_tag} | IP: {ip}"
                self._route_item.title = f"路由: {res.route.chain_display}"
            else:
                lines = st.tooltip.splitlines()
                self._status_item.title = lines[0] if lines else "状态: 未知"
                self._route_item.title = lines[1] if len(lines) > 1 else "路由: -"

            if st.notify and st.notify_body:
                rumps.notification(st.notify_title, "", st.notify_body)

        def _on_reprobe(self, _: Any) -> None:
            self.monitor.trigger_manual_probe()

        def _on_copy(self, _: Any) -> None:
            text = format_copy_text(self.monitor.get_last_result())
            if text:
                subprocess.run(["pbcopy"], input=text.encode("utf-8"), check=False)

        def _on_incognito(self, _: Any) -> None:
            open_google_incognito()

        def _on_open_log(self, _: Any) -> None:
            open_log_file()

        def _on_quit(self, _: Any) -> None:
            self.monitor.stop()
            rumps.quit_application()

    app = MacOSTrayApp()

    def _sig_handler(_signum: int, _frame: Any) -> None:
        app.monitor.stop()
        rumps.quit_application()

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)
    try:
        app.run()
    finally:
        app.monitor.stop()
        try:
            if PID_PATH.exists() and PID_PATH.read_text(encoding="utf-8").strip() == str(
                os.getpid()
            ):
                PID_PATH.unlink()
        except OSError:
            pass
    return 0


# ---------------------------------------------------------------------------
# Process Control (--stop / Single Instance) & CLI Entrypoint
# ---------------------------------------------------------------------------


def stop_existing_instance(wait_sec: float = 4.0) -> bool:
    """Gracefully stop any running notifier instance so tray icons clean up."""
    stopped = False
    if sys.platform == "win32":
        try:
            import win32con
            import win32gui

            hwnd = win32gui.FindWindow(WINDOW_CLASS_NAME, None)
            if hwnd:
                win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                stopped = True
                deadline = time.monotonic() + wait_sec
                while time.monotonic() < deadline:
                    if not win32gui.FindWindow(WINDOW_CLASS_NAME, None):
                        break
                    time.sleep(0.1)
        except Exception as exc:
            logger.debug("FindWindow stop check failed: %s", exc)

    if PID_PATH.is_file():
        try:
            pid = int(PID_PATH.read_text(encoding="utf-8").strip())
        except ValueError:
            pid = 0
        if pid and pid != os.getpid():
            if sys.platform != "win32":
                try:
                    os.kill(pid, signal.SIGTERM)
                    stopped = True
                    deadline = time.monotonic() + wait_sec
                    while time.monotonic() < deadline:
                        try:
                            os.kill(pid, 0)
                            time.sleep(0.1)
                        except OSError:
                            break
                except OSError:
                    pass
            elif not stopped:
                # Fallback if window wasn't found yet
                try:
                    res = subprocess.run(
                        ["taskkill", "/PID", str(pid), "/T"],
                        capture_output=True,
                        check=False,
                    )
                    if res.returncode == 0:
                        stopped = True
                except OSError:
                    pass
    return stopped


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Clash Verge Rev Google Exit IP & GeoIP Notifier"
    )
    parser.add_argument(
        "--test-once",
        action="store_true",
        help="Run one probe against the live Clash Verge core, print JSON, and exit.",
    )
    parser.add_argument(
        "--silent",
        action="store_true",
        help="Suppress the initial startup notification popup.",
    )
    parser.add_argument(
        "--stop",
        action="store_true",
        help="Gracefully stop a running notifier instance and exit.",
    )
    parser.add_argument(
        "--domain",
        default=DEFAULT_TARGET_DOMAIN,
        help=f"Target domain used for rule matching (default: {DEFAULT_TARGET_DOMAIN}).",
    )
    parser.add_argument(
        "--group",
        default=None,
        help="Optional explicit proxy group override for Google routing.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=POLL_INTERVAL_SEC,
        help=f"Mihomo /configs poll interval in seconds (default: {POLL_INTERVAL_SEC}).",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    setup_logging(debug=args.debug, console=args.debug and not args.test_once)

    if args.stop:
        stopped = stop_existing_instance()
        print("Stopped existing instance." if stopped else "No running instance found.")
        return 0

    client = MihomoClient()

    if args.test_once:
        try:
            client.connect()
            cfg = client.get_configs()
            rules = client.get_rules()
            route = resolve_route_chain(
                client,
                cfg,
                rules,
                target_host=args.domain,
                override_group=args.group,
            )
            result = probe_exit(
                client,
                route,
                target_host=args.domain,
                override_group=args.group,
            )
            if result is None:
                print(json.dumps({"error": "Probe superseded by route change"}, ensure_ascii=False))
                return 1
            print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
            return 0
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, ensure_ascii=False, indent=2))
            return 1

    # Ensure single instance on GUI launch
    stop_existing_instance(wait_sec=3.0)

    if sys.platform == "win32":
        app = WindowsTrayApp(
            client=client,
            target_domain=args.domain,
            override_group=args.group,
            poll_interval=args.poll_interval,
            silent_startup=args.silent,
        )
        return app.run()

    if sys.platform == "darwin":
        return run_macos_app(
            client=client,
            target_domain=args.domain,
            override_group=args.group,
            poll_interval=args.poll_interval,
            silent_startup=args.silent,
        )

    print("Unsupported OS for GUI tray mode. Use --test-once on Linux.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
