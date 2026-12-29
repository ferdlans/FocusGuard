# -*- coding: utf-8 -*-
"""
网站白名单代理模块：
- 本地回环代理（127.0.0.1），支持 HTTPS CONNECT 隧道（不解密内容，只看目标域名）与普通 HTTP。
- 通过客户端源端口查 TCP 连接表识别来源进程：只有浏览器受网站白名单约束，其他程序联网直接放行。
- 系统代理注册表挂载/恢复 + WinINet 刷新，使浏览器无需重启即可生效。
"""
import os
import select
import socket
import socketserver
import threading
import time
import urllib.parse
import winreg
from pathlib import Path

import psutil

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

BROWSER_NAMES = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "chromium.exe", "360se.exe", "360chrome.exe", "360chromeie.exe", "qqbrowser.exe",
    "sogouexplorer.exe", "2345explorer.exe", "liebao.exe", "maxthon.exe",
    "baidubrowser.exe", "115browser.exe", "arc.exe", "thebrowser.exe",
}

# 一键添加的开发资料站模板
DEV_SITE_PRESETS = [
    ("github.com", "代码托管"),
    ("stackoverflow.com", "技术问答"),
    ("developer.mozilla.org", "MDN Web 文档"),
    ("docs.oracle.com", "Oracle/Java 官方文档"),
    ("docs.spring.io", "Spring 文档"),
    ("mvnrepository.com", "Maven 依赖查询"),
    ("pypi.org", "Python 包查询"),
    ("npmjs.com", "npm 包查询"),
]


# ---------------- 域名匹配 ----------------
def normalize_domain_input(text: str) -> str:
    """用户粘贴完整 URL 也能提取出纯域名"""
    s = (text or "").strip().lower()
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    parsed = urllib.parse.urlparse(s)
    host = parsed.hostname or ""
    return host.rstrip(".")


def match_site(host: str, rules: list) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if not h:
        return False
    for item in rules:
        if not item.get("enabled", True):
            continue
        rule = normalize_domain_input(item.get("value", ""))
        if rule.startswith("*."):
            rule = rule[2:]
        if not rule:
            continue
        if h == rule or h.endswith("." + rule):
            return True
    return False


# ---------------- 来源进程识别（判断是不是浏览器在连代理） ----------------
class SourceProcessResolver:
    def __init__(self):
        self._cache: dict[tuple, tuple[float, str]] = {}

    def get_process_name_for_client(self, client_ip: str, client_port: int, proxy_port: int) -> str:
        now = time.time()
        key = (client_ip, client_port)
        cached = self._cache.get(key)
        if cached and now - cached[0] < 30:
            return cached[1]
        name = ""
        try:
            for conn in psutil.net_connections(kind="tcp"):
                if not conn.laddr or not conn.raddr:
                    continue
                if conn.laddr.port == client_port and conn.raddr.port == proxy_port:
                    if conn.pid:
                        try:
                            name = psutil.Process(conn.pid).name().lower()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    break
        except Exception:
            name = ""
        if len(self._cache) > 2000:
            self._cache.clear()
        self._cache[key] = (now, name)
        return name


# ---------------- 本地白名单代理服务器 ----------------
def _read_headers(sock: socket.socket, limit: int = 65536) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _pump_one_way(src: socket.socket, dst: socket.socket):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _pipe_both_ways(client: socket.socket, upstream: socket.socket, idle_timeout: float = 30.0):
    client.settimeout(idle_timeout)
    upstream.settimeout(idle_timeout)
    t = threading.Thread(target=_pump_one_way, args=(client, upstream), daemon=True)
    t.start()
    _pump_one_way(upstream, client)
    t.join(timeout=idle_timeout)
    for s in (client, upstream):
        try:
            s.close()
        except OSError:
            pass


class _ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        server: "SiteProxyServer" = self.server
        client = self.request
        client.settimeout(10)
        try:
            raw = _read_headers(client)
            if not raw or b"\r\n" not in raw:
                return
            head, _, rest = raw.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
            first = lines[0]
            parts = first.split(" ")
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]

            # 判断来源是否浏览器
            if server.test_client_is_browser is not None:
                is_browser = server.test_client_is_browser
                src_name = "test-browser" if is_browser else "test-app"
            else:
                src_ip, src_port = self.client_address[0], self.client_address[1]
                src_name = server.resolver.get_process_name_for_client(
                    src_ip, src_port, server.server_address[1])
                is_browser = src_name in BROWSER_NAMES

            host, port, is_connect = self._parse_target(method, target, lines[1:])
            if not host:
                self._send_simple(client, 400, "Bad Request", b"Cannot parse target host")
                return

            # 非浏览器流量一律放行（IDEA/git/微信等不受影响）
            if is_browser and not match_site(host, server.get_rules()):
                server.on_blocked(host, src_name or "browser")
                body = (
                    f'<html><head><meta charset="utf-8"><title>已被专注守卫拦截</title></head>'
                    f'<body style="font-family:Microsoft YaHei,sans-serif;padding:40px">'
                    f'<h2>这个网站不在专注白名单里</h2>'
                    f'<p>拦截域名：<b>{self._escape(host)}</b></p>'
                    f'<p>去干正事吧。如果确实是学习要用的资料站，且当前未锁定，可在专注守卫中添加。</p>'
                    f'</body></html>'
                ).encode("utf-8")
                self._send_simple(client, 403, "Forbidden - Site Not In Whitelist", body, content_type="text/html; charset=utf-8")
                return

            # 建立上游连接（测试注入优先）
            upstream = server.connect_upstream(host, port)
            if upstream is None:
                self._send_simple(client, 502, "Bad Gateway", b"Upstream connect failed")
                return
            upstream.settimeout(15)

            if is_connect:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
            else:
                # 把普通 HTTP 请求按 Connection: close 转发，干净收尾
                rebuilt = self._rebuild_plain_http(method, target, lines[1:], rest, host, port)
                upstream.sendall(rebuilt)
            _pipe_both_ways(client, upstream, idle_timeout=20.0)
        except (OSError, ValueError):
            try:
                client.close()
            except OSError:
                pass

    @staticmethod
    def _escape(s: str) -> str:
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    def _parse_target(self, method: str, target: str, header_lines: list[str]) -> tuple[str, int, bool]:
        host_header = ""
        for h in header_lines:
            if h.lower().startswith("host:"):
                host_header = h.split(":", 1)[1].strip()
                break

        def split_host_port(text: str, default_port: int) -> tuple[str, int]:
            t = text.strip()
            if t.startswith("["):
                end = t.find("]")
                h = t[1:end] if end > 0 else t
                p = int(t[end + 2:]) if end > 0 and len(t) > end + 1 and t[end + 1] == ":" else default_port
                return h, p
            if ":" in t:
                h, _, pstr = t.rpartition(":")
                if pstr.isdigit():
                    return h, int(pstr)
            return t, default_port

        if method == "CONNECT":
            h, p = split_host_port(target, 443)
            return h, p, True

        if target.lower().startswith("http://") or target.lower().startswith("https://"):
            u = urllib.parse.urlparse(target)
            h = u.hostname or ""
            p = u.port or (443 if u.scheme == "https" else 80)
            return h, p, False

        h, p = split_host_port(host_header, 80)
        return h, p, False

    @staticmethod
    def _rebuild_plain_http(method: str, target: str, headers: list[str], body: bytes, host: str, port: int) -> bytes:
        from urllib.parse import urlparse
        path = target
        if target.lower().startswith("http"):
            u = urlparse(target)
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
        out_headers = []
        has_host = False
        for h in headers:
            if not h:
                continue
            low = h.lower()
            if low.startswith("proxy-connection:") or low.startswith("connection:"):
                continue
            if low.startswith("host:"):
                has_host = True
            out_headers.append(h)
        if not has_host:
            host_val = host if port in (80, 443) else f"{host}:{port}"
            out_headers.insert(0, f"Host: {host_val}")
        out_headers.append("Connection: close")
        head_str = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(out_headers) + "\r\n\r\n"
        return head_str.encode("iso-8859-1") + body

    @staticmethod
    def _send_simple(client: socket.socket, code: int, reason: str, body: bytes, content_type: str = "text/plain; charset=utf-8"):
        try:
            header = (
                f"HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("utf-8")
            client.sendall(header + body)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass


class _ThreadedProxyTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SiteProxyServer:
    """可独立测试的网站白名单代理；默认监听 127.0.0.1 随机可用端口"""
    def __init__(self, rules_getter, blocked_callback, host: str = "127.0.0.1", port: int = 17890,
                 connect_upstream_func=None):
        self.rules_getter = rules_getter
        self.on_blocked = blocked_callback
        self.connect_upstream_func = connect_upstream_func
        self.resolver = SourceProcessResolver()
        try:
            self._srv = _ThreadedProxyTCPServer((host, port), _ProxyHandler)
        except OSError:
            # 默认端口被占时自动换系统分配的空闲端口
            self._srv = _ThreadedProxyTCPServer((host, 0), _ProxyHandler)
        self._srv.get_rules = rules_getter
        self._srv.on_blocked = blocked_callback
        self._srv.resolver = self.resolver
        self._srv.test_client_is_browser = None

        # 注意：这里必须直接调用独立的底层直连函数，绝不能回调 self._srv.connect_upstream 自身（会造成无限递归）
        if connect_upstream_func is not None:
            self._srv.connect_upstream = connect_upstream_func
        else:
            self._srv.connect_upstream = self._default_connect_upstream

        self.host = self._srv.server_address[0]
        self.port = self._srv.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def test_client_is_browser(self):
        return self._srv.test_client_is_browser

    @test_client_is_browser.setter
    def test_client_is_browser(self, val):
        self._srv.test_client_is_browser = val

    @staticmethod
    def _default_connect_upstream(host: str, port: int):
        try:
            return socket.create_connection((host, port), timeout=10)
        except OSError:
            return None

    def start(self):
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.5},
                                            daemon=True, name="SiteProxy")
            self._thread.start()

    def stop(self):
        try:
            self._srv.shutdown()
            self._srv.server_close()
        except Exception:
            pass


# ---------------- Windows 系统代理注册表操作 ----------------
def refresh_wininet_proxy():
    """通知所有浏览器系统代理已变更（Chrome/Edge 无需重启即生效）"""
    import ctypes
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


class SystemProxyManager:
    def read_current(self) -> dict:
        result = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "",
                  "AutoConfigURL": "", "has_AutoConfigURL": False}
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_READ)
            try:
                for name, default in [("ProxyEnable", 0), ("ProxyServer", ""), ("ProxyOverride", "")]:
                    try:
                        val, _ = winreg.QueryValueEx(key, name)
                        result[name] = val
                    except FileNotFoundError:
                        result[name] = default
                try:
                    val, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                    result["AutoConfigURL"] = val
                    result["has_AutoConfigURL"] = True
                except FileNotFoundError:
                    pass
            finally:
                winreg.CloseKey(key)
        except FileNotFoundError:
            pass
        return result

    def apply_local_proxy(self, port: int):
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port}")
            # 本机与局域网地址不走代理，避免内网系统受影响
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.*;<local>")
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except FileNotFoundError:
                pass
        finally:
            winreg.CloseKey(key)
        refresh_wininet_proxy()

    def restore(self, saved: dict):
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE)
        try:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(saved.get("ProxyEnable", 0)))
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, str(saved.get("ProxyServer", "")))
            winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, str(saved.get("ProxyOverride", "")))
            if saved.get("has_AutoConfigURL"):
                winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, str(saved.get("AutoConfigURL", "")))
            else:
                try:
                    winreg.DeleteValue(key, "AutoConfigURL")
                except FileNotFoundError:
                    pass
        finally:
            winreg.CloseKey(key)
        refresh_wininet_proxy()


# ---------------- 本机浏览器程序检测（用于一键把浏览器加入程序白名单） ----------------
BROWSER_APP_PATHS = ["chrome.exe", "msedge.exe", "firefox.exe", "360se.exe", "QQBrowser.exe", "brave.exe"]


def detect_installed_browsers() -> list[tuple[str, str]]:
    found = []
    seen = set()
    for exe in BROWSER_APP_PATHS:
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                key = winreg.OpenKey(
                    root, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}", 0, winreg.KEY_READ)
                try:
                    path_val, _ = winreg.QueryValueEx(key, None)
                    p = Path(str(path_val))
                    if p.exists() and str(p).lower() not in seen:
                        seen.add(str(p).lower())
                        found.append((exe, str(p)))
                finally:
                    winreg.CloseKey(key)
            except FileNotFoundError:
                continue
    return found
