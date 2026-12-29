# -*- coding: utf-8 -*-
import http.client
import http.server
import json
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path

from web_guard import SiteProxyServer, normalize_domain_input, match_site
from focus_guard import GuardCore


def test_domain_matching():
    assert normalize_domain_input("https://Developer.Aliyun.com/article/123?x=1") == "developer.aliyun.com"
    assert normalize_domain_input("github.com.") == "github.com"
    rules = [{"value": "github.com", "enabled": True}, {"value": "mdn.dev", "enabled": False}]
    assert match_site("github.com", rules)
    assert match_site("api.github.com", rules)
    assert not match_site("evil-github.com", rules)
    assert not match_site("github.com.evil.com", rules)
    assert not match_site("mdn.dev", rules)
    print("PASS test_domain_matching")


def test_proxy_real_traffic():
    # 1) 本机起一个假目标网站
    hit_counter = {"count": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hit_counter["count"] += 1
            body = b"HELLO_TARGET"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    # 域名解析覆盖：测试域名都指向本机假网站（若未拦截成功就会打到假网站）
    def fake_connect(host: str, port: int):
        try:
            return socket.create_connection(("127.0.0.1", http_port), timeout=3)
        except OSError:
            return None

    blocked_log = []
    rules = [{"value": "allowed.test", "enabled": True}]
    proxy = SiteProxyServer(
        rules_getter=lambda: rules,
        blocked_callback=lambda h, s: blocked_log.append((h, s)),
        port=0,
        connect_upstream_func=fake_connect,
    )
    proxy.start()
    pport = proxy.port

    def http_get_via_proxy(url: str) -> tuple[int, bytes]:
        # 用 HTTP 客户端显式指定代理，连的不是真实域名所以只走到本机代理端口
        conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
        try:
            conn.request("GET", url)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    try:
        # A) 真实来源为 python.exe（非浏览器）：即使目标不在网站白名单也放行
        proxy.test_client_is_browser = None
        st, body = http_get_via_proxy("http://notallowed.test/page")
        assert st == 200 and body == b"HELLO_TARGET", f"非浏览器流量不应被误伤: {st}"

        # B) 浏览器来源：白名单放行（含子域名），非白名单直接 403 且不连目标站
        proxy.test_client_is_browser = True
        before = hit_counter["count"]
        st, _ = http_get_via_proxy("http://notallowed.test/page")
        assert st == 403, f"非白名单网站应返回 403, 实际 {st}"
        assert hit_counter["count"] == before, "被拦截的请求绝不能连接到目标网站"
        assert len(blocked_log) >= 1

        st, body = http_get_via_proxy("http://allowed.test/a")
        assert st == 200 and body == b"HELLO_TARGET"
        st, body = http_get_via_proxy("http://sub.allowed.test/a")
        assert st == 200 and body == b"HELLO_TARGET"

        # C) HTTPS CONNECT 隧道：白名单放行并透传数据，非白名单拒绝且返回 403
        # 注：fake_connect 返回的是 HTTP 服务器，CONNECT 后我们发一个普通 HTTP 文本验证隧道字节透传
        s = socket.create_connection(("127.0.0.1", pport), timeout=5)
        s.sendall(f"CONNECT allowed.test:{http_port} HTTP/1.1\r\nHost: allowed.test:{http_port}\r\n\r\n".encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += s.recv(1024)
        assert b"200" in resp.split(b"\r\n")[0], f"白名单 CONNECT 应回 200: {resp[:80]}"
        s.sendall(b"GET /tunnel HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
        tun_data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            tun_data += chunk
        assert b"HELLO_TARGET" in tun_data, "CONNECT 隧道内数据未正常透传"
        s.close()

        s = socket.create_connection(("127.0.0.1", pport), timeout=5)
        s.sendall(b"CONNECT bilibili.test:443 HTTP/1.1\r\nHost: bilibili.test\r\n\r\n")
        resp = s.recv(1024)
        assert b"403" in resp.split(b"\r\n")[0], f"非白名单 CONNECT 应回 403: {resp[:80]}"
        s.close()
        print("PASS test_proxy_real_traffic")
    finally:
        proxy.stop()
        http_srv.shutdown()
        http_srv.server_close()


class FakeProxyManager:
    """模拟系统注册表代理，测试全程绝不碰真实系统网络设置"""
    def __init__(self):
        self.current = {
            "ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": "",
            "AutoConfigURL": "", "has_AutoConfigURL": False,
        }

    def read_current(self):
        return dict(self.current)

    def apply_local_proxy(self, port: int):
        self.current.update({
            "ProxyEnable": 1, "ProxyServer": f"127.0.0.1:{port}",
            "ProxyOverride": "localhost;127.*;<local>", "has_AutoConfigURL": False,
        })
        self.current.pop("AutoConfigURL", None)

    def restore(self, saved: dict):
        self.current = dict(saved)


def test_core_web_guard_lifecycle():
    tmp = Path(tempfile.mkdtemp(prefix="fg_web_test_"))
    cores = []
    fake = FakeProxyManager()
    fake.current["ProxyServer"] = "original-proxy:8080"  # 模拟用户原本就有代理，停止后必须恢复这个
    fake.current["ProxyEnable"] = 0
    try:
        core = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        cores.append(core)
        core.proxy_mgr = fake
        core.add_site("https://github.com/topics/java", "测试")
        assert core.cfg["site_whitelist"][0]["value"] == "github.com"
        assert not core.add_site("github.com", "重复")  # 去重

        core.set_web_guard_enabled(True)
        core.start_mode("enforce", 30)
        assert core.site_server is not None
        expected_server = f"127.0.0.1:{core.site_server.port}"
        assert fake.current["ProxyEnable"] == 1 and fake.current["ProxyServer"] == expected_server
        assert core.cfg["saved_proxy"]["ProxyServer"] == "original-proxy:8080"

        # 模拟用户试图去系统设置改掉代理绕过
        fake.current["ProxyServer"] = "8.8.8.8:8080"
        fake.current["ProxyEnable"] = 0
        core._last_proxy_check = 0
        core.check_proxy_tamper()
        assert fake.current["ProxyServer"] == expected_server and fake.current["ProxyEnable"] == 1

        # 停止拦截必须恢复原代理
        core.stop_guard()
        assert fake.current["ProxyServer"] == "original-proxy:8080" and fake.current["ProxyEnable"] == 0
        assert core.cfg["saved_proxy"] is None

        # 模拟开启状态下被强杀：代理残留在系统里，重开软件并发现锁定已失效/或正常退出时恢复
        core.start_mode("enforce", 30)
        assert fake.current["ProxyEnable"] == 1
        core2 = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        cores.append(core2)
        core2.proxy_mgr = fake
        # 模拟到期或外部将 mode 置 off，但 saved_proxy 未清、代理仍指向本地
        core2.cfg["mode"] = "off"
        core2.cfg["lock_until"] = 0
        core2._save_unlocked()
        core2.start_engine()
        time.sleep(0.3)
        assert fake.current["ProxyServer"] == "original-proxy:8080", "重开自检必须恢复孤儿代理"
        core2.shutdown()
        print("PASS test_core_web_guard_lifecycle")
    finally:
        for c in cores:
            c.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


def test_proxy_real_default_upstream():
    """专门覆盖生产默认分支（不传 connect_upstream_func），防死循环回归"""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"REAL_UPSTREAM_OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    # 白名单放行 127.0.0.1，使用默认真实 socket.create_connection 直连上游
    proxy = SiteProxyServer(
        rules_getter=lambda: [{"value": "127.0.0.1", "enabled": True}],
        blocked_callback=lambda h, s: None,
        port=0,  # 默认真实连接函数（不注入 fake）
    )
    proxy.test_client_is_browser = True  # 模拟浏览器
    proxy.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("GET", f"http://127.0.0.1:{http_port}/hello")
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        assert resp.status == 200 and body == b"REAL_UPSTREAM_OK", f"默认上游分支失败: {resp.status} {body}"
        print("PASS test_proxy_real_default_upstream")
    finally:
        proxy.stop()
        http_srv.shutdown()
        http_srv.server_close()


def test_blocked_sites_fill_and_copy():
    import tkinter as tk
    import focus_guard
    from focus_guard import BlockedSitesDialog

    tmp = Path(tempfile.mkdtemp(prefix="fg_blocked_test_"))
    root = None
    core = None
    try:
        core = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        core.add_site("github.com", "已在白名单")
        # 模拟拦截回调
        core._on_site_blocked("g.alicdn.com", "chrome.exe")
        core._on_site_blocked("g.alicdn.com", "chrome.exe")  # 60秒内日志节流，但计数应累加为2
        core._on_site_blocked("img.alicdn.com", "chrome.exe")
        core._on_site_blocked("api.github.com", "chrome.exe")  # 实际已在 github.com 白名单内
        core._on_site_blocked("www.bilibili.com", "chrome.exe")  # 娱乐站
        # 写一条"上次运行"的历史日志（不在内存 stats 里），验证日志补漏
        log_file = tmp / "logs" / f"guard-{time.strftime('%Y%m%d')}.log"
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [网站拦截] 浏览器尝试访问 cdn-old.example.cn（chrome.exe）→ 不在网站白名单\n")

        rows = {r["host"]: r for r in core.get_blocked_sites(include_log=True)}
        assert rows["g.alicdn.com"]["count"] == 2
        assert rows["cdn-old.example.cn"]["count"] == 1  # 日志补漏成功
        assert rows["api.github.com"]["in_whitelist"] is True  # 识别出属于 github.com 白名单

        root = tk.Tk()
        root.withdraw()
        # 测试时不弹模态提示框
        orig_showinfo = focus_guard.messagebox.showinfo
        focus_guard.messagebox.showinfo = lambda *a, **k: None
        try:
            dlg = BlockedSitesDialog(root, core, lambda: None)
            selected_hosts = dlg._selected_hosts()
            assert "g.alicdn.com" in selected_hosts and "cdn-old.example.cn" in selected_hosts
            assert "www.bilibili.com" not in selected_hosts, "娱乐站绝不能默认被选中"
            assert "api.github.com" not in selected_hosts, "已在白名单的域名不应默认选中"

            dlg.copy_selected()
            clip = root.clipboard_get()
            assert "g.alicdn.com" in clip and "cdn-old.example.cn" in clip

            dlg.add_selected()
            assert "g.alicdn.com" in [x["value"] for x in core.cfg["site_whitelist"]]
            assert "www.bilibili.com" not in [x["value"] for x in core.cfg["site_whitelist"]]
            dlg.destroy()
        finally:
            focus_guard.messagebox.showinfo = orig_showinfo
        print("PASS test_blocked_sites_fill_and_copy")
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass
        if core is not None:
            core.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_domain_matching()
    test_proxy_real_traffic()
    test_proxy_real_default_upstream()
    test_core_web_guard_lifecycle()
    test_blocked_sites_fill_and_copy()
    print("\nALL WEB GUARD TESTS PASSED")
