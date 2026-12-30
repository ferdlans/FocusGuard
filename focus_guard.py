# -*- coding: utf-8 -*-
"""
专注守卫 FocusGuard
锁定期间只放行白名单程序；Windows 系统目录与本程序硬保护；支持试运行、密码锁、开机自启恢复、到点自动解锁。
"""
import fnmatch
import hashlib
import hmac
import json
import os
import queue
import random
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import winreg
from pathlib import Path

import psutil
import pystray
from PIL import Image, ImageDraw

from web_guard import (
    SiteProxyServer, SystemProxyManager, normalize_domain_input, match_site,
    DEV_SITE_PRESETS, detect_installed_browsers,
)

# ---------------- 路径与常量 ----------------
IS_FROZEN = getattr(sys, "frozen", False)
APP_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "focus_guard_data"
LOG_DIR = DATA_DIR / "logs"
CONFIG_PATH = DATA_DIR / "config.json"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "FocusMindGuard"

# 桌面/系统稳定运行必需的进程，硬保护，连白名单都不用加
PROTECTED_NAMES = {
    "focusguard.exe",
    "registry", "memcompression", "system", "system idle process", "idle", "secure system",
    "explorer.exe", "dwm.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe",
    "lsass.exe", "services.exe", "svchost.exe", "sihost.exe", "taskhostw.exe",
    "runtimebroker.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "searchhost.exe", "searchapp.exe", "searchindexer.exe", "systemsettings.exe",
    "applicationframehost.exe", "conhost.exe", "dllhost.exe", "fontdrvhost.exe",
    "userinit.exe", "logonui.exe", "audiodg.exe", "ctfmon.exe", "textinputhost.exe",
    "lockapp.exe", "spoolsv.exe", "wmiprvse.exe", "msmpeng.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe", "systemsettingsbroker.exe",
    "unsecapp.exe", "aggregatorhost.exe", "backgroundtaskhost.exe", "system.exe",
    "registry.exe", "memory compression", "secure system",
}

# 首次使用默认放入的非系统开发工具进程名（浏览器故意不放，避免留刷视频的后门）
DEFAULT_WHITELIST_NAMES = [
    "idea64.exe", "code.exe", "phpstorm64.exe", "webstorm64.exe", "datagrip64.exe",
    "devenv.exe", "studio64.exe", "cursor.exe", "java.exe", "javaw.exe",
]

MODE_TEXT = {"off": "未开启", "trial": "试运行（只记录，不结束程序）", "enforce": "严格拦截中"}
MIN_PASSWORD_LEN = 6

# 一键补白时默认不自动勾选的娱乐/视频域名（防顺手把视频站放进白名单）
ENTERTAINMENT_DOMAINS = (
    "bilibili.com", "bilibili.tv", "bilivideo.com", "douyin.com", "tiktok.com",
    "youtube.com", "youtu.be", "iqiyi.com", "youku.com", "weibo.com", "zhihu.com",
    "kuaishou.com", "huya.com", "douyu.com", "twitch.tv",
)


def _is_entertainment(domain: str) -> bool:
    d = (domain or "").lower()
    return any(d == e or d.endswith("." + e) for e in ENTERTAINMENT_DOMAINS)


# ---------------- 密码工具（只存加盐哈希，不存明文） ----------------
def hash_password(password: str, salt_hex: str = "") -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return salt.hex(), digest.hex()


def verify_password(password: str, cfg: dict) -> bool:
    if not cfg.get("password_hash") or not cfg.get("password_salt"):
        return False
    _, digest = hash_password(password, cfg["password_salt"])
    return hmac.compare_digest(digest, cfg["password_hash"])


def generate_password(length: int = 8) -> str:
    # 纯数字 8 位密码，手机键盘/小键盘输入都方便
    return "".join(random.SystemRandom().choice("0123456789") for _ in range(length))


# ---------------- 白名单与保护规则（纯逻辑，可单测） ----------------
def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p)).replace("/", "\\")


def _is_under(child: str, parent: str) -> bool:
    try:
        c = _norm(child)
        p = _norm(parent).rstrip("\\")
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def matches_whitelist(name: str, exe_path: str, whitelist: list) -> bool:
    lname = (name or "").lower()
    for item in whitelist:
        if not item.get("enabled", True):
            continue
        value = item.get("value", "").strip()
        if not value:
            continue
        by = item.get("match_by", "path")
        if by == "path" and exe_path and _norm(exe_path) == _norm(value):
            return True
        if by == "name" and fnmatch.fnmatch(lname, value.lower()):
            return True
        if by == "dir" and exe_path and _is_under(exe_path, value):
            return True
    return False


def classify_process(pid: int, name: str, exe_path: str | None,
                     whitelist: list, own_pid: int, windows_dir: str) -> tuple[str, str]:
    """返回 (动作, 原因)：动作 kill=应结束，skip=放行"""
    lname = (name or "").lower()
    if pid == own_pid or pid == os.getppid():
        return "skip", "own_or_parent_pid"
    if lname in PROTECTED_NAMES:
        return "skip", "protected_name"
    if not exe_path:
        # 拿不到路径（权限不足等）宁可放过，绝不误杀系统关键进程
        return "skip", "no_path"
    if _is_under(exe_path, windows_dir):
        return "skip", "windows_dir"
    if matches_whitelist(name, exe_path, whitelist):
        return "skip", "whitelist"
    return "kill", "not_in_whitelist"


# ---------------- 自启动注册表 ----------------
def get_launch_command() -> str:
    if IS_FROZEN:
        return f'"{sys.executable}" --autostart'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    exe = str(pythonw) if pythonw.exists() else sys.executable
    return f'"{exe}" "{Path(__file__).resolve()}" --autostart'


def set_autostart_registry(enable: bool):
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE)
    try:
        if enable:
            winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, get_launch_command())
        else:
            try:
                winreg.DeleteValue(key, RUN_VALUE_NAME)
            except FileNotFoundError:
                pass
    finally:
        winreg.CloseKey(key)


# ---------------- 核心控制与拦截引擎 ----------------
class GuardCore:
    def __init__(self, cfg_path: Path = CONFIG_PATH, log_dir: Path = LOG_DIR):
        self.cfg_path = cfg_path
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.events: queue.Queue[str] = queue.Queue()
        self.cfg = self._load()
        self.killed_total = 0
        self.trial_total = 0
        self._reported: set = set()
        self._fail_counts: dict = {}   # key=(pid, create_time) -> 连续结束失败次数
        self._gave_up: set = set()     # 连续失败达到 max_kill_attempts 的进程，不再重试
        self.max_kill_attempts = 50
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # 测试专用：非 None 时只检查指定 pid，避免误伤其他进程
        self.only_pids: set[int] | None = None
        # 网站白名单代理与系统代理管理
        self.proxy_mgr = SystemProxyManager()
        self.site_server: SiteProxyServer | None = None
        self._blocked_site_seen: dict[str, float] = {}
        self.blocked_site_stats: dict[str, dict] = {}
        self._last_proxy_check = 0.0
        # 测试可替换为假的代理管理器，避免测试动真实系统注册表
        self.use_system_proxy = True

    def _default_cfg(self) -> dict:
        return {
            "password_salt": "",
            "password_hash": "",
            "whitelist": [
                {"match_by": "name", "value": n, "note": "默认开发工具", "enabled": True}
                for n in DEFAULT_WHITELIST_NAMES
            ],
            "site_whitelist": [],
            "web_guard_enabled": False,
            "saved_proxy": None,
            "last_proxy_port": None,
            "mode": "off",
            "lock_until": 0,
            "autostart": False,
            "interval_seconds": 2.0,
        }

    def _load(self) -> dict:
        self.cfg_path.parent.mkdir(parents=True, exist_ok=True)
        if self.cfg_path.exists():
            try:
                data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                cfg = self._default_cfg()
                cfg.update(data)
                # 过期锁定自动解除
                if cfg["lock_until"] and cfg["lock_until"] <= time.time():
                    cfg["lock_until"] = 0
                    cfg["mode"] = "off"
                return cfg
            except Exception as e:
                backup = self.cfg_path.with_suffix(".corrupt.bak")
                self.cfg_path.replace(backup)
                self.events.put(f"配置文件损坏已备份，已重置默认配置：{e}")
        cfg = self._default_cfg()
        self.cfg = cfg
        self._save_unlocked()
        return cfg

    def _save_unlocked(self):
        tmp = self.cfg_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.cfg_path)

    def save(self):
        with self.lock:
            self._save_unlocked()

    def is_locked(self) -> bool:
        with self.lock:
            return bool(self.cfg["lock_until"] and self.cfg["lock_until"] > time.time())

    def has_password(self) -> bool:
        return bool(self.cfg.get("password_hash"))

    def set_password(self, password: str):
        salt, digest = hash_password(password)
        with self.lock:
            self.cfg["password_salt"] = salt
            self.cfg["password_hash"] = digest
            self._save_unlocked()

    def check_password(self, password: str) -> bool:
        with self.lock:
            return verify_password(password, self.cfg)

    def set_autostart(self, enable: bool):
        set_autostart_registry(enable)
        with self.lock:
            self.cfg["autostart"] = enable
            self._save_unlocked()

    def add_whitelist(self, match_by: str, value: str, note: str = ""):
        value = value.strip().strip('"')
        if not value:
            return
        with self.lock:
            for it in self.cfg["whitelist"]:
                if it["match_by"] == match_by and it["value"].lower() == value.lower():
                    it["enabled"] = True
                    self._save_unlocked()
                    return
            self.cfg["whitelist"].append(
                {"match_by": match_by, "value": value, "note": note, "enabled": True}
            )
            self._save_unlocked()

    def remove_whitelist_indexes(self, idxs: list[int]):
        with self.lock:
            for i in sorted(idxs, reverse=True):
                if 0 <= i < len(self.cfg["whitelist"]):
                    self.cfg["whitelist"].pop(i)
            self._save_unlocked()

    def toggle_whitelist_indexes(self, idxs: list[int]):
        with self.lock:
            for i in idxs:
                if 0 <= i < len(self.cfg["whitelist"]):
                    it = self.cfg["whitelist"][i]
                    it["enabled"] = not it.get("enabled", True)
            self._save_unlocked()

    # ---- 网站白名单与系统代理 ----
    def add_site(self, value: str, note: str = ""):
        domain = normalize_domain_input(value)
        if not domain:
            return False
        with self.lock:
            for it in self.cfg["site_whitelist"]:
                if normalize_domain_input(it["value"]) == domain:
                    it["enabled"] = True
                    if note:
                        it["note"] = note
                    self._save_unlocked()
                    return False
            self.cfg["site_whitelist"].append(
                {"value": domain, "note": note, "enabled": True}
            )
            self._save_unlocked()
        return True

    def remove_site_indexes(self, idxs: list[int]):
        with self.lock:
            for i in sorted(idxs, reverse=True):
                if 0 <= i < len(self.cfg["site_whitelist"]):
                    self.cfg["site_whitelist"].pop(i)
            self._save_unlocked()

    def toggle_site_indexes(self, idxs: list[int]):
        with self.lock:
            for i in idxs:
                if 0 <= i < len(self.cfg["site_whitelist"]):
                    it = self.cfg["site_whitelist"][i]
                    it["enabled"] = not it.get("enabled", True)
            self._save_unlocked()

    def ensure_site_server(self) -> int:
        if self.site_server is None:
            self.site_server = SiteProxyServer(
                rules_getter=lambda: self.cfg.get("site_whitelist", []),
                blocked_callback=self._on_site_blocked,
            )
            self.site_server.start()
            with self.lock:
                self.cfg["last_proxy_port"] = self.site_server.port
                self._save_unlocked()
        return self.site_server.port

    def _on_site_blocked(self, host: str, src: str):
        now = time.time()
        with self.lock:
            st = self.blocked_site_stats.setdefault(host, {"count": 0, "last_seen": 0.0, "src": src})
            st["count"] += 1
            st["last_seen"] = now
            st["src"] = src
        # 文本日志保持 60 秒节流防刷屏，内存计数每次都累加
        key = f"{src}:{host}"
        last = self._blocked_site_seen.get(key, 0)
        if now - last >= 60:
            self._blocked_site_seen[key] = now
            self._log_line(f"[网站拦截] 浏览器尝试访问 {host}（{src}）→ 不在网站白名单")

    def get_blocked_sites(self, include_log: bool = True) -> list[dict]:
        """汇总被拦截过的子站列表（内存实时精确计数 + 合并今日日志补漏），未加白的排前面、按次数降序"""
        merged: dict[str, dict] = {}
        with self.lock:
            for host, st in self.blocked_site_stats.items():
                merged[host] = dict(st)
            rules = list(self.cfg.get("site_whitelist", []))

        if include_log:
            log_file = self.log_dir / f"guard-{time.strftime('%Y%m%d')}.log"
            if log_file.exists():
                try:
                    pattern = re.compile(r"^\[(?P<ts>[^\]]+)\] \[网站拦截\] 浏览器尝试访问 (?P<host>[^\s（]+)（(?P<src>[^）]*)）")
                    log_counts: dict[str, int] = {}
                    log_last: dict[str, float] = {}
                    log_src: dict[str, str] = {}
                    for line in log_file.read_text(encoding="utf-8", errors="replace").splitlines():
                        m = pattern.search(line)
                        if not m:
                            continue
                        h = m.group("host")
                        log_counts[h] = log_counts.get(h, 0) + 1
                        log_src[h] = m.group("src")
                        try:
                            log_last[h] = time.mktime(time.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S"))
                        except ValueError:
                            pass
                    for h, c in log_counts.items():
                        if h in merged:
                            merged[h]["last_seen"] = max(merged[h].get("last_seen", 0), log_last.get(h, 0))
                        else:
                            merged[h] = {"count": c, "last_seen": log_last.get(h, 0), "src": log_src.get(h, "")}
                except OSError:
                    pass

        result = []
        for host, st in merged.items():
            result.append({
                "host": host,
                "count": st["count"],
                "last_seen": st.get("last_seen", 0.0),
                "src": st.get("src", ""),
                "in_whitelist": match_site(host, rules),
                "is_entertainment": _is_entertainment(host),
            })
        result.sort(key=lambda x: (x["in_whitelist"], -x["count"], x["host"]))
        return result

    def apply_web_guard(self):
        if not self.cfg.get("web_guard_enabled"):
            return
        port = self.ensure_site_server()
        if self.cfg.get("saved_proxy") is None:
            with self.lock:
                self.cfg["saved_proxy"] = self.proxy_mgr.read_current()
                self._save_unlocked()
        if self.use_system_proxy:
            self.proxy_mgr.apply_local_proxy(port)
        self._log_line(f"[网站管控] 已生效：浏览器仅允许访问网站白名单（本地代理 127.0.0.1:{port}）")

    def restore_web_guard(self):
        saved = self.cfg.get("saved_proxy")
        if saved is not None:
            if self.use_system_proxy:
                try:
                    self.proxy_mgr.restore(saved)
                except Exception as e:
                    self._log_line(f"[网站管控] 恢复系统代理异常: {e}")
            with self.lock:
                self.cfg["saved_proxy"] = None
                self._save_unlocked()
            self._log_line("[网站管控] 已恢复原系统代理设置")

    def set_web_guard_enabled(self, enabled: bool):
        with self.lock:
            self.cfg["web_guard_enabled"] = bool(enabled)
            self._save_unlocked()
        if self.cfg["mode"] != "off":
            if enabled:
                self.apply_web_guard()
            else:
                self.restore_web_guard()

    def check_proxy_tamper(self):
        if not (self.use_system_proxy and self.cfg.get("web_guard_enabled")):
            return
        if self.cfg.get("saved_proxy") is None or self.site_server is None:
            return
        now = time.time()
        if now - self._last_proxy_check < 4.0:
            return
        self._last_proxy_check = now
        cur = self.proxy_mgr.read_current()
        expected = f"127.0.0.1:{self.site_server.port}".lower()
        if int(cur.get("ProxyEnable", 0)) != 1 or str(cur.get("ProxyServer", "")).lower() != expected:
            self.proxy_mgr.apply_local_proxy(self.site_server.port)
            self._log_line("[防篡改] 检测到系统代理被修改，已自动改回网站白名单代理")

    def start_mode(self, mode: str, lock_minutes: int | None):
        """mode: trial / enforce。lock_minutes 在严格模式下必填（到点自动解锁）"""
        assert mode in ("trial", "enforce")
        old_cfg_backup = dict(self.cfg)
        with self.lock:
            self.cfg["mode"] = mode
            if lock_minutes is not None and lock_minutes > 0:
                self.cfg["lock_until"] = time.time() + lock_minutes * 60
            elif mode == "enforce":
                raise ValueError("严格拦截必须设置锁定分钟数")
            else:
                self.cfg["lock_until"] = 0
            self._reported.clear()
            self._fail_counts.clear()
            self._gave_up.clear()
            self._save_unlocked()
        try:
            if self.cfg.get("web_guard_enabled"):
                self.apply_web_guard()
            else:
                self.restore_web_guard()
        except Exception as e:
            with self.lock:
                self.cfg["mode"] = old_cfg_backup.get("mode", "off")
                self.cfg["lock_until"] = old_cfg_backup.get("lock_until", 0)
                self._save_unlocked()
            self.restore_web_guard()
            raise e
        self._log_line(f"模式切换为 {MODE_TEXT[mode]}，lock_until={self.cfg['lock_until']:.0f}")

    def stop_guard(self):
        self.restore_web_guard()
        with self.lock:
            self.cfg["mode"] = "off"
            self.cfg["lock_until"] = 0
            self._save_unlocked()
        self._log_line("拦截已停止")

    def _log_line(self, text: str):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{now}] {text}"
        self.events.put(line)
        try:
            fpath = self.log_dir / f"guard-{time.strftime('%Y%m%d')}.log"
            with open(fpath, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def scan_once(self) -> int:
        """扫描一轮，返回本次新发现并处理的非白名单进程数"""
        with self.lock:
            mode = self.cfg["mode"]
            whitelist = list(self.cfg["whitelist"])
        if mode not in ("trial", "enforce"):
            return 0

        now = time.time()
        expired = False
        with self.lock:
            if self.cfg["lock_until"] and self.cfg["lock_until"] <= now:
                self.cfg["lock_until"] = 0
                self.cfg["mode"] = "off"
                self._save_unlocked()
                self._log_line("锁定时间已到，自动停止拦截并解锁")
                expired = True
            mode = self.cfg["mode"]
        if expired:
            self.restore_web_guard()
            return 0
        self.check_proxy_tamper()

        windows_dir = os.environ.get("SystemRoot", r"C:\Windows")
        own_pid = os.getpid()
        handled = 0
        current_keys = set()

        for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            try:
                pid = proc.info["pid"]
                if self.only_pids is not None and pid not in self.only_pids:
                    continue
                name = proc.info["name"] or ""
                try:
                    exe_path = proc.info["exe"] or ""
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    exe_path = ""
                action, reason = classify_process(
                    pid, name, exe_path, whitelist, own_pid, windows_dir
                )
                if action == "skip":
                    continue
                key = (pid, proc.info.get("create_time"))
                current_keys.add(key)
                if mode == "trial":
                    if key not in self._reported:
                        self._reported.add(key)
                        self.trial_total += 1
                        self._log_line(f"[试运行-会拦截] {name} (PID {pid}) {exe_path}")
                    continue

                # enforce 模式：结束进程
                if key in self._gave_up:
                    continue
                try:
                    p = psutil.Process(pid)
                    p.terminate()
                    try:
                        p.wait(timeout=0.6)
                    except psutil.TimeoutExpired:
                        p.kill()
                        try:
                            p.wait(timeout=0.6)
                        except psutil.TimeoutExpired:
                            pass
                    # 确认进程是否真的死透：terminate 返回成功但进程仍活着，视为本次失败继续重试
                    still_alive = False
                    try:
                        still_alive = psutil.Process(pid).is_running()
                    except psutil.NoSuchProcess:
                        still_alive = False
                    if still_alive:
                        raise psutil.TimeoutExpired(1.2)
                    if key not in self._reported:
                        self._reported.add(key)
                        self.killed_total += 1
                        handled += 1
                        self._log_line(f"[已结束] {name} (PID {pid}) {exe_path} - 不在白名单")
                    self._fail_counts.pop(key, None)
                except psutil.NoSuchProcess:
                    # 进程已自行退出，不算失败，不刷日志
                    continue
                except (psutil.AccessDenied, Exception) as e:
                    fails = self._fail_counts.get(key, 0) + 1
                    self._fail_counts[key] = fails
                    if fails == 1:
                        self._log_line(
                            f"结束失败 {name} (PID {pid}): {type(e).__name__}（将持续重试至 {self.max_kill_attempts} 次）")
                    if fails >= self.max_kill_attempts:
                        self._gave_up.add(key)
                        self._fail_counts.pop(key, None)
                        self._log_line(
                            f"确认无法结束 {name} (PID {pid})：已连续失败 {fails} 次，本次锁定不再重试")
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except Exception as e:
                self._log_line(f"扫描进程异常: {type(e).__name__}: {e}")

        # 清理已退出进程的缓存，防内存膨胀
        if len(self._reported) > 500:
            self._reported.intersection_update(current_keys)
        if self._fail_counts:
            for k in list(self._fail_counts.keys()):
                if k not in current_keys:
                    self._fail_counts.pop(k, None)
        if self._gave_up:
            self._gave_up.intersection_update(current_keys)
        return handled

    def run_loop(self):
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as e:
                self._log_line(f"引擎循环异常: {type(e).__name__}: {e}")
            self._stop.wait(2.0)

    def start_engine(self):
        # 启动时检查：若配置里仍是锁定且未到期，自动恢复拦截（防重启绕过）
        with self.lock:
            if self.cfg["lock_until"] and self.cfg["lock_until"] <= time.time():
                self.cfg["lock_until"] = 0
                self.cfg["mode"] = "off"
            self._save_unlocked()

        # 代理自检：防上次被任务管理器强杀后浏览器指向死代理打不开网页
        try:
            if self.use_system_proxy:
                cur = self.proxy_mgr.read_current()
                last_port = self.cfg.get("last_proxy_port")
                orphan = (str(cur.get("ProxyServer", "")).lower() == f"127.0.0.1:{last_port}"
                          if last_port else False)
                if self.cfg["mode"] == "off" and (self.cfg.get("saved_proxy") or orphan):
                    if self.cfg.get("saved_proxy"):
                        self.restore_web_guard()
                    else:
                        self.proxy_mgr.restore({"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""})
                        self._log_line("[自检] 检测到残留的本地代理设置，已自动恢复直连")
                elif self.cfg["mode"] != "off" and self.cfg.get("web_guard_enabled"):
                    self.apply_web_guard()
        except Exception as e:
            self._log_line(f"代理自检异常: {e}")

        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self.run_loop, daemon=True, name="GuardEngine")
            self._thread.start()

    def shutdown(self):
        # 退出软件必须先恢复系统代理，避免浏览器指向已关闭的本地代理而断网
        self.restore_web_guard()
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        if self.site_server is not None:
            self.site_server.stop()


# ---------------- 图形界面 ----------------
class PasswordDialog(tk.Toplevel):
    def __init__(self, master, title="输入密码", prompt="请输入密码："):
        super().__init__(master)
        self.result = None
        self.title(title)
        self.resizable(False, False)
        self.attributes("-topmost", True)
        self.configure(bg="#ffffff")
        ttk.Label(self, text=prompt).pack(padx=24, pady=(18, 8))
        self.var = tk.StringVar()
        entry = ttk.Entry(self, textvariable=self.var, show="*", width=32)
        entry.pack(padx=24, pady=4)
        entry.focus_set()
        btns = ttk.Frame(self)
        btns.pack(pady=16)
        ttk.Button(btns, text="确定", command=self._ok).pack(side="left", padx=8)
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="left", padx=8)
        self.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self.destroy())
        self.transient(master)
        self.grab_set()
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.wait_window()

    def _ok(self):
        self.result = self.var.get()
        self.destroy()


class ProcessPickerDialog(tk.Toplevel):
    """列出当前正在运行的进程，勾选后按路径加入白名单"""
    def __init__(self, master, on_add):
        super().__init__(master)
        self.on_add = on_add
        self.title("从正在运行的程序中选择")
        self.geometry("760x480")
        self.attributes("-topmost", True)
        self.transient(master)
        cols = ("name", "path")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", selectmode="extended")
        self.tree.heading("name", text="进程名")
        self.tree.heading("path", text="完整路径")
        self.tree.column("name", width=180, anchor="w")
        self.tree.column("path", width=560, anchor="w")
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="top", fill="both", expand=True, padx=10, pady=(10, 4))
        sb.place(relx=1.0, x=-28, y=10, height=420, anchor="ne")
        bar = ttk.Frame(self)
        bar.pack(pady=8)
        ttk.Button(bar, text="把选中项加入白名单", command=self._confirm).pack(side="left", padx=8)
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="left", padx=8)
        self.items = {}
        self._load()

    def _load(self):
        rows = []
        for p in psutil.process_iter(["pid", "name", "exe"]):
            try:
                exe = p.info["exe"]
                name = p.info["name"]
                if not exe or not name:
                    continue
                if _is_under(exe, os.environ.get("SystemRoot", r"C:\Windows")):
                    continue
                rows.append((name, exe))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        seen = set()
        for name, exe in sorted(set(rows)):
            if exe.lower() in seen:
                continue
            seen.add(exe.lower())
            iid = self.tree.insert("", "end", values=(name, exe))
            self.items[iid] = exe

    def _confirm(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选中至少一行", parent=self)
            return
        for iid in sel:
            self.on_add(self.items[iid])
        self.destroy()


class BlockedSitesDialog(tk.Toplevel):
    """展示被拦截过的子站，支持一键复制或一键加入网站白名单（非模态，可边看日志边操作）"""
    def __init__(self, master, core: GuardCore, on_changed):
        super().__init__(master)
        self.core = core
        self.on_changed = on_changed
        self.title("被拦截的网站记录 — 一键补白")
        self.geometry("860x560")
        self.attributes("-topmost", True)

        top_bar = ttk.Frame(self)
        top_bar.pack(fill="x", padx=10, pady=(10, 4))
        self.exclude_ent_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top_bar, text="自动选择时排除常见视频/娱乐站（防止顺手放行 B 站抖音）",
                        variable=self.exclude_ent_var, command=self._select_default).pack(side="left")
        ttk.Button(top_bar, text="重新刷新列表", command=self.refresh_list).pack(side="right")

        cols = ("domain", "count", "status", "time")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", selectmode="extended")
        for col, text, w in [
            ("domain", "被拦截的域名/子站", 340), ("count", "记录次数", 80),
            ("status", "当前状态", 160), ("time", "最近拦截时间", 160),
        ]:
            self.tree.heading(col, text=text)
            self.tree.column(col, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=10, pady=4)

        self.lbl_hint = ttk.Label(self, text="", foreground="#2b6cb0")
        self.lbl_hint.pack(anchor="w", padx=12)

        btn_bar = ttk.Frame(self)
        btn_bar.pack(fill="x", padx=10, pady=10)
        ttk.Button(btn_bar, text="一键加入网站白名单", command=self.add_selected).pack(side="left", padx=4)
        ttk.Button(btn_bar, text="一键复制选中域名", command=self.copy_selected).pack(side="left", padx=4)
        ttk.Button(btn_bar, text="选中全部未加白的", command=self._select_default).pack(side="left", padx=4)
        ttk.Button(btn_bar, text="清空选择", command=lambda: self.tree.selection_remove(self.tree.selection())).pack(
            side="left", padx=4)
        ttk.Button(btn_bar, text="关闭", command=self.destroy).pack(side="right", padx=4)

        self.rows_by_iid: dict[str, dict] = {}
        self.refresh_list()

    def refresh_list(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self.rows_by_iid.clear()
        items = self.core.get_blocked_sites(include_log=True)
        for it in items:
            status = "已在白名单" if it["in_whitelist"] else (
                "未加白(娱乐站)" if it["is_entertainment"] else "未加白(可补)")
            ts_text = time.strftime("%H:%M:%S", time.localtime(it["last_seen"])) if it["last_seen"] else ""
            iid = self.tree.insert("", "end", values=(it["host"], it["count"], status, ts_text))
            self.rows_by_iid[iid] = it
        self.lbl_hint.configure(
            text=f"共 {len(items)} 个被拦截过的域名。已自动勾选未加白的非娱乐站点，点「一键加入网站白名单」立即生效。")
        self._select_default()

    def _select_default(self):
        exclude_ent = self.exclude_ent_var.get()
        self.tree.selection_remove(self.tree.selection())
        to_sel = []
        for iid, it in self.rows_by_iid.items():
            if it["in_whitelist"]:
                continue
            if exclude_ent and it["is_entertainment"]:
                continue
            to_sel.append(iid)
        if to_sel:
            self.tree.selection_add(*to_sel)

    def _selected_hosts(self) -> list[str]:
        hosts = []
        for iid in self.tree.selection():
            it = self.rows_by_iid.get(iid)
            if it:
                hosts.append(it["host"])
        return hosts

    def copy_selected(self):
        hosts = self._selected_hosts()
        if not hosts:
            self.lbl_hint.configure(text="请先在列表里点选要复制的行（可按住 Ctrl 多选，或用『选中全部未加白的』）。")
            return
        self.clipboard_clear()
        self.clipboard_append("\n".join(hosts))
        self.lbl_hint.configure(text=f"已复制 {len(hosts)} 个域名到剪贴板，可直接 Ctrl+V 粘贴。")

    def add_selected(self):
        hosts = [h for h in self._selected_hosts()]
        if not hosts:
            self.lbl_hint.configure(text="请先选中要加入的域名。")
            return
        added = 0
        for h in hosts:
            if self.core.add_site(h, "拦截记录补白"):
                added += 1
        self.on_changed()
        self.refresh_list()
        messagebox.showinfo(
            "已加入并立即生效",
            f"新加入 {added} 个域名（其余已存在则跳过），共处理 {len(hosts)} 个。\n\n"
            "现在立刻生效！回浏览器刷新网页即可（页面之前缓存了失败资源的话按 Ctrl+F5 强刷）。\n"
            "提示：加的是主域名才含子域名；如果日志里是 cdn1.xxx.com 这类具体子站，想连它的兄弟子站一起放行，"
            "建议手动加主域 xxx.com。",
            parent=self)
        self.lbl_hint.configure(text="加入后白名单已实时更新，回浏览器刷新页面试试。")


class FocusGuardApp:
    def __init__(self, root: tk.Tk, core: GuardCore):
        self.root = root
        self.core = core
        self.tray_icon = None
        self._closing = False
        root.title("专注守卫 FocusGuard")
        root.geometry("940x800")
        root.minsize(860, 720)
        root.protocol("WM_DELETE_WINDOW", self.on_close_window)

        self._build_ui()
        self._start_tray()
        self.core.start_engine()
        self.refresh_ui()
        self.root.after(500, self._poll_events)
        self.root.after(1000, self._tick_refresh)
        self.root.after(800, self._show_first_run_tip)

    def _build_ui(self):
        # 状态卡片
        top = ttk.LabelFrame(self.root, text="运行状态")
        top.pack(fill="x", padx=12, pady=(10, 6))
        self.lbl_mode = ttk.Label(top, text="未开启", font=("Microsoft YaHei UI", 13, "bold"))
        self.lbl_mode.grid(row=0, column=0, sticky="w", padx=12, pady=8)
        self.lbl_lock = ttk.Label(top, text="")
        self.lbl_lock.grid(row=0, column=1, sticky="w", padx=12)
        self.lbl_stats = ttk.Label(top, text="")
        self.lbl_stats.grid(row=1, column=0, columnspan=3, sticky="w", padx=12, pady=(0, 8))

        # 双页签：程序白名单 / 网站白名单
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=12, pady=4)

        # --- Tab1 程序白名单 ---
        tab_prog = ttk.Frame(notebook)
        notebook.add(tab_prog, text="  程序白名单  ")
        wl_frame = ttk.LabelFrame(tab_prog, text="只有这里的程序能运行；C:\\Windows 系统目录已自动保护")
        wl_frame.pack(fill="both", expand=True, padx=8, pady=8)
        cols = ("type", "value", "note", "enabled")
        self.tree = ttk.Treeview(wl_frame, columns=cols, show="headings", height=8, selectmode="extended")
        for col, text, w in [
            ("type", "规则方式", 90), ("value", "路径 / 进程名", 480),
            ("note", "备注", 130), ("enabled", "启用", 60),
        ]:
            self.tree.heading(col, text=text)
            self.tree.column(col, width=w, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=8, pady=(8, 4))

        btn_bar = ttk.Frame(wl_frame)
        btn_bar.pack(fill="x", padx=8, pady=(2, 8))
        buttons = [
            ("添加程序(.exe)", self.add_exe),
            ("按目录添加", self.add_dir),
            ("从运行中进程选", self.add_from_running),
            ("按进程名添加", self.add_name),
            ("删除选中", self.remove_selected),
            ("启用/禁用", self.toggle_selected),
        ]
        for text, cmd in buttons:
            ttk.Button(btn_bar, text=text, command=cmd).pack(side="left", padx=3)

        # --- Tab2 网站白名单 ---
        tab_web = ttk.Frame(notebook)
        notebook.add(tab_web, text="  网站白名单  ")
        web_box = ttk.LabelFrame(tab_web, text="只拦浏览器访问的网站；不影响 IDEA / git / 微信等其它软件联网")
        web_box.pack(fill="both", expand=True, padx=8, pady=8)

        self.web_guard_var = tk.BooleanVar(value=bool(self.core.cfg.get("web_guard_enabled")))
        ttk.Checkbutton(web_box, text="启用网站访问白名单（开始专注时自动接管浏览器网络，停止/到点后自动恢复）",
                        variable=self.web_guard_var, command=self.toggle_web_guard_enabled).pack(
            anchor="w", padx=10, pady=(8, 4))

        site_cols = ("domain", "note", "enabled")
        self.site_tree = ttk.Treeview(web_box, columns=site_cols, show="headings", height=7, selectmode="extended")
        for col, text, w in [("domain", "允许访问的域名（自动包含子域名）", 480), ("note", "备注", 200), ("enabled", "启用", 60)]:
            self.site_tree.heading(col, text=text)
            self.site_tree.column(col, width=w, anchor="w")
        self.site_tree.pack(fill="both", expand=True, padx=8, pady=(4, 4))

        web_btn_bar = ttk.Frame(web_box)
        web_btn_bar.pack(fill="x", padx=8, pady=(2, 4))
        for text, cmd in [
            ("被拦了哪些？一键补白/复制", self.open_blocked_sites_dialog),
            ("添加网站(可批量粘贴网址)", self.add_sites_batch),
            ("一键加开发资料站", self.add_site_presets),
            ("删除选中", self.remove_selected_sites),
            ("启用/禁用", self.toggle_selected_sites),
        ]:
            ttk.Button(web_btn_bar, text=text, command=cmd).pack(side="left", padx=3)

        web_btn_bar2 = ttk.Frame(web_box)
        web_btn_bar2.pack(fill="x", padx=8, pady=(0, 6))
        ttk.Button(web_btn_bar2, text="一键把本机浏览器加入「程序白名单」",
                   command=self.add_local_browsers_to_program_wl).pack(side="left", padx=3)

        ttk.Label(web_box, wraplength=860, justify="left", foreground="#444444", text=(
            "规则说明：加 github.com 就自动允许 www.github.com、api.github.com 等所有子域名；"
            "直接粘贴完整网址会自动提取域名。\n"
            "原理：本地代理只看浏览器要连的域名，HTTPS 加密内容原样透传（不装证书、不弹安全警告）。"
            "锁定期间改系统代理会被自动改回。"
        )).pack(anchor="w", padx=10, pady=(0, 6))

        # 控制区
        ctrl = ttk.LabelFrame(self.root, text="专注控制")
        ctrl.pack(fill="x", padx=12, pady=6)
        ttk.Label(ctrl, text="锁定时长(分钟)：").grid(row=0, column=0, padx=(10, 2), pady=10, sticky="w")
        self.lock_minutes = tk.IntVar(value=120)
        ttk.Spinbox(ctrl, from_=10, to=720, textvariable=self.lock_minutes, width=7).grid(
            row=0, column=1, sticky="w", padx=2)
        self.btn_trial = ttk.Button(ctrl, text="开始试运行(不结束程序)", command=self.start_trial)
        self.btn_trial.grid(row=0, column=2, padx=6)
        self.btn_enforce = ttk.Button(ctrl, text="开始严格拦截", command=self.start_enforce)
        self.btn_enforce.grid(row=0, column=3, padx=6)
        self.btn_stop = ttk.Button(ctrl, text="停止拦截", command=self.stop_guard)
        self.btn_stop.grid(row=0, column=4, padx=6)

        self.autostart_var = tk.BooleanVar(value=bool(self.core.cfg.get("autostart")))
        ttk.Checkbutton(ctrl, text="开机自动启动（防止重启电脑绕过锁定）",
                        variable=self.autostart_var, command=self.toggle_autostart).grid(
            row=1, column=0, columnspan=3, padx=10, sticky="w")
        ttk.Button(ctrl, text="修改密码", command=self.change_password).grid(row=1, column=3, padx=6)
        ttk.Button(ctrl, text="使用说明 / 紧急恢复", command=self.show_help).grid(
            row=1, column=4, padx=6, pady=(0, 8))

        # 日志区
        log_frame = ttk.LabelFrame(self.root, text="拦截动态（被结束的程序 + 被拦截的网站都在这）")
        log_frame.pack(fill="both", padx=12, pady=(6, 10))
        self.log_text = tk.Text(log_frame, height=7, state="disabled", font=("Consolas", 9))
        self.log_text.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        sb = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        sb.pack(side="right", fill="y", pady=8, padx=(0, 8))
        self.log_text.configure(yscrollcommand=sb.set)

    # ---- 托盘 ----
    def _start_tray(self):
        img = Image.new("RGB", (64, 64), "#2b6cb0")
        draw = ImageDraw.Draw(img)
        draw.rectangle((16, 28, 48, 54), fill="white")
        draw.arc((20, 10, 44, 36), 180, 360, fill="white", width=5)
        menu = pystray.Menu(
            pystray.MenuItem("显示主界面", self._tray_show, default=True),
            pystray.MenuItem("停止拦截", lambda: self.root.after(0, self.stop_guard)),
            pystray.MenuItem("退出软件", lambda: self.root.after(0, self.quit_app)),
        )
        self.tray_icon = pystray.Icon("FocusGuard", img, "专注守卫 FocusGuard", menu)
        threading.Thread(target=self.tray_icon.run, daemon=True).start()

    def _tray_show(self, icon=None, item=None):
        self.root.after(0, self._show_window)

    def _show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(200, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()

    def on_close_window(self):
        # 点 X 一律只收进托盘，绝不关闭拦截
        self.root.withdraw()

    # ---- 密码门控 ----
    def ask_password(self, title="需要密码", prompt="当前处于锁定状态，此操作需要密码：") -> bool:
        self._show_window()
        dlg = PasswordDialog(self.root, title=title, prompt=prompt)
        pwd = dlg.result
        if pwd is None:
            return False
        if not self.core.check_password(pwd):
            messagebox.showwarning("密码错误", "密码不对，操作已取消。", parent=self.root)
            return False
        return True

    def ensure_unlocked_permission(self) -> bool:
        """锁定期需要密码；未锁定但已设密码的敏感操作（退出/停止）按需处理"""
        if self.core.is_locked():
            return self.ask_password()
        return True

    # ---- 按钮动作 ----
    def add_exe(self):
        files = filedialog.askopenfilenames(
            parent=self.root, title="选择允许运行的程序",
            filetypes=[("可执行程序", "*.exe"), ("所有文件", "*.*")])
        for f in files:
            self.core.add_whitelist("path", f, "手动添加")
        self.refresh_ui()

    def add_dir(self):
        d = filedialog.askdirectory(parent=self.root, title="选择允许运行的文件夹（其下所有程序放行）")
        if d:
            self.core.add_whitelist("dir", d, "按目录放行")
            self.refresh_ui()

    def add_from_running(self):
        ProcessPickerDialog(
            self.root, lambda p: (self.core.add_whitelist("path", p, "运行中选取"), self.refresh_ui()))

    def add_name(self):
        self._show_window()
        win = tk.Toplevel(self.root)
        win.title("按进程名添加")
        win.attributes("-topmost", True)
        win.resizable(False, False)
        ttk.Label(win, text="进程名（支持 * 通配，例如 myapp.exe 或 dev-*.exe）：").pack(padx=20, pady=(16, 6))
        var = tk.StringVar()
        ttk.Entry(win, textvariable=var, width=36).pack(padx=20)
        ttk.Label(win, text="备注（可留空）：").pack(padx=20, pady=(10, 2), anchor="w")
        note = tk.StringVar()
        ttk.Entry(win, textvariable=note, width=36).pack(padx=20)

        def ok():
            v = var.get().strip()
            if v:
                self.core.add_whitelist("name", v, note.get().strip())
                self.refresh_ui()
            win.destroy()

        ttk.Button(win, text="确定", command=ok).pack(pady=14)
        win.transient(self.root)
        win.grab_set()

    def _selected_indices(self) -> list[int]:
        return [self.tree.index(iid) for iid in self.tree.selection()]

    def remove_selected(self):
        idxs = self._selected_indices()
        if not idxs:
            return
        if not self.ensure_unlocked_permission():
            return
        self.core.remove_whitelist_indexes(idxs)
        self.refresh_ui()

    def toggle_selected(self):
        idxs = self._selected_indices()
        if not idxs:
            return
        if self.core.is_locked() and not self.ask_password():
            return
        self.core.toggle_whitelist_indexes(idxs)
        self.refresh_ui()

    def start_trial(self):
        try:
            self.core.start_mode("trial", None)
        except Exception as e:
            messagebox.showerror("启动失败", str(e), parent=self.root)
            return
        self.refresh_ui()
        messagebox.showinfo(
            "试运行已开始",
            "现在只记录不结束任何程序。\n正常使用一会儿你的开发工具（尤其是 IDE 里运行代码），"
            "看下方日志或日志文件里出现哪些『试运行-会拦截』，把误伤的开发工具加进白名单后，再开始严格拦截。",
            parent=self.root)

    def start_enforce(self):
        mins = self.lock_minutes.get()
        if mins < 10:
            messagebox.showwarning("时长太短", "锁定时长最少 10 分钟。", parent=self.root)
            return

        if self.core.is_locked():
            # 已锁定中：延长时长沿用当前密码；缩短剩余时间必须验当前密码
            cur_until = self.core.cfg.get("lock_until", 0)
            new_until = time.time() + mins * 60
            if new_until < cur_until - 5:
                if not self.ask_password(prompt="你在缩短锁定时间，需要当前密码确认："):
                    return
            ok = messagebox.askyesno(
                "确认调整严格拦截",
                f"当前处于锁定中，本次操作将把锁定截止时间调整为 {mins} 分钟后（到点自动解锁）。\n"
                "密码保持不变。确定继续吗？",
                parent=self.root)
            if not ok:
                return
        else:
            # 未锁定新开启：每次生成新密码，弹窗展示并确认抄好后才生效
            pwd = self._prompt_new_password_for_enforce(mins)
            if not pwd:
                return
            try:
                self.core.set_password(pwd)
            except Exception as e:
                messagebox.showerror("密码保存失败", str(e), parent=self.root)
                return

        try:
            self.core.start_mode("enforce", mins)
        except Exception as e:
            messagebox.showerror("启动失败", str(e), parent=self.root)
            return
        # 严格拦截时强烈建议开自启（防重启绕过），非锁定状态下开启
        if self.autostart_var.get() and not self.core.cfg.get("autostart"):
            try:
                self.core.set_autostart(True)
            except Exception as e:
                self.core._log_line(f"设置开机自启失败: {e}")
        self.refresh_ui()
        messagebox.showinfo("严格拦截已开启", f"将锁定 {mins} 分钟，到点自动解锁。现在可以把本窗口关掉（只会缩到右下角托盘）。", parent=self.root)

    def stop_guard(self):
        if self.core.cfg["mode"] == "off":
            messagebox.showinfo("提示", "当前未在拦截。", parent=self.root)
            return
        # 严格锁定中停止必须密码；试运行中停止也建议有密码则校验，防自己一烦就关
        if self.core.is_locked():
            if not self.ask_password():
                return
        elif self.core.has_password():
            if not self.ask_password(prompt="输入密码确认停止："):
                return
        self.core.stop_guard()
        self.refresh_ui()

    def toggle_autostart(self):
        want = self.autostart_var.get()
        if not want and self.core.is_locked():
            if not self.ask_password(prompt="取消开机自启会削弱防绕过，输入密码："):
                self.autostart_var.set(True)
                return
        try:
            self.core.set_autostart(want)
        except Exception as e:
            messagebox.showerror("失败", f"设置开机自启失败：{e}", parent=self.root)
            self.autostart_var.set(bool(self.core.cfg.get("autostart")))

    def _prompt_new_password_for_enforce(self, mins: int) -> str | None:
        """生成新的 8 位数字密码并弹窗展示；用户点确认后才返回密码（由调用方写入配置），取消返回 None。"""
        pwd = generate_password()
        self._show_window()
        self.root.clipboard_clear()
        self.root.clipboard_append(pwd)

        dlg = tk.Toplevel(self.root)
        dlg.title("本次严格拦截密码")
        dlg.resizable(False, False)
        dlg.transient(self.root)
        dlg.grab_set()  # 模态：确认或取消前不能点主窗口
        dlg.protocol("WM_DELETE_WINDOW", lambda: dlg.destroy())  # 点 X 等同取消

        confirmed = {"ok": False}

        def copy_again():
            self.root.clipboard_clear()
            self.root.clipboard_append(pwd)

        def on_confirm():
            confirmed["ok"] = True
            dlg.destroy()

        ttk.Label(dlg, text=f"本次将锁定 {mins} 分钟，你的新密码是：",
                  font=("Microsoft YaHei UI", 11)).pack(padx=24, pady=(18, 6))
        pwd_label = tk.Label(dlg, text=pwd, font=("Consolas", 32, "bold"), fg="#1a5fb4")
        pwd_label.pack(padx=24, pady=4)
        ttk.Label(
            dlg,
            text="（已自动复制到剪贴板，点输入框粘贴或手机备忘录保存即可）\n"
                 "每次新开启都会换一个新密码，旧密码立即作废。\n"
                 "锁定期间停止拦截、退出软件、修改白名单都需要它。\n"
                 "请先确认已抄好再点下方按钮；点取消不会开启拦截，也不改原密码。",
            justify="left", foreground="#444444",
        ).pack(padx=24, pady=8)

        bar = ttk.Frame(dlg)
        bar.pack(pady=(4, 16))
        ttk.Button(bar, text="重新复制", command=copy_again).pack(side="left", padx=6)
        ttk.Button(bar, text="我已抄好，确认开始拦截", command=on_confirm).pack(side="left", padx=6)
        ttk.Button(bar, text="取消", command=dlg.destroy).pack(side="left", padx=6)

        # 居中到主窗口附近
        dlg.update_idletasks()
        try:
            x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - dlg.winfo_width()) // 2)
            y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - dlg.winfo_height()) // 2)
            dlg.geometry(f"+{x}+{y}")
        except Exception:
            pass

        self.root.wait_window(dlg)
        return pwd if confirmed["ok"] else None

    def set_random_password_flow(self):
        pwd = generate_password()
        self._show_window()
        self.core.set_password(pwd)
        self.root.clipboard_clear()
        self.root.clipboard_append(pwd)
        messagebox.showinfo(
            "密码已生成并复制",
            f"你的退出/解锁密码是：\n\n{pwd}\n\n"
            "已复制到剪贴板。请立刻把它发到手机备忘录/微信文件传输助手，或抄在纸上！\n"
            "软件里只存加密校验值，关了这个窗口就再也看不到明文。",
            parent=self.root)

    def change_password(self):
        if self.core.is_locked():
            if not self.ask_password(prompt="修改密码前，请先验证当前密码："):
                return
        if not self.core.is_locked() and self.core.has_password():
            if not self.ask_password(prompt="请输入当前密码："):
                return
        self.set_random_password_flow()

    def quit_app(self):
        if self.core.is_locked():
            if not self.ask_password(prompt="锁定中退出软件需要密码："):
                return
        elif self.core.has_password():
            if not self.ask_password(prompt="退出专注守卫需要密码："):
                return
        else:
            if not messagebox.askyesno("确认退出", "确定退出专注守卫吗？（未开启拦截）", parent=self.root):
                return
        self._closing = True
        self.core.shutdown()
        if self.tray_icon:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        self.root.destroy()

    def show_help(self):
        self._show_window()
        text = (
            "【怎么用效果最好】\n"
            "1. 先点『开始试运行』，正常用电脑 10~20 分钟，把日志里被标记的开发工具加进白名单"
            "（IDE 内嵌终端运行的 java/node/git 若被杀，用『按目录添加』加上 JDK/Git 目录）。\n"
            "2. 浏览器默认不在白名单——放了浏览器就等于留了刷 B 站/短视频的后门，自己权衡。\n"
            "3. 点『开始严格拦截』，默认锁定 120 分钟，到点自动解锁。密码建议用自动生成的随机串，"
            "抄到手机或纸上，别记在脑子里（记在脑子里等于没锁）。\n\n"
            "【它的边界（实话）】\n"
            "这是防『顺手点开』和『冲动三分钟』的工具。你是电脑管理员，铁了心去任务管理器强杀它、"
            "或用安全模式绕过，任何同类软件都拦不住。它要帮你赢的是第一波冲动。\n\n"
            "【忘记密码 / 紧急恢复】\n"
            "方法一：等到锁定截止时间，到点自动解锁停止。\n"
            "方法二：打开任务管理器，结束 FocusGuard.exe 进程，然后打开程序所在文件夹下的 "
            "focus_guard_data\\config.json，把 \"mode\" 改成 \"off\"、\"lock_until\" 改成 0，保存后重新打开软件即可。\n"
            "（若找不到密码但想保留白名单，只改这两个字段即可，白名单不会丢。）\n\n"
            "【网站白名单说明】\n"
            "1. 在『网站白名单』页签勾选启用，并点『一键把本机浏览器加入程序白名单』，两者配合才完整。\n"
            "2. 正常停止拦截、锁定到点自动解锁、正常退出软件时，都会自动恢复系统原来的代理设置。\n"
            "3. 如果强杀软件后浏览器打不开网页：重新打开一次本软件会自动自检恢复；或者手动去 Windows "
            "设置 → 网络和 Internet → 代理，把『使用代理服务器』开关关掉即可立刻恢复上网。"
        )
        win = tk.Toplevel(self.root)
        win.title("使用说明")
        win.geometry("660x520")
        win.attributes("-topmost", True)
        txt = tk.Text(win, wrap="word", font=("Microsoft YaHei UI", 10))
        txt.pack(fill="both", expand=True, padx=12, pady=12)
        txt.insert("1.0", text)
        txt.configure(state="disabled")
        ttk.Button(win, text="关闭", command=win.destroy).pack(pady=(0, 10))

    def _show_first_run_tip(self):
        if not self.core.has_password() and self.core.cfg["mode"] == "off":
            messagebox.showinfo(
                "第一次用先看这里",
                "建议流程：\n1. 先点『开始试运行(不结束程序)』，确认你的开发工具没被漏掉；\n"
                "2. 确认没问题后点『开始严格拦截』，软件会自动生成随机密码——记得发到手机或抄下来！",
                parent=self.root)

    # ---- 刷新与事件轮询 ----
    def _poll_events(self):
        try:
            while True:
                line = self.core.events.get_nowait()
                self.log_text.configure(state="normal")
                self.log_text.insert("end", line + "\n")
                if int(self.log_text.index("end-1c").split(".")[0]) > 400:
                    self.log_text.delete("1.0", "80.0")
                self.log_text.see("end")
                self.log_text.configure(state="disabled")
        except queue.Empty:
            pass
        self.root.after(600, self._poll_events)

    def _tick_refresh(self):
        self.refresh_status_only()
        self.root.after(1000, self._tick_refresh)

    def refresh_status_only(self):
        mode = self.core.cfg["mode"]
        self.lbl_mode.configure(text=MODE_TEXT.get(mode, mode))
        lock_until = self.core.cfg.get("lock_until", 0)
        if lock_until and lock_until > time.time():
            remain = int(lock_until - time.time())
            h, m = divmod(remain // 60, 60)
            self.lbl_lock.configure(text=f"已锁定剩余 {h} 小时 {m} 分（到点自动解锁）")
        else:
            self.lbl_lock.configure(text="未锁定（操作不受密码限制）")
        self.lbl_stats.configure(
            text=f"本次运行严格拦截结束 {self.core.killed_total} 次，试运行标记 {self.core.trial_total} 个程序。"
                 "  关闭窗口只会缩到右下角托盘，不会关闭保护。")

    def refresh_ui(self):
        self.refresh_status_only()
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        for item in self.core.cfg["whitelist"]:
            by_text = {"path": "按路径", "name": "按进程名", "dir": "按目录"}.get(item["match_by"], item["match_by"])
            self.tree.insert("", "end", values=(
                by_text, item["value"], item.get("note", ""),
                "是" if item.get("enabled", True) else "否"))
        for iid in self.site_tree.get_children():
            self.site_tree.delete(iid)
        for item in self.core.cfg.get("site_whitelist", []):
            self.site_tree.insert("", "end", values=(
                item["value"], item.get("note", ""), "是" if item.get("enabled", True) else "否"))
        self.autostart_var.set(bool(self.core.cfg.get("autostart")))
        self.web_guard_var.set(bool(self.core.cfg.get("web_guard_enabled")))

    # ---- 网站白名单 UI 动作 ----
    def open_blocked_sites_dialog(self):
        if getattr(self, "_blocked_dialog", None) is not None and self._blocked_dialog.winfo_exists():
            self._blocked_dialog.lift()
            self._blocked_dialog.attributes("-topmost", True)
            self._blocked_dialog.refresh_list()
            return
        self._blocked_dialog = BlockedSitesDialog(self.root, self.core, self.refresh_ui)

    def toggle_web_guard_enabled(self):
        want = self.web_guard_var.get()
        if not want and (self.core.is_locked() or self.core.has_password()):
            prompt = "关闭网站白名单会放开浏览器限制，请输入密码：" if self.core.is_locked() else "请输入密码确认关闭网站白名单："
            if not self.ask_password(prompt=prompt):
                self.web_guard_var.set(True)
                return
        try:
            self.core.set_web_guard_enabled(want)
        except Exception as e:
            messagebox.showerror("设置失败", str(e), parent=self.root)
        self.refresh_ui()

    def _selected_site_indices(self) -> list[int]:
        return [self.site_tree.index(iid) for iid in self.site_tree.selection()]

    def remove_selected_sites(self):
        idxs = self._selected_site_indices()
        if not idxs:
            return
        if not self.ensure_unlocked_permission():
            return
        self.core.remove_site_indexes(idxs)
        self.refresh_ui()

    def toggle_selected_sites(self):
        idxs = self._selected_site_indices()
        if not idxs:
            return
        if self.core.is_locked() and not self.ask_password():
            return
        self.core.toggle_site_indexes(idxs)
        self.refresh_ui()

    def add_sites_batch(self):
        self._show_window()
        win = tk.Toplevel(self.root)
        win.title("添加网站白名单")
        win.geometry("560x380")
        win.attributes("-topmost", True)
        win.transient(self.root)
        ttk.Label(win, text="一行一个域名或网址（直接粘贴完整链接也行，自动提取域名）：", anchor="w").pack(
            fill="x", padx=14, pady=(12, 4))
        txt = tk.Text(win, height=10, font=("Consolas", 10))
        txt.pack(fill="both", expand=True, padx=14, pady=4)
        txt.focus_set()

        def ok():
            added, total_valid = 0, 0
            for line in txt.get("1.0", "end").splitlines():
                s = line.strip()
                if not s:
                    continue
                token = s.split()[0]
                domain = normalize_domain_input(token)
                if domain and domain != "http" and "." in domain or domain in ("localhost", "127.0.0.1"):
                    total_valid += 1
                    if self.core.add_site(token):
                        added += 1
            self.refresh_ui()
            win.destroy()
            messagebox.showinfo("完成", f"新加入 {added} 个网站（去重后），当前共识别 {total_valid} 条有效输入。", parent=self.root)

        ttk.Button(win, text="加入白名单", command=ok).pack(pady=10)
        win.grab_set()

    def add_site_presets(self):
        count = 0
        for domain, note in DEV_SITE_PRESETS:
            if self.core.add_site(domain, note):
                count += 1
        self.refresh_ui()
        messagebox.showinfo(
            "已添加开发资料站",
            f"新加入 {count} 个开发资料站（GitHub、StackOverflow、MDN、Oracle Java、Spring 等）。\n"
            "视频站、社交平台默认不放；CSDN、掘金、知乎等需要哪个你自己加。",
            parent=self.root)

    def add_local_browsers_to_program_wl(self):
        found = detect_installed_browsers()
        if not found:
            messagebox.showinfo(
                "未自动找到浏览器",
                "没在注册表里找到常见浏览器路径。请点「程序白名单」→「添加程序(.exe)」手动选中浏览器 exe，"
                "并确保已勾选「启用网站访问白名单」。",
                parent=self.root)
            return
        names = []
        for exe, path in found:
            self.core.add_whitelist("path", path, "浏览器(受网站白名单约束)")
            names.append(f"{exe} → {path}")
        # 自动开启网站白名单开关，防止只放浏览器不放网站管控
        self.core.set_web_guard_enabled(True)
        self.refresh_ui()
        messagebox.showinfo(
            "已放行浏览器并开启网站白名单",
            "已把以下浏览器加入「程序白名单」，并已勾选「启用网站访问白名单」：\n\n" + "\n".join(names) +
            "\n\n现在点开始专注后：浏览器能打开，但只有网站白名单里的网站能访问。",
            parent=self.root)


_MUTEX_HANDLE = None


def main():
    import ctypes
    global _MUTEX_HANDLE
    # use_last_error=True 保证 CreateMutexW 的错误码不被 Python 内部调用覆盖
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    _MUTEX_HANDLE = kernel32.CreateMutexW(None, False, "Local\\FocusMindGuard_SingleInstance")
    err = ctypes.get_last_error()
    if err == 183:  # ERROR_ALREADY_EXISTS
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, "专注守卫 FocusGuard")
        if hwnd:
            user32.ShowWindow(hwnd, 5)  # SW_SHOW
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            user32.SetForegroundWindow(hwnd)
        return

    root = tk.Tk()
    core = GuardCore()
    FocusGuardApp(root, core)
    root.mainloop()


if __name__ == "__main__":
    main()
