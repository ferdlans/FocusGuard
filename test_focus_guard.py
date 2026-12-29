# -*- coding: utf-8 -*-
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from focus_guard import (
    GuardCore, classify_process, generate_password, verify_password, hash_password,
)


def test_password():
    pwd = generate_password()
    assert len(pwd) == 14 and pwd.count("-") == 2
    for ch in "0O1lI":
        assert ch not in pwd
    salt, digest = hash_password(pwd)
    assert pwd not in digest and pwd not in salt
    assert verify_password(pwd, {"password_salt": salt, "password_hash": digest})
    assert not verify_password(pwd + "x", {"password_salt": salt, "password_hash": digest})
    print("PASS test_password")


def test_classify():
    wl = [
        {"match_by": "path", "value": r"D:\Tools\IDE\bin\idea64.exe", "enabled": True},
        {"match_by": "name", "value": "sogou*.exe", "enabled": True},
        {"match_by": "dir", "value": r"D:\JDK17", "enabled": True},
        {"match_by": "path", "value": r"D:\Disabled\tool.exe", "enabled": False},
    ]
    win = r"C:\Windows"
    own = 9999
    cases = [
        # (pid, name, exe, 期望动作)
        (own, "anything.exe", r"D:\Games\g.exe", "skip"),                       # 自身
        (101, "explorer.exe", r"C:\Windows\explorer.exe", "skip"),              # 桌面进程保护
        (102, "lsass.exe", r"C:\Windows\System32\lsass.exe", "skip"),           # 系统关键进程
        (103, "random.exe", r"C:\Windows\System32\random.exe", "skip"),         # Windows 目录一律保护
        (104, "unknown.exe", "", "skip"),                                       # 拿不到路径不动手
        (105, "idea64.exe", r"d:\tools\ide\bin\idea64.exe", "skip"),            # 路径白名单大小写不敏感
        (106, "SogouCloud.exe", r"D:\Sogou\SogouCloud.exe", "skip"),            # 进程名通配
        (107, "java.exe", r"D:\JDK17\bin\java.exe", "skip"),                    # 目录白名单放行子路径
        (108, "evil.exe", r"D:\JDK17_evil\evil.exe", "kill"),                   # 目录前缀不能误放行相似目录
        (109, "tool.exe", r"D:\Disabled\tool.exe", "kill"),                     # 未启用规则不生效
        (110, "game.exe", r"D:\Steam\steamapps\game.exe", "kill"),              # 非白名单游戏应结束
        (111, "chrome.exe", r"C:\Program Files\Google\Chrome\chrome.exe", "kill"),  # 浏览器非白名单应结束
    ]
    for pid, name, exe, expected in cases:
        action, reason = classify_process(pid, name, exe, wl, own, win)
        assert action == expected, f"{name}: expected {expected}, got {action} ({reason})"
    print("PASS test_classify")


def test_core_isolated():
    tmp = Path(tempfile.mkdtemp(prefix="fg_core_test_"))
    try:
        core = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        assert core.cfg["mode"] == "off"
        assert not core.has_password()
        core.set_password("test-pass-123")
        raw = (tmp / "config.json").read_text(encoding="utf-8")
        assert "test-pass-123" not in raw, "配置文件中绝不能出现密码明文"
        assert core.check_password("test-pass-123") and not core.check_password("wrong")

        # 到期自动解锁
        core.start_mode("enforce", 10)
        assert core.is_locked()
        core.cfg["lock_until"] = time.time() - 5
        core.scan_once()
        assert core.cfg["mode"] == "off" and core.cfg["lock_until"] == 0
        assert not core.is_locked()
        print("PASS test_core_isolated")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_real_process_guard():
    tmp = Path(tempfile.mkdtemp(prefix="fg_proc_test_"))
    procs = []
    try:
        # 复制系统 ping.exe 到临时目录充当"非白名单游戏"，可安全结束
        ping_src = Path(os.environ["SystemRoot"]) / "System32" / "ping.exe"
        victim_exe = tmp / "fg_fake_game.exe"
        shutil.copy2(ping_src, victim_exe)

        def spawn_victim():
            p = subprocess.Popen([str(victim_exe), "-n", "60", "127.0.0.1"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(p.pid)
            return p.pid

        target_pid = spawn_victim()
        bystander_pid = spawn_victim()  # 旁观进程：绝不允许被扫描碰到

        core = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        core.cfg["whitelist"] = []
        # 只扫描 target_pid，确保测试零误伤
        core.only_pids = {target_pid}

        # 1) 试运行：只记录不杀
        core.start_mode("trial", None)
        core.scan_once()
        time.sleep(0.3)
        assert psutil.pid_exists(target_pid), "试运行模式绝不能结束进程"
        logs = "".join(f.read_text(encoding="utf-8") for f in (tmp / "logs").glob("*.log"))
        assert "试运行-会拦截" in logs and "fg_fake_game.exe" in logs
        # 同一进程重复扫描不重复刷日志
        core.scan_once()
        logs2 = "".join(f.read_text(encoding="utf-8") for f in (tmp / "logs").glob("*.log"))
        assert logs2.count("[试运行-会拦截]") == 1

        # 2) 严格拦截：结束 target，但白名单加上后放行新进程
        core.start_mode("enforce", 5)
        core.scan_once()
        time.sleep(0.5)
        assert not psutil.pid_exists(target_pid), "严格拦截模式下非白名单进程应被结束"

        core.add_whitelist("path", str(victim_exe), "白名单放行测试")
        new_pid = spawn_victim()
        core.only_pids = {new_pid}
        core.scan_once()
        time.sleep(0.3)
        assert psutil.pid_exists(new_pid), "已加白名单的程序不应被结束"

        # 3) 旁观进程全程未受影响
        assert psutil.pid_exists(bystander_pid), "测试限定范围外的进程绝不能受影响"
        print("PASS test_real_process_guard")
    finally:
        for pid in procs:
            try:
                psutil.Process(pid).kill()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_password()
    test_classify()
    test_core_isolated()
    test_real_process_guard()
    print("\nALL TESTS PASSED")
