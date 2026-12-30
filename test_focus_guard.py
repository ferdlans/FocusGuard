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


def test_kill_retry_50_times():
    """硬骨头进程必须连续重试满 50 次才放弃，中途日志不刷屏；中途杀成功的不放弃"""
    import tempfile
    from unittest import mock

    tmp = Path(tempfile.mkdtemp(prefix="fg_retry_test_"))
    try:
        core = GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
        logs: list[str] = []
        core._log_line = logs.append  # type: ignore
        # 绕过真实磁盘目录依赖，直接内存配置 enforce 模式
        core.cfg["mode"] = "enforce"
        core.cfg["lock_until"] = time.time() + 1800
        core.only_pids = {98001, 98002, 98003, 98004}

        state = {"a": 0, "b": 0, "c": 0, "reg": 0}

        class FakeProc:
            def __init__(self, pid):
                self.pid = pid
            def terminate(self):
                if self.pid == 98001:  # 永远 AccessDenied
                    state["a"] += 1
                    raise psutil.AccessDenied(pid=self.pid)
                if self.pid == 98002:  # 前 10 次失败，第 11 次成功退出
                    state["b"] += 1
                    if state["b"] <= 10:
                        raise psutil.AccessDenied(pid=self.pid)
                    fake_procs[:] = [fp for fp in fake_procs if fp.info["pid"] != 98002]
                    return
                if self.pid == 98003:  # 已自行退出
                    state["c"] += 1
                    raise psutil.NoSuchProcess(pid=self.pid)
            def wait(self, timeout=0.6):
                return 0
            def is_running(self):
                return any(fp.info["pid"] == self.pid for fp in fake_procs)
            def kill(self):
                pass

        fake_procs = []
        for pid, name, exe in [
            (98001, "stubborn.exe", r"D:\tools\stubborn.exe"),
            (98002, "stubborn2.exe", r"D:\tools\stubborn2.exe"),
            (98003, "gone.exe", r"D:\tools\gone.exe"),
            (98004, "Registry", "C:\\Windows\\System32\\registry.exe"),
        ]:
            info = {"pid": pid, "name": name, "exe": exe, "create_time": 1000.0}
            fake_procs.append(type("P", (), {"info": info})())

        with mock.patch.object(psutil, "process_iter", return_value=fake_procs), \
             mock.patch.object(psutil, "Process", side_effect=lambda pid: FakeProc(pid)):
            # 前 49 轮：硬骨头 A 必须每轮都尝试杀，且日志只记 1 次失败摘要
            for _ in range(49):
                core.scan_once()
            assert state["a"] == 49, f"前49轮应尝试49次，实际 {state['a']}"
            assert not core._gave_up, "未满50次绝不能放弃"
            fail_logs = [l for l in logs if "结束失败 stubborn.exe" in l]
            assert len(fail_logs) == 1, f"失败日志不应刷屏，实际 {len(fail_logs)} 条"

            # 第 50 轮：满 50 次，正式放弃并记入汇总日志
            core.scan_once()
            assert state["a"] == 50
            assert any(k[0] == 98001 for k in core._gave_up), "第50次失败后应进入放弃名单"
            assert any("已连续失败 50 次" in l for l in logs), "缺少第50次放弃汇总日志"

            # 第 51 轮：不再重试 A
            core.scan_once()
            assert state["a"] == 50, "放弃后不应继续重试"

            # B 前10次失败、第11次已成功杀掉，未进放弃名单
            assert state["b"] == 11, f"B 应尝试11次即成功，实际 {state['b']}"
            assert all(k[0] != 98002 for k in core._gave_up)
            assert any(k[0] == 98002 for k in core._reported)

            # C 自行退出不计失败、不进放弃名单
            assert all(k[0] != 98003 for k in core._gave_up)
            # Registry 保护进程从不调用 terminate（不会走到 FakeProc 分支）
            assert all(k[0] != 98004 for k in core._gave_up)
        # Registry 即使伪造了非 Windows 路径，只要 name 在保护名单也应 skip
        act, _ = classify_process(280, "Registry", r"D:\whatever.exe", [], 9999, r"C:\Windows")
        assert act == "skip", "Registry 内核进程必须跳过"
        print("PASS test_kill_retry_50_times")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_enforce_generates_fresh_password():
    """验证：未锁定开启时生成新密码，弹窗确认后才生效；取消不改密码；锁定中延长不换密码"""
    import tempfile
    from pathlib import Path
    import tkinter as tk
    import focus_guard as fg

    root = tk.Tk()
    root.withdraw()
    tmp = Path(tempfile.mkdtemp(prefix="fg_pw_"))
    core = fg.GuardCore(cfg_path=tmp / "config.json", log_dir=tmp / "logs")
    core.set_password("11112222")
    app = fg.FocusGuardApp.__new__(fg.FocusGuardApp)
    app.root = root
    app.core = core
    app._show_window = lambda: None
    app.refresh_ui = lambda: None

    class Var:
        def __init__(self, v):
            self.v = v
        def get(self):
            return self.v
    app.lock_minutes = Var(30)
    app.autostart_var = Var(False)

    orig_showinfo = fg.messagebox.showinfo
    orig_askyesno = fg.messagebox.askyesno
    fg.messagebox.showinfo = lambda *a, **k: None
    fg.messagebox.askyesno = lambda *a, **k: True

    def click_dlg_button(text):
        found = []
        def walk(w):
            for ch in w.winfo_children():
                if isinstance(ch, tk.Button) or isinstance(ch, __import__("tkinter.ttk", fromlist=["Button"]).Button):
                    if ch.cget("text") == text:
                        found.append(ch)
                walk(ch)
        walk(root)
        if found:
            found[0].invoke()
            return True
        return False

    try:
        # 1) 取消：不改原密码、不进入拦截
        def click_cancel():
            assert click_dlg_button("取消"), "未找到取消按钮"
        root.after(150, click_cancel)
        app.start_enforce()
        root.update()
        assert core.cfg["mode"] == "off", "取消后不应开启严格拦截"
        assert core.check_password("11112222"), "取消后原密码不应改变"

        # 2) 确认：生成新密码并生效，旧密码作废，剪贴板为同一密码
        captured = {}
        def click_confirm():
            # 从弹窗里读出大字密码标签核对
            labels = []
            def collect(w):
                for ch in w.winfo_children():
                    if isinstance(ch, tk.Label) and str(ch.cget("text")).isdigit():
                        labels.append(ch.cget("text"))
                    collect(ch)
            collect(root)
            assert labels, "弹窗里未找到密码明文标签"
            captured["pwd"] = labels[0]
            captured["clipboard"] = root.clipboard_get()
            assert click_dlg_button("我已抄好，确认开始拦截")
        root.after(150, click_confirm)
        app.start_enforce()
        root.update()

        new_pwd = captured["pwd"]
        assert len(new_pwd) == 8 and new_pwd.isdigit()
        assert captured["clipboard"] == new_pwd, "剪贴板内容应与弹窗密码一致"
        assert core.cfg["mode"] == "enforce" and core.is_locked(), "确认后应进入严格锁定"
        assert core.check_password(new_pwd), "新密码应校验通过"
        assert not core.check_password("11112222"), "旧密码应立即失效"
        # 测试环境里确认不杀进程，停止拦截恢复 off
        core.stop_guard()

        # 3) 锁定中延长时长：不换密码（此处用刚确认生成的新密码验证）
        core.start_mode("enforce", 30)
        hash_before = core.cfg["password_hash"]
        app.lock_minutes.v = 120
        app.start_enforce()
        assert core.cfg["password_hash"] == hash_before, "延长锁定不应更换密码"
        core.stop_guard()

        # 4) 锁定中缩短时长：需验当前密码，密码本身不变
        core.start_mode("enforce", 60)
        hash_before = core.cfg["password_hash"]
        app.lock_minutes.v = 15
        app.ask_password = lambda prompt="": True
        app.start_enforce()
        assert core.cfg["password_hash"] == hash_before, "缩短锁定也不应换密码，只验当前密码"
        core.stop_guard()
        print("PASS test_enforce_generates_fresh_password")
    finally:
        fg.messagebox.showinfo = orig_showinfo
        fg.messagebox.askyesno = orig_askyesno
        root.destroy()
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def test_password():
    pwd = generate_password()
    assert len(pwd) == 8 and pwd.isdigit(), f"密码应为8位纯数字，实际: {pwd}"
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
