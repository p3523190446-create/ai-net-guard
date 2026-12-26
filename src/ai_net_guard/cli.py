"""Command-line entry point for AI NetGuard (`ai-net`)."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import TYPE_CHECKING

from . import __version__
from .config import get_state_dir, load_config

if TYPE_CHECKING:
    from .diagnostics import DiagnosticReport

DEFAULT_LAUNCHD_LABEL = "com.ainetguard.daemon"
LAUNCHD_LABEL = os.environ.get("AI_NET_GUARD_LAUNCHD_LABEL", DEFAULT_LAUNCHD_LABEL)


def _pid_file() -> Path:
    return get_state_dir() / "server.pid"


def _log_file() -> Path:
    return get_state_dir() / "server.log"


def _plist_path() -> Path:
    agents_dir = Path.home() / "Library" / "LaunchAgents"
    label = os.environ.get("AI_NET_GUARD_LAUNCHD_LABEL") or LAUNCHD_LABEL
    primary = agents_dir / f"{label}.plist"
    if primary.exists() or os.environ.get("AI_NET_GUARD_LAUNCHD_LABEL"):
        return primary
    if agents_dir.is_dir():
        for legacy in sorted(agents_dir.glob("*.ai-net-guard.plist")):
            return legacy
    return primary


def _start_lock_file() -> Path:
    return get_state_dir() / "start.lock"


def _open_stamp_file() -> Path:
    return get_state_dir() / "open.stamp"


def _is_dashboard_alive(port: int) -> bool:
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.8)
        conn.request("GET", "/api/override")
        resp = conn.getresponse()
        resp.read()
        return resp.status == 200
    except OSError:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _acquire_start_lock(stale_sec: float = 15.0) -> bool:
    lock_path = _start_lock_file()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
            return True
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > stale_sec:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            return False
    return False


def _release_start_lock() -> None:
    try:
        _start_lock_file().unlink(missing_ok=True)
    except OSError:
        pass


def _focus_existing_dashboard_window() -> bool:
    """Bring an existing visible AI NetGuard window to foreground on Windows."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        matched_hwnd: list[int] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def _enum_proc(hwnd: int, _lparam: int) -> bool:
            if not user32.IsWindowVisible(hwnd):
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buf, length + 1)
            if buf.value.startswith("AI NetGuard"):
                matched_hwnd.append(hwnd)
                return False
            return True

        user32.EnumWindows(_enum_proc, 0)
        if not matched_hwnd:
            return False
        hwnd = matched_hwnd[0]
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        user32.SetForegroundWindow(hwnd)
        return True
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def _is_open_debounced(window_sec: float = 2.0) -> bool:
    """Return True if another dashboard window launch happened within window_sec."""
    stamp_path = _open_stamp_file()
    now = time.time()
    try:
        if stamp_path.is_file():
            last = float(stamp_path.read_text(encoding="utf-8").strip() or "0")
            if 0 <= (now - last) < window_sec:
                return True
    except (OSError, ValueError):
        pass
    try:
        stamp_path.parent.mkdir(parents=True, exist_ok=True)
        stamp_path.write_text(f"{now:.3f}", encoding="utf-8")
    except OSError:
        pass
    return False


def _print_report(report: DiagnosticReport) -> None:
    badge = {"healthy": "✅ 健康", "degraded": "⚠️  存在隐患", "broken": "❌ 严重故障"}.get(
        report.overall_status, report.overall_status
    )
    print("=" * 68)
    print(f"  AI NetGuard v{__version__} 五步全链路网络体检报告  [{badge}]")
    print(f"  检查时间: {report.timestamp}")
    print(f"  总结论  : {report.summary}")
    print("=" * 68)

    icon = {"ok": "🟢", "warn": "🟡", "fail": "🔴"}
    if report.pipeline:
        print("\n[5 步全链路排查]")
        for step in report.pipeline:
            st = step.get("status", "warn")
            print(
                f"  {icon.get(st, '⚪')} 第{step.get('step','')}步 {step.get('title',''):<12} | {step.get('metric',''):<18} | {step.get('summary','')}"
            )

    print("\n[双视角出口与本地基础网络]")
    ln = report.local_network
    if ln.lan_ip or ln.network_label:
        gw_s = f"{ln.gateway_ms} ms" if ln.gateway_ms is not None else "--"
        dom_p = f"{ln.domestic_ping_ms} ms (丢包 {ln.domestic_loss_pct or 0.0}%)" if ln.domestic_ping_ms is not None else "--"
        print(f"  📶 本地接入网络 : {ln.network_label} ({ln.interface}: {ln.lan_ip or '--'}) | 网关: {gw_s} | 国内骨干: {dom_p}")
    dom = report.domestic_ip
    if dom.reachable:
        print(f"  {dom.flag} 国内直连出口 : {dom.ip} ({dom.country} {dom.region} {dom.city} · {dom.isp})")
    else:
        print(f"  🔴 国内直连出口 : 获取失败 ({dom.error})")

    ec = report.exit_check
    if ec.reachable:
        hop_txt = f" ⚠️ 跳变中 ({ec.ip_1} -> {ec.ip_2})" if ec.ip_changed else " 🔒 IP 固定"
        print(
            f"  {ec.flag} 代理对外出口 : {ec.ip_1} ({ec.country} {ec.city} · {ec.isp or ec.asn}) | AI 评级 [{ec.ai_grade}]{hop_txt}"
        )
        print(f"     IP 属性判断  : {ec.ip_attr_label} | {ec.ai_grade_reason}")
    else:
        print(f"  🔴 代理对外出口 : 不可达 ({ec.error})")

    print("\n[大白话诊断与修复建议]")
    level_tag = {"critical": "🔴 关键问题", "warn": "🟡 潜在隐患", "info": "ℹ️  提示", "ok": "🟢 正常"}
    for idx, f in enumerate(report.findings, 1):
        print(f"  {idx}. [{level_tag.get(f.level, f.level)}] {f.title}")
        print(f"     原因: {f.detail}")
        print(f"     建议: {f.action}")

    print("\n[各软件与网站实测明细]")
    for p in report.probes:
        st = "✅" if p.status == "ok" else ("⚠️" if p.status == "warn" else "❌")
        code_str = f"HTTP {p.http_code}" if p.http_code else "ERR"
        print(f"  {st} {p.label:<24} [{p.mode:<6}] {code_str:<9} {p.latency_ms:>5} ms  {p.reason}")
    print("=" * 68)


def cmd_doctor(args: argparse.Namespace) -> int:
    import asyncio

    from .diagnostics import run_full_diagnostics

    cfg = load_config()
    report = asyncio.run(run_full_diagnostics(cfg.proxy_url))
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_report(report)
    return 0 if report.overall_status != "broken" else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .server import create_app

    cfg = load_config()
    port = args.port or cfg.dashboard_port
    app = create_app(config=cfg, start_monitor=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
    return 0


def _win32_process_cmdline(pid: int) -> str:
    if sys.platform != "win32" or pid <= 0:
        return ""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _find_msedge_exe() -> str | None:
    found = shutil.which("msedge") or shutil.which("msedge.exe")
    if found:
        return found
    for candidate in (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Microsoft"
        / "Edge"
        / "Application"
        / "msedge.exe",
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def cmd_start(args: argparse.Namespace) -> int:
    cfg = load_config()
    port = args.port or cfg.dashboard_port
    if _is_dashboard_alive(port):
        print(f"✅ AI NetGuard 已在运行：http://127.0.0.1:{port}")
        return 0

    if not _acquire_start_lock():
        for _ in range(40):
            if _is_dashboard_alive(port):
                print(f"✅ AI NetGuard 已在运行：http://127.0.0.1:{port}")
                return 0
            time.sleep(0.25)
        if not _acquire_start_lock():
            print(f"⚠️ 服务正在启动或超时，请查看日志：{_log_file()}", file=sys.stderr)
            return 1

    try:
        if _is_dashboard_alive(port):
            print(f"✅ AI NetGuard 已在运行：http://127.0.0.1:{port}")
            return 0

        if sys.platform == "darwin":
            plist = _plist_path()
            if plist.exists() and not args.port:
                uid = os.getuid()
                subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(plist)], capture_output=True, check=False)
                res = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist)], capture_output=True, text=True, check=False)
                if res.returncode == 0:
                    for _ in range(25):
                        if _is_dashboard_alive(port):
                            print(f"✅ AI NetGuard 已通过 LaunchAgent 启动：http://127.0.0.1:{port}")
                            return 0
                        time.sleep(0.25)

        log_path = _log_file()
        log_fh = log_path.open("a", encoding="utf-8")
        if sys.platform == "win32":
            py_exe = Path(sys.executable)
            pyw_exe = py_exe.with_name("pythonw.exe")
            launch_exe = str(pyw_exe if pyw_exe.is_file() else py_exe)
            flags = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0)
            startupinfo.wShowWindow = 0
            proc = subprocess.Popen(
                [launch_exe, "-m", "ai_net_guard.cli", "serve", "--port", str(port)],
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                creationflags=flags,
                startupinfo=startupinfo,
            )
        else:
            proc = subprocess.Popen(
                [sys.executable, "-m", "ai_net_guard.cli", "serve", "--port", str(port)],
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
            )
        _pid_file().write_text(str(proc.pid), encoding="utf-8")
        for _ in range(40):
            if _is_dashboard_alive(port):
                print(f"✅ AI NetGuard 后台服务已启动 (PID {proc.pid})：http://127.0.0.1:{port}")
                return 0
            time.sleep(0.25)
        print(f"⚠️ 服务启动超时，请查看日志：{log_path}", file=sys.stderr)
        return 1
    finally:
        _release_start_lock()


def cmd_stop(args: argparse.Namespace) -> int:
    if sys.platform == "darwin":
        plist = _plist_path()
        if plist.exists():
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}", str(plist)], capture_output=True, check=False)

    pid_path = _pid_file()
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text(encoding="utf-8").strip())
            if sys.platform == "win32":
                cmdline = _win32_process_cmdline(pid)
                if "ai_net_guard" in cmdline.lower():
                    subprocess.run(
                        ["taskkill", "/PID", str(pid), "/T", "/F"],
                        capture_output=True,
                        check=False,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
            else:
                os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pid_path.unlink(missing_ok=True)
            print("🛑 AI NetGuard 已停止")
            return 0
        pid_path.unlink(missing_ok=True)
    print("🛑 AI NetGuard 已停止")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config()
    port = cfg.dashboard_port
    if _is_dashboard_alive(port):
        print(f"🟢 运行中：http://127.0.0.1:{port}")
        return 0
    print("🔴 未运行（运行 `ai-net start` 或 `ai-net open` 启动）")
    return 1


def cmd_open(args: argparse.Namespace) -> int:
    cfg = load_config()
    port = args.port or cfg.dashboard_port
    if not _is_dashboard_alive(port):
        rc = cmd_start(args)
        if rc != 0:
            return rc
    url = f"http://127.0.0.1:{port}"
    if sys.platform == "win32":
        if _focus_existing_dashboard_window():
            print("🌐 已聚焦现有面板窗口")
            return 0
        if _is_open_debounced():
            return 0
        edge = _find_msedge_exe()
        if edge:
            subprocess.Popen(
                [edge, f"--app={url}"],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        else:
            os.startfile(url)  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.run(["open", url], check=False)
    else:
        webbrowser.open(url)
    print(f"🌐 已打开面板：{url}")
    return 0


async def _heal_async() -> int:
    from .mihomo import MihomoClient

    cfg = load_config()
    client = MihomoClient(
        api_url=cfg.mihomo_api,
        secret=cfg.mihomo_secret,
        managed_parents=cfg.managed_parent_groups,
    )
    ok, msg, _ = await client.test_and_select_best(preferred_group=cfg.mihomo_group)
    print(("✅ " if ok else "⚠️ ") + msg)
    return 0 if ok else 1


def cmd_heal(args: argparse.Namespace) -> int:
    import asyncio

    return asyncio.run(_heal_async())


async def _wait_healthy_async(timeout_sec: int, interval_sec: int) -> int:
    import asyncio

    from .diagnostics import run_full_diagnostics
    from .mihomo import MihomoClient

    cfg = load_config()
    deadline = time.monotonic() + timeout_sec
    client = MihomoClient(
        api_url=cfg.mihomo_api,
        secret=cfg.mihomo_secret,
        managed_parents=cfg.managed_parent_groups,
    )
    healed_once = False

    while True:
        report = await run_full_diagnostics(cfg.proxy_url)
        by_key = {p.key: p for p in report.probes}
        core_ok = all(by_key[k].ok for k in ("antigravity", "gemini_api", "google_204") if k in by_key)
        if core_ok and not report.exit_check.restricted_region:
            print(f"[ai-net] 网络健康就绪 ({report.summary})")
            return 0

        if not healed_once:
            status = await client.get_status(preferred_group=cfg.mihomo_group)
            if status.connected:
                ok, msg, _ = await client.test_and_select_best(preferred_group=status.active_group or cfg.mihomo_group)
                print(f"[ai-net] 尝试自动切节点自愈：{msg}")
                healed_once = True
                if ok:
                    continue

        if time.monotonic() >= deadline:
            print(f"[ai-net] 等待网络恢复超时（{timeout_sec}s）：{report.summary}", file=sys.stderr)
            return 1

        print(f"[ai-net] 网络暂不健康 ({report.summary})，{interval_sec}s 后复检...")
        await asyncio.sleep(interval_sec)


def cmd_wait_healthy(args: argparse.Namespace) -> int:
    import asyncio

    return asyncio.run(_wait_healthy_async(args.timeout, args.interval))


def cmd_export_override(args: argparse.Namespace) -> int:
    from .server import get_override_script_path

    path = get_override_script_path()
    print(path)
    return 0


def cmd_speedtest(args: argparse.Namespace) -> int:
    import threading

    from .speedtest import SpeedtestManager

    done = threading.Event()
    result_holder: dict[str, object] = {}

    def _on_done(res: dict[str, object]) -> None:
        result_holder.update(res)
        done.set()

    mgr = SpeedtestManager()
    ok, msg = mgr.start(mode=args.mode, tag=args.tag, on_complete=_on_done)
    if not ok:
        print(f"❌ 无法启动测速: {msg}", file=sys.stderr)
        return 1

    print(f"🚀 已启动 [{args.mode} / {args.tag}] 国内网络测速，请稍候...")
    done.wait(timeout=60.0)
    if result_holder.get("ok") is False or not result_holder:
        print(f"❌ 测速失败: {result_holder.get('error', '超时')}", file=sys.stderr)
        return 1

    print(f"  结论    : [{result_holder.get('verdict_level')}] {result_holder.get('verdict_text')}")
    print(f"  建议    : {result_holder.get('verdict_tip')}")
    print(f"  网络    : {result_holder.get('network_label')} · {result_holder.get('carrier')}")
    print(f"  基站延迟: {result_holder.get('tower_avg_ms')} ms (抖动 {result_holder.get('tower_jitter_ms')} ms · 丢包 {result_holder.get('tower_loss_pct')}%)")
    if args.mode == "native":
        print(f"  原生下行: {result_holder.get('native_dl_mbps')} Mbps | 上行: {result_holder.get('upload_mbps')} Mbps | RPM: {result_holder.get('rpm')}")
    else:
        print(f"  直连下载: {result_holder.get('direct_dl_mbps')} Mbps | 上传: {result_holder.get('upload_mbps')} Mbps | 代理: {result_holder.get('proxy_dl_mbps')} Mbps")
    print(f"  本次耗流: ~{result_holder.get('used_mb')} MB")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ai-net", description="AI NetGuard CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="输出四层网络体检报告")
    p_doc.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    p_doc.set_defaults(func=cmd_doctor)

    p_serve = sub.add_parser("serve", help="前台启动监控与 Web 仪表盘")
    p_serve.add_argument("--port", type=int, default=0)
    p_serve.set_defaults(func=cmd_serve)

    p_start = sub.add_parser("start", help="后台启动常驻服务")
    p_start.add_argument("--port", type=int, default=0)
    p_start.set_defaults(func=cmd_start)

    p_stop = sub.add_parser("stop", help="停止后台服务")
    p_stop.set_defaults(func=cmd_stop)

    p_status = sub.add_parser("status", help="查看服务运行状态")
    p_status.set_defaults(func=cmd_status)

    p_open = sub.add_parser("open", help="打开中文可视化面板")
    p_open.add_argument("--port", type=int, default=0)
    p_open.set_defaults(func=cmd_open)

    p_heal = sub.add_parser("heal", help="立即检测并通过 Mihomo 切换最优节点")
    p_heal.set_defaults(func=cmd_heal)

    p_wait = sub.add_parser("wait-healthy", help="等待核心 AI 网络恢复健康")
    p_wait.add_argument("--timeout", type=int, default=300)
    p_wait.add_argument("--interval", type=int, default=10)
    p_wait.set_defaults(func=cmd_wait_healthy)

    p_exp = sub.add_parser("export-override", help="显示 Clash Verge 覆写脚本路径")
    p_exp.set_defaults(func=cmd_export_override)

    p_st = sub.add_parser("speedtest", help="执行国内网络与代理测速")
    p_st.add_argument("--mode", choices=["lite", "native"], default="lite", help="测速档位：lite (~3MB) 或 native (macOS networkQuality)")
    p_st.add_argument("--tag", default="自动", help="场景标签，如 自动/Wi-Fi/校园网/4G/5G")
    p_st.set_defaults(func=cmd_speedtest)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
