"""Mac unattended screen-off keep-awake manager & hardware power telemetry."""

from __future__ import annotations

import datetime
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .config import get_state_dir

TZ_SHANGHAI = datetime.timezone(datetime.timedelta(hours=8))


def _run_cmd_text(cmd: list[str], timeout: float = 2.5) -> str:
    try:
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=timeout)
        return res.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_pmset_custom(output: str) -> dict[str, dict[str, int]]:
    """Parse `pmset -g custom` AC Power and Battery Power settings."""
    profiles: dict[str, dict[str, int]] = {"ac": {}, "battery": {}}
    section = ""
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("Battery Power:"):
            section = "battery"
            continue
        if s.startswith("AC Power:"):
            section = "ac"
            continue
        if not section:
            continue
        parts = s.split()
        if len(parts) == 2:
            try:
                profiles[section][parts[0]] = int(parts[1])
            except ValueError:
                pass
    return profiles


def get_power_telemetry(antigravity_config_path: Path | None = None) -> dict[str, Any]:
    """Collect real macOS AC/battery, screen-lock, sleep policy, and Remote Control state."""
    batt_raw = _run_cmd_text(["ioreg", "-r", "-c", "AppleSmartBattery"], timeout=2.0)
    root_raw = _run_cmd_text(["ioreg", "-n", "Root", "-d1"], timeout=2.0)
    pmset_raw = _run_cmd_text(["pmset", "-g", "custom"], timeout=2.0)

    ac_match = re.search(r'"ExternalConnected"\s*=\s*(\w+)', batt_raw)
    chg_match = re.search(r'"IsCharging"\s*=\s*(\w+)', batt_raw)
    cap_match = re.search(r'"CurrentCapacity"\s*=\s*(\d+)', batt_raw)
    lock_match = re.search(r'"CGSSessionScreenIsLocked"\s*=\s*(\w+)', root_raw)

    ac_connected = ac_match.group(1).lower() == "yes" if ac_match else None
    is_charging = chg_match.group(1).lower() == "yes" if chg_match else None
    battery_pct = int(cap_match.group(1)) if cap_match else None
    screen_locked = bool(lock_match and lock_match.group(1).lower() in ("yes", "true", "1"))

    profiles = parse_pmset_custom(pmset_raw)
    cfg_path = antigravity_config_path or (Path.home() / ".gemini" / "config" / "config.json")
    rc_enabled = False
    rc_host = ""
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            us = cfg.get("userSettings") or {}
            rc_enabled = bool(us.get("remoteControlEnabled", False))
            rc_host = str(us.get("remoteControlHostname") or "")
        except (OSError, ValueError):
            pass

    return {
        "ac_connected": ac_connected,
        "is_charging": is_charging,
        "battery_pct": battery_pct,
        "screen_locked": screen_locked,
        "ac_sleep": profiles["ac"].get("sleep"),
        "ac_displaysleep": profiles["ac"].get("displaysleep"),
        "ac_networkoversleep": profiles["ac"].get("networkoversleep"),
        "battery_sleep": profiles["battery"].get("sleep"),
        "battery_displaysleep": profiles["battery"].get("displaysleep"),
        "remote_control_enabled": rc_enabled,
        "remote_control_hostname": rc_host,
    }


def _pid_is_caffeinate(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    comm = _run_cmd_text(["ps", "-p", str(pid), "-o", "comm="], timeout=1.5).strip()
    return "caffeinate" in os.path.basename(comm).lower()


class OutingManager:
    """Manage background macOS caffeinate sessions for unattended screen-off AI execution."""

    def __init__(self, state_file: Path | None = None, dry_run: bool = False) -> None:
        self._state_file = state_file or (get_state_dir() / "outing.json")
        self._dry_run = dry_run

    def _read_state(self) -> dict[str, Any] | None:
        if not self._state_file.is_file():
            return None
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _write_state(self, data: dict[str, Any] | None) -> None:
        if data is None:
            try:
                self._state_file.unlink(missing_ok=True)
            except OSError:
                pass
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._state_file.parent,
                prefix=f".{self._state_file.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._state_file)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _terminate_pid(self, pid: int) -> None:
        if self._dry_run:
            return
        if _pid_is_caffeinate(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

    def start(self, mode: str = "safe_screen_off", duration_minutes: int = 240) -> dict[str, Any]:
        """Start an unattended keep-awake session (default allows display sleep & screen lock)."""
        clean_mode = "gui_unlocked" if mode == "gui_unlocked" else "safe_screen_off"
        mins = max(0, min(1440, int(duration_minutes)))

        prev = self._read_state()
        if prev and isinstance(prev.get("pid"), int):
            self._terminate_pid(int(prev["pid"]))

        now_epoch = time.time()
        expires_epoch = (now_epoch + mins * 60) if mins > 0 else None
        pid = 999999

        if not self._dry_run:
            flags = ["-d", "-i", "-m", "-s"] if clean_mode == "gui_unlocked" else ["-i", "-s"]
            cmd = ["/usr/bin/caffeinate", *flags]
            if mins > 0:
                cmd.extend(["-t", str(mins * 60)])
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            pid = proc.pid

        state = {
            "active": True,
            "pid": pid,
            "mode": clean_mode,
            "duration_minutes": mins,
            "started_epoch": now_epoch,
            "started_at": datetime.datetime.fromtimestamp(now_epoch, tz=TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S"),
            "expires_epoch": expires_epoch,
            "expires_at": (
                datetime.datetime.fromtimestamp(expires_epoch, tz=TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M:%S")
                if expires_epoch
                else ""
            ),
        }
        self._write_state(state)
        return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop the managed unattended keep-awake session."""
        prev = self._read_state()
        if prev and isinstance(prev.get("pid"), int):
            self._terminate_pid(int(prev["pid"]))
        self._write_state(None)
        return self.status()

    def display_sleep_now(self) -> tuple[bool, str]:
        """Turn off Mac display immediately without forcing system sleep when caffeinate is active."""
        if self._dry_run:
            return True, "演练模式：已模拟立即熄屏"
        try:
            res = subprocess.run(["pmset", "displaysleepnow"], check=False, capture_output=True, text=True, timeout=3.0)
            if res.returncode == 0:
                return True, "已触发显示器立即熄屏（后台 CPU 与网络保持运行）"
            return False, (res.stderr or "pmset displaysleepnow 执行失败").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"熄屏命令异常: {exc}"

    def status(
        self,
        network_healthy: bool | None = None,
        power_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return active outing mode state, remaining time, power health, and readiness checklist."""
        state = self._read_state()
        active = False
        now_epoch = time.time()

        if state:
            pid = int(state.get("pid") or 0)
            exp = state.get("expires_epoch")
            expired = exp is not None and now_epoch >= float(exp)
            alive = True if self._dry_run else _pid_is_caffeinate(pid)
            if alive and not expired:
                active = True
            else:
                self._write_state(None)
                state = None

        power = power_override if power_override is not None else get_power_telemetry()
        remaining_sec = 0
        if active and state and state.get("expires_epoch"):
            remaining_sec = max(0, int(float(state["expires_epoch"]) - now_epoch))

        mode = str(state.get("mode") or "safe_screen_off") if (active and state) else "off"
        checks: list[dict[str, str]] = []
        if power.get("ac_connected") is True:
            checks.append({"key": "ac", "status": "ok", "label": "外部电源已接通", "detail": f"电量 {power.get('battery_pct') or '--'}%"})
        elif power.get("ac_connected") is False:
            pct = power.get("battery_pct")
            lvl = "fail" if (pct is not None and pct < 35) else "warn"
            checks.append({"key": "ac", "status": lvl, "label": "当前正在用电池（未插电）", "detail": f"剩余电量 {pct or '--'}%，外出挂机建议插稳电源"})
        else:
            checks.append({"key": "ac", "status": "info", "label": "电源状态未知", "detail": "未能读取电池节点"})

        if active:
            m_lbl = "安全熄屏模式 (-is)" if mode == "safe_screen_off" else "GUI 亮屏防锁模式 (-dims)"
            rem_txt = f"剩余 {remaining_sec // 60} 分钟" if remaining_sec > 0 else "无限时持续保持"
            checks.append({"key": "awake", "status": "ok", "label": f"外出托管已开启 · {m_lbl}", "detail": rem_txt})
        else:
            ac_sleep = power.get("ac_sleep")
            if ac_sleep == 0:
                checks.append({"key": "awake", "status": "info", "label": "未开外出定时（当前插电默认 sleep=0）", "detail": "建议一键开启「安全熄屏模式」并设置超时兜底"})
            else:
                checks.append({"key": "awake", "status": "warn", "label": "未开外出托管防休眠", "detail": "系统空闲后可能进入休眠断网"})

        if network_healthy is False:
            checks.append({"key": "net", "status": "warn", "label": "海外 AI 代理链路波动", "detail": "出门前建议先在总览页点「一键切最优 AI 节点」"})
        elif network_healthy is True:
            checks.append({"key": "net", "status": "ok", "label": "海外 AI 与代理链路健康", "detail": "已就绪"})

        if power.get("remote_control_enabled"):
            checks.append({"key": "rc", "status": "ok", "label": "Antigravity Remote Control 已启用", "detail": f"设备 {power.get('remote_control_hostname') or '已注册'}"})

        return {
            "active": active,
            "mode": mode,
            "mode_label": (
                "安全熄屏托管（可锁屏保隐私，后台全速跑代码/SSH/飞书）"
                if mode == "safe_screen_off"
                else ("GUI 亮屏防锁模式（仅当必须跑桌面模拟点击时使用）" if mode == "gui_unlocked" else "未开启")
            ),
            "pid": int(state.get("pid") or 0) if (active and state) else None,
            "started_at": state.get("started_at", "") if (active and state) else "",
            "expires_at": state.get("expires_at", "") if (active and state) else "",
            "duration_minutes": int(state.get("duration_minutes") or 0) if (active and state) else 0,
            "remaining_sec": remaining_sec,
            "power": power,
            "readiness_checks": checks,
        }
