"""Background network monitor, persistent history, and self-healing state machine."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any

from . import __version__
from .agy_quota import AgyQuotaCache
from .antigravity_watchdog import AntigravityWatchdog
from .captive_guard import (
    bounce_macos_wifi,
    flush_macos_dns_cache,
    is_candidate_captive_lan,
    is_macos_display_awake,
    open_url_background,
    probe_non_apple_captive_portal,
)
from .config import (
    AppConfig,
    get_cn_blocked_nodes_path,
    get_events_log_path,
    get_heal_history_path,
    get_ip_history_path,
    load_allowed_nodes,
    load_config,
    save_config,
)
from .diagnostics import (
    PROBE_SPECS,
    DiagnosticReport,
    Finding,
    _build_custom_specs,
    probe_single_target,
    run_full_diagnostics,
)
from .feishu_bot import FeishuBotService
from .mihomo import MihomoClient, MihomoStatus, node_exit_family, resolve_leaf_node
from .outing import OutingManager
from .speedtest import SpeedtestManager


def send_macos_notification(title: str, body: str) -> None:
    """Best-effort macOS desktop notification without blocking."""
    if sys.platform != "darwin":
        return
    safe_title = title.replace('"', '\\"')
    safe_body = body.replace('"', '\\"')
    script = f'display notification "{safe_body}" with title "{safe_title}"'
    try:
        subprocess.Popen(
            ["osascript", "-e", script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return


def _list_macos_network_services() -> list[str]:
    """Return active macOS network service names via networksetup."""
    fallback = ["Wi-Fi", "iPhone USB", "Thunderbolt Bridge"]
    if sys.platform != "darwin":
        return []
    try:
        res = subprocess.run(
            ["networksetup", "-listallnetworkservices"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0:
            return fallback
        services: list[str] = []
        for idx, raw in enumerate(res.stdout.splitlines()):
            line = raw.strip()
            if idx == 0 and "denotes" in line.lower():
                continue
            if not line or line.startswith("*"):
                continue
            services.append(line)
        return services or fallback
    except (OSError, subprocess.SubprocessError):
        return fallback


def _set_macos_system_proxy(enabled: bool, host: str = "127.0.0.1", port: int = 7897) -> list[str]:
    """Enable or disable macOS Web/SecureWeb/SOCKS system proxies."""
    if sys.platform != "darwin":
        return []
    services = _list_macos_network_services()
    port_str = str(port)
    touched: list[str] = []
    for svc in services:
        try:
            if enabled:
                cmds = [
                    ["networksetup", "-setwebproxy", svc, host, port_str],
                    ["networksetup", "-setsecurewebproxy", svc, host, port_str],
                    ["networksetup", "-setsocksfirewallproxy", svc, host, port_str],
                    ["networksetup", "-setwebproxystate", svc, "on"],
                    ["networksetup", "-setsecurewebproxystate", svc, "on"],
                    ["networksetup", "-setsocksfirewallproxystate", svc, "on"],
                ]
            else:
                cmds = [
                    ["networksetup", "-setwebproxystate", svc, "off"],
                    ["networksetup", "-setsecurewebproxystate", svc, "off"],
                    ["networksetup", "-setsocksfirewallproxystate", svc, "off"],
                ]
            for cmd in cmds:
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            touched.append(svc)
        except (OSError, subprocess.SubprocessError):
            continue
    return touched


def _set_macos_launchctl_proxy_env(enabled: bool, host: str = "127.0.0.1", port: int = 7897) -> None:
    """Restore or clear GUI launchd proxy environment variables."""
    if sys.platform != "darwin":
        return
    proxy_url = f"http://{host}:{port}"
    no_proxy = (
        "localhost,127.0.0.1,::1,.local,.lan,"
        "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,"
        "captive.apple.com,netcts.cdn-apple.com,"
        "neverssl.com,www.msftconnecttest.com,detectportal.firefox.com"
    )
    pairs = [
        ("HTTP_PROXY", proxy_url),
        ("HTTPS_PROXY", proxy_url),
        ("http_proxy", proxy_url),
        ("https_proxy", proxy_url),
        ("ALL_PROXY", proxy_url),
        ("all_proxy", proxy_url),
        ("NO_PROXY", no_proxy),
        ("no_proxy", no_proxy),
        ("NODE_USE_ENV_PROXY", "1"),
    ]
    for key, val in pairs:
        try:
            cmd = ["launchctl", "setenv", key, val] if enabled else ["launchctl", "unsetenv", key]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4, check=False)
        except (OSError, subprocess.SubprocessError):
            continue


def _quit_macos_clash_verge() -> bool:
    """Silently ask Clash Verge to quit without bringing any window forward."""
    if sys.platform != "darwin":
        return False
    try:
        subprocess.run(
            ["osascript", "-e", 'quit app "Clash Verge"'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _launch_macos_clash_verge_bg() -> bool:
    """Launch Clash Verge silently in the background (never steals focus)."""
    if sys.platform != "darwin":
        return False
    try:
        res = subprocess.run(
            ["open", "-gja", "/Applications/Clash Verge.app"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _load_jsonl(path: Path, maxlen: int) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    items: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        return []
    return items[-maxlen:]


def _append_jsonl(path: Path, item: dict[str, Any], max_keep: int = 200) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        existing = _load_jsonl(path, max_keep - 1)
        existing.append(item)
        lines = [json.dumps(x, ensure_ascii=False) for x in existing[-max_keep:]]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError:
        return


class NetworkMonitor:
    """Coordinates periodic AI network checks, persistent IP history, and auto-healing."""

    def __init__(self, config: AppConfig | None = None) -> None:
        self.config: AppConfig = config or load_config()
        self.latest_report: DiagnosticReport | None = None
        self.latest_mihomo: MihomoStatus = MihomoStatus(connected=False)
        self.history: deque[dict[str, Any]] = deque(maxlen=60)
        self.events: deque[dict[str, Any]] = deque(
            reversed(_load_jsonl(get_events_log_path(), 100)), maxlen=100
        )
        self.ip_history: deque[dict[str, Any]] = deque(
            reversed(_load_jsonl(get_ip_history_path(), 200)), maxlen=200
        )
        self.auto_heal_records: deque[dict[str, Any]] = deque(
            _load_jsonl(get_heal_history_path(), 200), maxlen=200
        )
        self.consecutive_failures: int = 0
        self.cn_blocked_nodes: set[str] = self._load_cn_blocked_nodes()
        self._was_domestic_offline: bool = False
        self._domestic_offline_streak: int = 0
        self._captive_last_soft_mono: float = 0.0
        self._captive_last_bounce_mono: float = 0.0
        self._captive_last_portal_mono: float = 0.0
        self._stream_bad_families: dict[str, float] = {}
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._last_notify_at: dict[str, float] = {}
        self._check_cycle: int = 0
        self.ag_watchdog = AntigravityWatchdog(
            log_path=self.config.ag_log_path,
            enabled=self.config.ag_watchdog_enabled,
            eof_threshold=self.config.ag_eof_threshold,
            window_sec=self.config.ag_eof_window_sec,
            cooldown_sec=self.config.ag_heal_cooldown_sec,
            silent_heal=self.config.ag_silent_heal,
            cn_threshold=self.config.ag_cn_threshold,
            cn_heal_enabled=self.config.ag_cn_heal_enabled,
        )
        self.outing = OutingManager()
        self.feishu = FeishuBotService(self)
        self.ag_quota = AgyQuotaCache(ttl_sec=15.0, timeout_sec=12.0)
        self.speedtest = SpeedtestManager()
        self._last_bg_quota_mono: float = 0.0
        self._bg_quota_interval_sec: float = 300.0
        self._bg_quota_task: asyncio.Task[None] | None = None

    @staticmethod
    def _load_cn_blocked_nodes() -> set[str]:
        path = get_cn_blocked_nodes_path()
        if not path.is_file():
            return set()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return set()
        if not isinstance(raw, list):
            return set()
        return {item for item in raw if isinstance(item, str) and item.strip()}

    def _save_cn_blocked_nodes(self) -> None:
        path = get_cn_blocked_nodes_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(sorted(self.cn_blocked_nodes), ensure_ascii=False, indent=2) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                prefix=f".{path.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def clear_cn_blocked_nodes(self) -> int:
        count = len(self.cn_blocked_nodes)
        self.cn_blocked_nodes.clear()
        self._save_cn_blocked_nodes()
        self._add_event("info", f"已清空运行时 CN 地理封锁排除缓存（共 {count} 个节点）")
        return count

    def clear_quarantine(self, include_cn: bool = False) -> dict[str, Any]:
        fam_count = len(self._stream_bad_families)
        self._stream_bad_families.clear()
        cn_count = 0
        if include_cn:
            cn_count = len(self.cn_blocked_nodes)
            self.cn_blocked_nodes.clear()
            self._save_cn_blocked_nodes()
        msg = f"已清空流式故障隔离家族（{fam_count} 个）"
        if include_cn:
            msg += f"及 CN 封锁缓存（{cn_count} 个）"
        self._add_event("info", msg)
        return {
            "ok": True,
            "cleared_families": fam_count,
            "cleared_cn": cn_count,
            "quarantined_families": [],
            "cn_blocked_nodes": sorted(self.cn_blocked_nodes),
            "message": msg,
        }

    def reset_anti_ban(self, now_epoch: float | None = None) -> dict[str, Any]:
        """Clear today's and last-hour auto-heal records to unlock rate-limiting."""
        now = time.time() if now_epoch is None else float(now_epoch)
        today_str = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        kept = [
            r
            for r in self.auto_heal_records
            if r.get("date") != today_str and not (0 <= (now - float(r.get("epoch", 0))) < 3600)
        ]
        removed = len(self.auto_heal_records) - len(kept)
        self.auto_heal_records = deque(kept, maxlen=200)
        self.consecutive_failures = 0
        path = get_heal_history_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=path.parent,
                prefix=f".{path.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                if kept:
                    fh.write("\n".join(json.dumps(r, ensure_ascii=False) for r in kept) + "\n")
                else:
                    fh.write("")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        self._add_event("ok", f"已解锁防封控锁：清零今日/近1小时自动切换计数（移除 {removed} 条记录）")
        return {
            "ok": True,
            "removed": removed,
            "anti_ban": self.get_anti_ban_status(now_epoch=now),
            "message": f"已解锁防封控锁（清理 {removed} 条记录），自动自愈额度已恢复",
        }

    def _active_quarantined_families(self, now_mono: float | None = None) -> set[str]:
        now = time.monotonic() if now_mono is None else float(now_mono)
        expired = [fam for fam, exp in self._stream_bad_families.items() if exp <= now]
        for fam in expired:
            del self._stream_bad_families[fam]
        return set(self._stream_bad_families.keys())

    def _quarantine_current_family(
        self,
        node_name: str,
        ttl_sec: float = 1800.0,
        now_mono: float | None = None,
    ) -> str:
        fam = node_exit_family(node_name)
        if not fam:
            return ""
        now = time.monotonic() if now_mono is None else float(now_mono)
        self._stream_bad_families[fam] = now + max(60.0, float(ttl_sec))
        return fam

    def _resolve_whitelist(self) -> tuple[set[str] | None, bool]:
        """Load configured whitelist nodes; returns (None, False) if missing/empty."""
        nodes = load_allowed_nodes(self.config.allowed_nodes_file)
        if nodes:
            return set(nodes), bool(self.config.strict_whitelist)
        return None, False

    def _add_event(self, level: str, message: str) -> None:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = {"timestamp": ts.split(" ")[-1], "full_time": ts, "level": level, "message": message}
        self.events.appendleft(entry)
        _append_jsonl(get_events_log_path(), entry, max_keep=100)

    def _record_ip_snapshot(self, report: DiagnosticReport) -> None:
        ec = report.exit_check
        if not ec.reachable or not ec.ip_1:
            return
        latest = self.ip_history[0] if self.ip_history else None
        changed_from_prev = latest is None or latest.get("ip") != ec.ip_1 or ec.ip_changed
        if not changed_from_prev:
            return
        entry = {
            "time": report.timestamp,
            "ip": ec.ip_1,
            "ip_2": ec.ip_2,
            "flag": ec.flag,
            "country": ec.country or ec.loc,
            "city": ec.city,
            "isp": ec.isp,
            "grade": ec.ai_grade,
            "hopped": ec.ip_changed,
        }
        self.ip_history.appendleft(entry)
        _append_jsonl(get_ip_history_path(), entry, max_keep=200)

    def _notify_with_cooldown(self, key: str, title: str, body: str, cooldown_sec: int = 300) -> None:
        now = time.monotonic()
        last = self._last_notify_at.get(key, 0.0)
        if now - last >= cooldown_sec:
            self._last_notify_at[key] = now
            send_macos_notification(title, body)

    def get_anti_ban_status(self, now_epoch: float | None = None) -> dict[str, Any]:
        """Compute current anti-ban rate-limit status for automatic node switching."""
        now = time.time() if now_epoch is None else float(now_epoch)
        today_str = datetime.datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        heals_last_hour = sum(
            1 for r in self.auto_heal_records if 0 <= (now - float(r.get("epoch", 0))) < 3600
        )
        heals_today = sum(1 for r in self.auto_heal_records if r.get("date") == today_str)

        cooldown_sec = max(0, int(self.config.heal_cooldown_sec))
        max_hour = max(1, int(self.config.max_heals_per_hour))
        max_day = max(1, int(self.config.max_heals_per_day))

        last_rec = self.auto_heal_records[-1] if self.auto_heal_records else None
        cooldown_remaining = 0
        if last_rec and cooldown_sec > 0:
            elapsed = now - float(last_rec.get("epoch", 0))
            if 0 <= elapsed < cooldown_sec:
                cooldown_remaining = int(cooldown_sec - elapsed)

        allowed = True
        block_reason = ""
        if cooldown_remaining > 0:
            allowed = False
            block_reason = f"处于 {max(1, cooldown_sec // 60)} 分钟防封控冷却期（还需等待 {cooldown_remaining} 秒）"
        elif heals_last_hour >= max_hour:
            allowed = False
            block_reason = f"已达每小时自动切换上限（{heals_last_hour}/{max_hour} 次），禁止继续切节点"
        elif heals_today >= max_day:
            allowed = False
            block_reason = f"已达每日自动切换上限（{heals_today}/{max_day} 次），今日仅可手动切换"

        return {
            "allowed": allowed,
            "block_reason": block_reason,
            "heals_last_hour": heals_last_hour,
            "max_heals_per_hour": max_hour,
            "heals_today": heals_today,
            "max_heals_per_day": max_day,
            "cooldown_sec": cooldown_sec,
            "cooldown_remaining_sec": cooldown_remaining,
            "last_auto_heal_time": str(last_rec.get("time", "")) if last_rec else "",
        }

    def _record_auto_heal(self, reason: str, node: str | None, now_epoch: float | None = None) -> None:
        now = time.time() if now_epoch is None else float(now_epoch)
        dt = datetime.datetime.fromtimestamp(now)
        entry = {
            "epoch": now,
            "date": dt.strftime("%Y-%m-%d"),
            "time": dt.strftime("%Y-%m-%d %H:%M:%S"),
            "reason": reason,
            "node": node or "",
        }
        self.auto_heal_records.append(entry)
        _append_jsonl(get_heal_history_path(), entry, max_keep=200)

    def update_config(self, updates: dict[str, Any]) -> AppConfig:
        for field in (
            "proxy_url",
            "mihomo_api",
            "mihomo_secret",
            "mihomo_group",
            "auto_heal",
            "guard_paused",
            "manual_lock",
            "check_interval_sec",
            "fail_threshold",
            "heal_cooldown_sec",
            "max_heals_per_hour",
            "max_heals_per_day",
            "custom_direct_domains",
            "custom_proxy_domains",
            "clash_verge_dir",
            "ag_watchdog_enabled",
            "ag_eof_threshold",
            "ag_eof_window_sec",
            "ag_heal_cooldown_sec",
            "ag_silent_heal",
            "ag_log_path",
            "ag_cn_threshold",
            "ag_cn_heal_enabled",
            "allowed_nodes_file",
            "strict_whitelist",
            "managed_parent_groups",
        ):
            if field in updates and updates[field] is not None:
                if field == "mihomo_secret" and str(updates[field]) == "" and not updates.get("clear_mihomo_secret"):
                    continue
                setattr(self.config, field, updates[field])
        self.ag_watchdog.update_settings(
            enabled=self.config.ag_watchdog_enabled,
            eof_threshold=self.config.ag_eof_threshold,
            window_sec=self.config.ag_eof_window_sec,
            cooldown_sec=self.config.ag_heal_cooldown_sec,
            silent_heal=self.config.ag_silent_heal,
            log_path=self.config.ag_log_path,
            cn_threshold=self.config.ag_cn_threshold,
            cn_heal_enabled=self.config.ag_cn_heal_enabled,
        )
        save_config(self.config)
        self._add_event("info", "已保存监控配置")
        return self.config

    def add_custom_site(self, name: str, url: str, mode: str = "proxy") -> list[dict[str, str]]:
        clean_url = url.strip()
        if not clean_url.startswith(("http://", "https://")):
            clean_url = f"https://{clean_url}"
        clean_name = name.strip() or clean_url
        clean_mode = "direct" if mode == "direct" else "proxy"
        self.config.custom_sites.append({"name": clean_name, "url": clean_url, "mode": clean_mode})
        save_config(self.config)
        self._add_event("info", f"已添加自定义检测站点：{clean_name} ({clean_mode})")
        return self.config.custom_sites

    def remove_custom_site(self, index: int) -> list[dict[str, str]]:
        if 0 <= index < len(self.config.custom_sites):
            removed = self.config.custom_sites.pop(index)
            save_config(self.config)
            self._add_event("info", f"已移除自定义检测站点：{removed.get('name', '')}")
        return self.config.custom_sites

    def _mihomo_client(self) -> MihomoClient:
        return MihomoClient(
            api_url=self.config.mihomo_api,
            secret=self.config.mihomo_secret,
            managed_parents=self.config.managed_parent_groups,
        )

    async def probe_one(self, key: str) -> dict[str, Any]:
        all_specs = PROBE_SPECS + _build_custom_specs(self.config.custom_sites)
        spec = next((s for s in all_specs if s["key"] == key), None)
        if not spec:
            return {"ok": False, "error": f"未找到探针 {key}"}
        proxy_url = None
        if self.latest_report and self.latest_report.proxy_state.port_listening:
            proxy_url = self.latest_report.proxy_state.effective_proxy_url
        res = await probe_single_target(spec, proxy_url)
        if self.latest_report:
            self.latest_report.probes = [res if p.key == key else p for p in self.latest_report.probes]
        return {"ok": True, "probe": asdict(res)}

    def _annotate_report_with_mihomo(self, report: DiagnosticReport, mihomo_status: MihomoStatus) -> None:
        """Surface non-rule Mihomo routing modes honestly inside DiagnosticReport."""
        if not mihomo_status.connected:
            return
        mode = (mihomo_status.mode or "rule").lower()
        if mode not in {"global", "direct"}:
            return
        if mode == "global":
            group_label = mihomo_status.active_group or self.config.mihomo_group
            title = f"Clash 当前处于 GLOBAL 全局模式（绕过规则与 [{group_label}]）"
            detail = (
                f"当前真实流量走 GLOBAL → [{mihomo_status.global_node or '未知节点'}]，"
                "AI NetGuard 切换策略组不会生效，且国内站点也会绕路代理。"
            )
            action = "请点击「切回规则模式」或开启自动自愈让 AI NetGuard 自动拉回 RULE 规则模式。"
        else:
            title = "Clash 当前处于 DIRECT 直连模式（代理策略组未生效）"
            detail = "所有请求被直接放行，海外 AI 流量无法通过代理转发。"
            action = "请点击「切回规则模式」恢复 RULE 规则分流。"

        if not any(f.title == title for f in report.findings):
            report.findings = [f for f in report.findings if f.title != "五步全链路全部健康！"]
            report.findings.insert(0, Finding(level="warn", title=title, detail=detail, action=action))
        if report.overall_status == "healthy":
            report.overall_status = "degraded"
            report.summary = title

    async def _ensure_rule_mode_before_switch(
        self,
        client: MihomoClient,
        mihomo_status: MihomoStatus,
        reason: str,
        close_connections: bool = True,
    ) -> tuple[bool, MihomoStatus]:
        """Pull Mihomo back to RULE mode if drifted into GLOBAL/DIRECT (does not spend anti-ban quota)."""
        if mihomo_status.connected and (mihomo_status.mode or "rule").lower() in {"global", "direct"}:
            old_mode = (mihomo_status.mode or "").upper()
            ok, msg = await client.set_mode("rule", close_connections=close_connections)
            if ok:
                self._add_event("ok", f"检测到 Clash 处于 {old_mode} 模式（{reason}），已自动拉回 RULE 规则模式")
                if close_connections:
                    self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                refreshed = await client.get_status(preferred_group=self.config.mihomo_group)
                return True, refreshed
            self._add_event("warn", f"尝试将 Clash 从 {old_mode} 拉回 RULE 失败：{msg}")
        return False, mihomo_status

    async def set_mihomo_mode(self, mode: str = "rule") -> dict[str, Any]:
        """Explicitly switch Mihomo routing mode and re-verify diagnostics."""
        clean_mode = (mode or "rule").strip().lower()
        async with self._lock:
            client = self._mihomo_client()
            ok, msg = await client.set_mode(clean_mode, close_connections=True)
            self._add_event("ok" if ok else "warn", msg)
            if ok:
                self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                self.consecutive_failures = 0
                report = await run_full_diagnostics(
                    self.config.proxy_url, custom_sites=self.config.custom_sites
                )
                mihomo_status = await client.get_status(preferred_group=self.config.mihomo_group)
                self._annotate_report_with_mihomo(report, mihomo_status)
                self.latest_report = report
                self.latest_mihomo = mihomo_status
                self._record_ip_snapshot(report)
            return {"ok": ok, "mode": clean_mode, "message": msg}

    async def _handle_lan_ghost_online(
        self,
        report: DiagnosticReport,
        client: MihomoClient,
        mihomo_status: MihomoStatus,
    ) -> None:
        """Silently detect & recover LAN ghost-online / captive portal hijacks."""
        if not is_candidate_captive_lan(report.local_network):
            return

        now = time.monotonic()
        if self._domestic_offline_streak >= 1 and (now - self._captive_last_soft_mono) >= 180.0:
            self._captive_last_soft_mono = now
            await asyncio.to_thread(flush_macos_dns_cache)
            if mihomo_status.connected:
                await client.close_all_connections()

        if self._domestic_offline_streak < 2:
            return

        if not await asyncio.to_thread(is_macos_display_awake):
            return

        probe = await probe_non_apple_captive_portal()
        if probe.state == "online":
            return

        if probe.state == "captive_redirect":
            if (now - self._captive_last_portal_mono) >= 600.0:
                self._captive_last_portal_mono = now
                target = probe.redirect_url or probe.probe_url or "http://neverssl.com/"
                await asyncio.to_thread(open_url_background, target)
                self._add_event(
                    "warn",
                    f"检测到局域网假在线且需要网页认证（系统探测漏报），已在后台打开认证页：{target}",
                )
                self._notify_with_cooldown(
                    "captive_portal",
                    "需要重新完成网络认证",
                    "已检测到认证跳转并在后台打开登录页",
                    cooldown_sec=600,
                )
            return

        if probe.state == "blocked_or_zombie" and (now - self._captive_last_bounce_mono) >= 600.0:
            self._captive_last_bounce_mono = now
            iface = report.local_network.interface or "en0"
            self._add_event(
                "warn",
                f"检测到局域网假在线（网关可达但外网不通），正在后台静默重连 {iface}",
            )
            ok, msg = await bounce_macos_wifi(interface=iface, off_seconds=10.0)
            if not ok:
                self._add_event("info", f"跳过自动重连 Wi-Fi：{msg}")
                return

            await asyncio.to_thread(flush_macos_dns_cache)
            if mihomo_status.connected:
                await client.close_all_connections()
            self.ag_watchdog.suppress_after_flush(grace_sec=20.0)

            post = await probe_non_apple_captive_portal()
            if post.state == "online":
                self._add_event("ok", "局域网假在线静默重连后已恢复外网连通")
            elif post.state == "captive_redirect":
                self._captive_last_portal_mono = now
                target = post.redirect_url or post.probe_url or "http://neverssl.com/"
                await asyncio.to_thread(open_url_background, target)
                self._add_event("warn", f"重连后已触发认证跳转，已在后台打开登录页：{target}")
                self._notify_with_cooldown(
                    "captive_portal",
                    "需要重新完成网络认证",
                    "已在后台打开登录页，点击完成认证即可",
                    cooldown_sec=600,
                )
            else:
                self._add_event("warn", "静默重连后外网仍被网关拦截，等待会话老化或稍后重试")

    async def check_once(self, trigger_auto_heal: bool = True) -> DiagnosticReport:
        async with self._lock:
            client = self._mihomo_client()
            report, mihomo_status = await asyncio.gather(
                run_full_diagnostics(self.config.proxy_url, custom_sites=self.config.custom_sites),
                client.get_status(preferred_group=self.config.mihomo_group),
            )
            if (
                mihomo_status.connected
                and (mihomo_status.mode or "rule").lower() in {"global", "direct"}
                and trigger_auto_heal
                and self.config.auto_heal
                and not self.config.guard_paused
                and not self.config.manual_lock
            ):
                mode_fixed, mihomo_status = await self._ensure_rule_mode_before_switch(
                    client,
                    mihomo_status,
                    reason="后台巡检防全局模式绕过",
                    close_connections=True,
                )
                if mode_fixed:
                    self.consecutive_failures = 0
                    report = await run_full_diagnostics(
                        self.config.proxy_url, custom_sites=self.config.custom_sites
                    )
                    mihomo_status = await client.get_status(preferred_group=self.config.mihomo_group)
            self._annotate_report_with_mihomo(report, mihomo_status)
            self.latest_report = report
            self.latest_mihomo = mihomo_status
            self._record_ip_snapshot(report)

            by_key = {p.key: p for p in report.probes}
            self.history.append(
                {
                    "time": report.timestamp.split(" ")[-1],
                    "status": report.overall_status,
                    "deepseek_ms": by_key["deepseek_direct"].latency_ms if "deepseek_direct" in by_key else 0,
                    "google_ms": by_key["google_204"].latency_ms if "google_204" in by_key else 0,
                    "antigravity_ms": by_key["antigravity"].latency_ms if "antigravity" in by_key else 0,
                    "openai_ms": by_key["openai_api"].latency_ms if "openai_api" in by_key else 0,
                }
            )

            domestic_ok = (
                by_key["deepseek_direct"].ok if "deepseek_direct" in by_key else not report.domestic_ip.error
            ) or report.domestic_ip.reachable
            core_probes = [by_key[k] for k in ("antigravity", "gemini_api", "google_204") if k in by_key]
            failed_core_count = sum(1 for p in core_probes if not p.ok)
            min_fail = 2 if len(core_probes) >= 2 else 1
            proxy_active = bool(report.proxy_state.effective_proxy_url) and report.proxy_state.port_listening

            if not domestic_ok:
                is_critical_issue = False
                self.consecutive_failures = 0
                self._was_domestic_offline = True
                self._domestic_offline_streak += 1
                self._add_event("info", "本机基础网络/国内直连不通，原地等待，不瞎切代理节点")
                if trigger_auto_heal and self.config.auto_heal and not self.config.guard_paused:
                    await self._handle_lan_ghost_online(report, client, mihomo_status)
            elif not proxy_active:
                is_critical_issue = False
                self.consecutive_failures = 0
                self._domestic_offline_streak = 0
                last_msg = self.events[0]["message"] if self.events else ""
                off_msg = "系统代理未开启或代理端口未监听，原地等待，不计入节点故障"
                if last_msg != off_msg:
                    self._add_event("info", off_msg)
            else:
                self._domestic_offline_streak = 0
                if self._was_domestic_offline:
                    self._was_domestic_offline = False
                    if mihomo_status.connected:
                        await client.close_all_connections()
                        self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                        self._add_event(
                            "ok",
                            "基础网络断线已恢复，已自动清理 Clash 残留半开连接（保持原节点不变）",
                        )
                is_critical_issue = (
                    (failed_core_count >= min_fail)
                    or report.exit_check.restricted_region
                )
                if is_critical_issue:
                    self.consecutive_failures += 1
                    self._add_event(
                        "warn",
                        f"AI 核心链路不可用（连续第 {self.consecutive_failures}/{max(1, int(self.config.fail_threshold))} 次）：{report.summary}",
                    )
                else:
                    if failed_core_count == 1:
                        self._add_event("info", "仅单点偶发闪断，未达多点确认阈值，保持当前节点不动")
                    elif self.consecutive_failures > 0:
                        self._add_event("ok", "AI 网络链路已恢复正常")
                    self.consecutive_failures = 0

            should_heal = (
                trigger_auto_heal
                and self.config.auto_heal
                and not self.config.guard_paused
                and not self.config.manual_lock
                and is_critical_issue
                and self.consecutive_failures >= max(1, int(self.config.fail_threshold))
            )
            if (
                trigger_auto_heal
                and self.config.manual_lock
                and is_critical_issue
                and self.consecutive_failures == max(1, int(self.config.fail_threshold))
            ):
                self._add_event("info", "🔒 当前处于人工接管锁定模式，巡检发现故障但暂停自动切节点")

            healed_by_probe = False
            if should_heal:
                anti_ban = self.get_anti_ban_status()
                if not anti_ban["allowed"]:
                    self._add_event("warn", f"🛡️ 防封控锁已拦截自动切节点：{anti_ban['block_reason']}")
                else:
                    self._notify_with_cooldown("broken", "AI NetGuard 检测到网络故障", report.summary)
                    if mihomo_status.connected:
                        quarantine_ttl = max(1800.0, float(self.config.heal_cooldown_sec) * 2.0)
                        if mihomo_status.current_node:
                            self._quarantine_current_family(mihomo_status.current_node, ttl_sec=quarantine_ttl)
                        allowed_nodes, strict_wl = self._resolve_whitelist()
                        ok, msg, best_node = await client.test_and_select_best(
                            preferred_group=mihomo_status.active_group or self.config.mihomo_group,
                            allowed_nodes=allowed_nodes,
                            excluded_nodes=set(self.cn_blocked_nodes),
                            excluded_families=self._active_quarantined_families(),
                            strict_whitelist=strict_wl,
                            close_connections=True,
                        )
                        self._add_event("ok" if ok else "warn", f"自动自愈：{msg}")
                        if ok:
                            healed_by_probe = True
                            self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                            self._record_auto_heal("AI 多点彻底不可用", best_node)
                            self._notify_with_cooldown(
                                "healed",
                                "AI NetGuard 已自动切换节点",
                                f"已切换至 {best_node}，正在复检连通性",
                            )
                            report = await run_full_diagnostics(self.config.proxy_url, custom_sites=self.config.custom_sites)
                            self.latest_mihomo = await client.get_status(preferred_group=self.config.mihomo_group)
                            self._annotate_report_with_mihomo(report, self.latest_mihomo)
                            self.latest_report = report
                            self._record_ip_snapshot(report)
                            post_by_key = {p.key: p for p in report.probes}
                            post_core = [post_by_key[k] for k in ("antigravity", "gemini_api", "google_204") if k in post_by_key]
                            post_failed = sum(1 for p in post_core if not p.ok)
                            post_min_fail = 2 if len(post_core) >= 2 else 1
                            post_still_bad = (post_failed >= post_min_fail) or report.exit_check.restricted_region
                            if post_still_bad:
                                if best_node:
                                    self._quarantine_current_family(best_node, ttl_sec=quarantine_ttl)
                                self._add_event(
                                    "warn",
                                    f"自动自愈切至 [{best_node}] 后复检仍不可用，已隔离该节点家族防止反复打转",
                                )
                            else:
                                self._add_event("ok", f"自动自愈复检通过：[{best_node}] 链路已恢复正常")
                            self.consecutive_failures = 0
                    else:
                        self._add_event(
                            "warn",
                            "触发自动自愈条件，但当前未检测到 Clash/Mihomo 控制端口（如在使用小火箭无法通过 API 自动切节点）",
                        )

            ag_poll = self.ag_watchdog.poll()
            if ag_poll["new_eofs"] > 0 and not ag_poll["should_heal"]:
                self._add_event(
                    "info",
                    f"Antigravity 近期出现流式断流（{ag_poll['recent_eof_count']}/{self.ag_watchdog.eof_threshold} 次），持续观察暂不切节点",
                )
            if ag_poll["new_cn_hits"] > 0 and not ag_poll["should_heal"]:
                self._add_event(
                    "info",
                    f"Antigravity 检测到 CN 地理限制信号（{ag_poll['recent_cn_count']}/{self.ag_watchdog.cn_threshold} 次），持续观察暂不切节点",
                )
            if (
                trigger_auto_heal
                and self.config.auto_heal
                and not self.config.guard_paused
                and not self.config.manual_lock
                and ag_poll["should_heal"]
            ):
                if ag_poll.get("heal_trigger") == "geo_cn" and self.latest_mihomo.current_node:
                    bad_node = self.latest_mihomo.current_node
                    if bad_node not in self.cn_blocked_nodes:
                        self.cn_blocked_nodes.add(bad_node)
                        self._save_cn_blocked_nodes()
                        self._add_event("warn", f"已将节点 [{bad_node}] 加入 CN 地理封锁排除缓存")
                if not (domestic_ok and proxy_active):
                    self._add_event("info", "基础网络或系统代理未就绪，暂缓执行 Antigravity 自动切节点")
                elif healed_by_probe:
                    self.ag_watchdog.mark_healed(
                        ok=True,
                        message="链路异常已同步切换节点",
                        selected_node=self.latest_mihomo.current_node or None,
                    )
                else:
                    await self._heal_for_antigravity(
                        client=client,
                        reason=ag_poll["reason"],
                        silent=self.config.ag_silent_heal,
                        enforce_rate_limit=True,
                    )
                    if self.latest_report is not None:
                        report = self.latest_report

            self._check_cycle += 1
            if self.outing._read_state() is not None and self._check_cycle % 2 == 1:
                out_st = self.outing.status(network_healthy=(report.overall_status == "healthy"))
                pwr = out_st["power"]
                if pwr.get("ac_connected") is False and pwr.get("battery_pct") is not None and int(pwr["battery_pct"]) < 30:
                    b_msg = f"⚠️ 外出托管告警：Mac 电源已断开且电量跌至 {pwr['battery_pct']}%，请及时检查充电器"
                    self._add_event("warn", b_msg)
                    self.feishu.send_alert("ac_low", b_msg, cooldown_sec=900)

            return report

    async def _heal_for_antigravity(
        self,
        client: MihomoClient,
        reason: str,
        silent: bool = True,
        enforce_rate_limit: bool = False,
    ) -> dict[str, Any]:
        """Switch to the fastest clean node for Antigravity without interrupting normal work."""
        if enforce_rate_limit and self.config.manual_lock:
            msg = "🔒 当前处于人工接管锁定模式，已拦截 Antigravity 自动切节点"
            self._add_event("info", msg)
            self.ag_watchdog.mark_healed(ok=False, message=msg)
            return {
                "ok": False,
                "message": msg,
                "selected_node": None,
                "reason": reason,
                "blocked_by_manual_lock": True,
            }
        if enforce_rate_limit:
            anti_ban = self.get_anti_ban_status()
            if not anti_ban["allowed"]:
                msg = f"🛡️ 防封控锁已拦截 Antigravity 自动切节点：{anti_ban['block_reason']}"
                self._add_event("warn", msg)
                self.ag_watchdog.mark_healed(ok=False, message=anti_ban["block_reason"])
                return {
                    "ok": False,
                    "message": msg,
                    "selected_node": None,
                    "reason": reason,
                    "blocked_by_anti_ban": True,
                }

        status = await client.get_status(preferred_group=self.config.mihomo_group)
        if not status.connected:
            err = status.error or "未检测到 Clash Verge / Mihomo 控制端口（请检查是否误切到小火箭 1082）"
            self._add_event("warn", f"Antigravity 防空转自愈未执行（{reason}）：{err}")
            self.ag_watchdog.mark_healed(ok=False, message=err)
            return {"ok": False, "message": err, "selected_node": None, "reason": reason}

        _, status = await self._ensure_rule_mode_before_switch(
            client, status, reason="切线前校准规则模式", close_connections=False
        )

        if status.current_node:
            self._quarantine_current_family(status.current_node, ttl_sec=900.0)

        allowed_nodes, strict_wl = self._resolve_whitelist()
        ok, msg, best_node = await client.test_and_select_best(
            preferred_group=status.active_group or self.config.mihomo_group,
            allowed_nodes=allowed_nodes,
            excluded_nodes=set(self.cn_blocked_nodes),
            excluded_families=self._active_quarantined_families(),
            strict_whitelist=strict_wl,
            close_connections=True,
        )
        self._add_event("ok" if ok else "warn", f"Antigravity 防空转自愈（{reason}）：{msg}")
        self.ag_watchdog.mark_healed(ok=ok, message=msg, selected_node=best_node)
        if ok:
            if enforce_rate_limit:
                self._record_auto_heal(reason, best_node)
            if not silent:
                self._notify_with_cooldown(
                    "ag_healed",
                    "AI NetGuard 已为 Antigravity 切换节点",
                    f"已切换至 {best_node}",
                )
            self.consecutive_failures = 0
            self.latest_report = await run_full_diagnostics(
                self.config.proxy_url, custom_sites=self.config.custom_sites
            )
            self.latest_mihomo = await client.get_status(preferred_group=self.config.mihomo_group)
            self._annotate_report_with_mihomo(self.latest_report, self.latest_mihomo)
            self._record_ip_snapshot(self.latest_report)
        return {"ok": ok, "message": msg, "selected_node": best_node, "reason": reason}

    async def trigger_antigravity_recover(self, reason: str = "手动/外部触发") -> dict[str, Any]:
        """Explicitly switch to a healthier node on behalf of Antigravity."""
        if self.config.guard_paused:
            msg = "AI 保安已暂停运行（让路备用代理模式），请先点「恢复运行」"
            return {"ok": False, "paused": True, "selected_node": None, "reason": reason, "message": msg}
        async with self._lock:
            client = self._mihomo_client()
            return await self._heal_for_antigravity(
                client=client,
                reason=reason,
                silent=self.config.ag_silent_heal,
            )

    async def heal_now(self) -> dict[str, Any]:
        if self.config.guard_paused:
            return {
                "ok": False,
                "paused": True,
                "selected_node": None,
                "message": "AI 保安已暂停运行（让路备用代理模式），请先点「恢复运行」",
            }
        async with self._lock:
            client = self._mihomo_client()
            status = await client.get_status(preferred_group=self.config.mihomo_group)
            if not status.connected:
                self._add_event("warn", f"手动触发自愈失败：{status.error}")
                return {"ok": False, "message": status.error, "selected_node": None}

            _, status = await self._ensure_rule_mode_before_switch(
                client, status, reason="切线前校准规则模式", close_connections=False
            )

            allowed_nodes, strict_wl = self._resolve_whitelist()
            ok, msg, best_node = await client.test_and_select_best(
                preferred_group=status.active_group or self.config.mihomo_group,
                allowed_nodes=allowed_nodes,
                excluded_nodes=set(self.cn_blocked_nodes),
                strict_whitelist=strict_wl,
                close_connections=True,
            )
            self._add_event("ok" if ok else "warn", f"手动一键切换：{msg}")
            if ok:
                self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                self.consecutive_failures = 0
                self.latest_report = await run_full_diagnostics(
                    self.config.proxy_url, custom_sites=self.config.custom_sites
                )
                self.latest_mihomo = await client.get_status(preferred_group=self.config.mihomo_group)
                self._annotate_report_with_mihomo(self.latest_report, self.latest_mihomo)
                self._record_ip_snapshot(self.latest_report)
            return {"ok": ok, "message": msg, "selected_node": best_node}

    async def switch_node(self, group: str, node: str) -> dict[str, Any]:
        async with self._lock:
            client = self._mihomo_client()
            if group != "GLOBAL":
                cur_mode = await client.get_mode()
                if cur_mode in {"global", "direct"}:
                    m_ok, m_msg = await client.set_mode("rule", close_connections=False)
                    self._add_event(
                        "ok" if m_ok else "warn",
                        f"手动切节点前自动拉回 RULE 模式：{m_msg}" if m_ok else f"自动拉回 RULE 模式失败：{m_msg}",
                    )
            ok, msg = await client.switch_node(group, node, close_connections=True, sync_parents=True)
            self._add_event("ok" if ok else "warn", msg)
            if ok:
                self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                self.consecutive_failures = 0
                self.latest_report = await run_full_diagnostics(
                    self.config.proxy_url, custom_sites=self.config.custom_sites
                )
                self.latest_mihomo = await client.get_status(preferred_group=group)
                self._annotate_report_with_mihomo(self.latest_report, self.latest_mihomo)
                self._record_ip_snapshot(self.latest_report)
            return {"ok": ok, "message": msg}

    async def switch_any_node(self, node: str, group: str | None = None) -> dict[str, Any]:
        """Switch manually to any node in the subscription (bypasses whitelist)."""
        async with self._lock:
            client = self._mihomo_client()
            proxies_map = await client.fetch_proxies_map()
            if not proxies_map:
                err = "未检测到 Clash/Mihomo 控制端口"
                self._add_event("warn", f"人工直切节点失败：{err}")
                return {"ok": False, "message": err, "group": "", "node": node}

            target_group = ""
            if group and isinstance(proxies_map.get(group), dict):
                members = proxies_map[group].get("all") or []
                if node in members:
                    target_group = group

            if not target_group:
                preferred_order = [
                    "🎯 出海总控",
                    "🛟 全量应急（人工直选）",
                    "📍 指定节点",
                    "🤖 AI-稳定池",
                ]
                for g in preferred_order:
                    meta = proxies_map.get(g)
                    if isinstance(meta, dict) and meta.get("type") == "Selector" and node in (meta.get("all") or []):
                        target_group = g
                        break

            if not target_group:
                for g, meta in proxies_map.items():
                    if (
                        g != "GLOBAL"
                        and isinstance(meta, dict)
                        and meta.get("type") == "Selector"
                        and node in (meta.get("all") or [])
                    ):
                        target_group = g
                        break

            if not target_group:
                err = f"未找到包含节点 [{node}] 的可选策略组"
                self._add_event("warn", f"人工直切失败：{err}")
                return {"ok": False, "message": err, "group": "", "node": node}

            if target_group != "GLOBAL":
                cur_mode = await client.get_mode()
                if cur_mode in {"global", "direct"}:
                    m_ok, m_msg = await client.set_mode("rule", close_connections=False)
                    self._add_event(
                        "ok" if m_ok else "warn",
                        f"人工直切前自动拉回 RULE 模式：{m_msg}" if m_ok else f"自动拉回 RULE 模式失败：{m_msg}",
                    )

            ok, msg = await client.switch_node(target_group, node, close_connections=True, sync_parents=True)
            self._add_event("ok" if ok else "warn", f"人工直选切线：{msg}")
            if ok:
                self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
                self.consecutive_failures = 0
                self.latest_report = await run_full_diagnostics(
                    self.config.proxy_url, custom_sites=self.config.custom_sites
                )
                self.latest_mihomo = await client.get_status(preferred_group=self.config.mihomo_group)
                self._annotate_report_with_mihomo(self.latest_report, self.latest_mihomo)
                self._record_ip_snapshot(self.latest_report)
            return {"ok": ok, "message": msg, "group": target_group, "node": node}

    async def test_group_delays(self, group: str | None = None) -> dict[str, Any]:
        client = self._mihomo_client()
        target_group = group or self.latest_mihomo.active_group or self.config.mihomo_group
        delays = await client.test_group_delays(group_name=target_group)
        return {"ok": bool(delays), "group": target_group, "delays": delays}

    async def get_connections(self) -> dict[str, Any]:
        client = self._mihomo_client()
        items = await client.get_connections(limit=25)
        return {"ok": True, "connections": items}

    async def flush_connections(self, reason: str = "手动清理残留连接") -> dict[str, Any]:
        """Drop stale Clash sockets without switching the active exit node."""
        async with self._lock:
            client = self._mihomo_client()
            status = await client.get_status(preferred_group=self.config.mihomo_group)
            if not status.connected:
                err = status.error or "未检测到 Clash/Mihomo 控制端口"
                self._add_event("warn", f"清理残留连接失败（{reason}）：{err}")
                return {"ok": False, "message": err, "current_node": "", "reason": reason}
            ok = await client.close_all_connections()
            if ok:
                self.ag_watchdog.suppress_after_flush(grace_sec=20.0)
            msg = (
                f"已清理 Clash 残留半开连接（保持节点 {status.current_node} 不变）"
                if ok
                else "调用 Mihomo DELETE /connections 失败"
            )
            self._add_event("ok" if ok else "warn", f"{msg} · {reason}")
            return {
                "ok": ok,
                "message": msg,
                "current_node": status.current_node,
                "reason": reason,
            }

    async def diagnose_antigravity(self) -> dict[str, Any]:
        """Run a point-to-point 4-layer diagnosis for stuck Antigravity long conversations."""
        if self.latest_report is None:
            await self.check_once(trigger_auto_heal=False)
        report = self.latest_report
        assert report is not None

        client = self._mihomo_client()
        mihomo_status, proxies_map, all_conns = await asyncio.gather(
            client.get_status(preferred_group=self.config.mihomo_group),
            client.fetch_proxies_map(),
            client.get_connections(limit=60),
        )
        log_summary = self.ag_watchdog.inspect_recent_log(max_lines=500, max_age_sec=900)

        ag_hosts = ("googleapis.com", "antigravity.google", "aicode.googleapis.com")
        ag_connections = [
            c
            for c in all_conns
            if any(h in str(c.get("host") or "").lower() for h in ag_hosts)
        ]

        current_node = mihomo_status.current_node
        current_leaf = (
            resolve_leaf_node(proxies_map, current_node)
            if proxies_map and current_node
            else current_node
        )
        leaf_meta = proxies_map.get(current_leaf) if proxies_map and current_leaf else {}
        current_protocol = str(leaf_meta.get("type") or "") if isinstance(leaf_meta, dict) else ""

        by_key = {p.key: p for p in report.probes}
        domestic_ok = (
            by_key["deepseek_direct"].ok if "deepseek_direct" in by_key else not report.domestic_ip.error
        ) or report.domestic_ip.reachable
        proxy_active = (
            report.proxy_state.port_listening
            and bool(report.proxy_state.effective_proxy_url)
            and not report.proxy_state.shadowrocket_active
        )
        media_bloat_threshold_bytes = 50 * 1024 * 1024
        max_ag_upload_bytes = max((int(c.get("upload") or 0) for c in ag_connections), default=0)
        max_cloudcode_upload_bytes = max(
            (
                int(c.get("upload") or 0)
                for c in ag_connections
                if "daily-cloudcode-pa.googleapis.com" in str(c.get("host") or "").lower()
            ),
            default=0,
        )
        max_ag_upload_mb = round(max_ag_upload_bytes / (1024 * 1024), 2)
        has_heavy_upload = max_cloudcode_upload_bytes >= 5 * 1024 * 1024
        has_media_bloat = (
            max_cloudcode_upload_bytes >= media_bloat_threshold_bytes
            or int(log_summary.get("stream_idle_timeout_count") or 0) > 0
        )

        mihomo_mode = (mihomo_status.mode or "rule").lower() if mihomo_status.connected else ""
        if mihomo_status.connected and mihomo_mode in {"global", "direct"}:
            diagnosis_layer = "layer3_base_net_or_proxy_cfg"
            recommended_action = (
                f"检测到 Clash 当前处于 {mihomo_mode.upper()} 模式（绕过规则与 [{mihomo_status.active_group}]），"
                "请立即调用 POST /api/mihomo/mode 切回 rule 模式"
            )
        elif not domestic_ok or not proxy_active or log_summary["oauth_error_count"] >= 3:
            diagnosis_layer = "layer3_base_net_or_proxy_cfg"
            if report.proxy_state.shadowrocket_active:
                recommended_action = "检测到误走小火箭 (1082)，请切回 Clash Verge (7897) 并清理残留连接"
            elif not domestic_ok:
                recommended_action = "本机基础网络/国内直连不通，等待热点/Wi-Fi恢复后调用 POST /api/antigravity/flush-connections"
            elif not proxy_active:
                recommended_action = "Clash Verge 系统代理或端口 7897 未就绪，检查代理开关后重试"
            else:
                recommended_action = (
                    "日志近期出现多次 oauth2 token 刷新 EOF，先执行 POST /api/antigravity/flush-connections "
                    "清掉半开连接；若仍不通再调用 POST /api/antigravity/recover"
                )
        elif has_media_bloat:
            diagnosis_layer = "layer4_media_bloat"
            idle_cnt = int(log_summary.get("stream_idle_timeout_count") or 0)
            if max_cloudcode_upload_bytes >= media_bloat_threshold_bytes:
                trigger_desc = f"Antigravity 单连接上传量过大（{max_ag_upload_mb:.1f} MB）"
            else:
                trigger_desc = (
                    f"日志检出 {idle_cnt} 次 stream idle timeout"
                    f"（当前活跃上传 {max_ag_upload_mb:.1f} MB）"
                )
            recommended_action = (
                f"检测到 {trigger_desc}，属于大媒体/上下文膨胀或长静默超时（层 4）；"
                "请停止当前卡死会话，改新开干净对话纯文本接力（勿继续死等或强行 /compact）"
            )
        elif (
            log_summary["stream_retry_count"] > 0
            or log_summary["terminal_error_count"] > 0
            or log_summary["cn_hit_count"] > 0
            or report.overall_status in ("broken", "degraded")
            or (current_protocol.lower() == "vless" and has_heavy_upload and report.overall_status != "healthy")
        ):
            diagnosis_layer = "layer1_proxy_stream"
            recommended_action = (
                "检测到长流传输错误或代理出口降级，立即调用 POST /api/antigravity/recover 切换至干净 AnyTLS 节点并清旧连接；"
                "若目标长对话已进入退避等待，只对原会话点一次 Stop → 发「继续」即可原地解锁"
            )
        elif log_summary["resumed_conversations_events"] > 0:
            diagnosis_layer = "layer2_compact_or_zombie"
            recommended_action = (
                "网络与流式日志均正常，但近期发生过服务重启续跑，疑似会话假死/压缩卡住；"
                "请查 ConversationService/ListConversations，对卡住的 RUN_STATE_RUNNING 原会话点一次 Stop → 原地发「继续」"
            )
        else:
            diagnosis_layer = "ok"
            recommended_action = (
                "四层网络与流式日志健康；若仍有单个长对话停滞不动，请按层 2 检查 ListConversations 是否处于 "
                "RUN_STATE_RUNNING 假死，对原会话点一次 Stop → 原地发「继续」（无需新开对话）"
            )

        return {
            "timestamp": report.timestamp,
            "overall_status": report.overall_status,
            "summary": report.summary,
            "diagnosis_layer": diagnosis_layer,
            "recommended_action": recommended_action,
            "domestic_ok": domestic_ok,
            "proxy_active": proxy_active,
            "shadowrocket_active": report.proxy_state.shadowrocket_active,
            "current_group": mihomo_status.active_group,
            "current_node": current_node,
            "current_leaf_node": current_leaf,
            "current_protocol": current_protocol,
            "mihomo_mode": mihomo_status.mode,
            "global_node": mihomo_status.global_node,
            "exit_ip": report.exit_check.ip_1,
            "exit_country": report.exit_check.country or report.exit_check.loc,
            "quarantined_families": sorted(self._active_quarantined_families()),
            "max_ag_upload_bytes": max_ag_upload_bytes,
            "max_ag_upload_mb": max_ag_upload_mb,
            "antigravity_connections": ag_connections,
            "log_summary": log_summary,
            "watchdog": self.ag_watchdog.status_dict(),
        }

    def _maybe_alert_quota(self, quota: dict[str, Any]) -> None:
        if not quota.get("ok"):
            return
        machine = self.feishu.effective_machine_name()
        for fam, fam_label in (("gemini", "Gemini"), ("claude_gpt", "Claude/GPT")):
            fam_data = quota.get(fam) or {}
            for win, win_label in (("five_hour", "5h 窗口"), ("weekly", "周额度")):
                slot = fam_data.get(win)
                if not isinstance(slot, dict) or slot.get("remaining_pct") is None:
                    continue
                pct = float(slot["remaining_pct"])
                will_cap = bool(slot.get("will_cap_before_reset"))
                eta_sec = slot.get("eta_to_zero_sec")
                urgent_cap = will_cap and eta_sec is not None and int(eta_sec) <= 1800
                if pct <= 15.0 or urgent_cap:
                    reset_in = slot.get("reset_in_display") or "--"
                    eta_disp = slot.get("eta_to_zero_display") or ""
                    rate = slot.get("burn_rate_pct_per_hour")
                    detail = f"剩余 {slot['remaining_pct']}%，距重置 {reset_in}"
                    if urgent_cap and rate:
                        detail += f"，当前燃速 {rate:.1f}%/h 约 {eta_disp} 耗尽（预计重置前触顶）"
                    msg = f"【{machine} 额度预警】{fam_label} {win_label}告急：{detail}"
                    self.feishu.send_alert(f"quota_{fam}_{win}", msg, cooldown_sec=3600)

    async def _refresh_quota_background(self) -> None:
        try:
            quota = await asyncio.to_thread(self.get_antigravity_quota, False)
            await asyncio.to_thread(self._maybe_alert_quota, quota)
        except (OSError, RuntimeError, ValueError):
            return

    async def _loop(self) -> None:
        self._add_event("info", f"AI NetGuard v{__version__} 后台巡检服务已启动")
        while not self._stop_event.is_set():
            if self.config.guard_paused:
                interval = max(10, int(self.config.check_interval_sec))
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                except TimeoutError:
                    pass
                continue
            try:
                await self.check_once(trigger_auto_heal=True)
            except (OSError, RuntimeError, ValueError) as exc:
                self._add_event("warn", f"巡检过程异常：{exc}")
            now_m = time.monotonic()
            if (
                not self.config.guard_paused
                and (self._last_bg_quota_mono == 0.0 or (now_m - self._last_bg_quota_mono) >= self._bg_quota_interval_sec)
                and (self._bg_quota_task is None or self._bg_quota_task.done())
            ):
                self._last_bg_quota_mono = now_m
                self._bg_quota_task = asyncio.create_task(self._refresh_quota_background())
            interval = max(10, int(self.config.check_interval_sec))
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass

    async def pause_guard(self, stop_clash: bool = True) -> dict[str, Any]:
        """Pause all background monitoring/healing and optionally release system proxy & quit Clash Verge."""
        async with self._lock:
            self.config.guard_paused = True
            self.consecutive_failures = 0
            save_config(self.config)
            steps = ["已暂停后台巡检、自动自愈与 Antigravity 看门狗"]
            if stop_clash and sys.platform == "darwin":
                _set_macos_system_proxy(enabled=False)
                steps.append("已关闭 macOS 系统代理")
                _set_macos_launchctl_proxy_env(enabled=False)
                steps.append("已清空 launchctl 全局代理环境变量")
                quit_ok = _quit_macos_clash_verge()
                if quit_ok:
                    client = self._mihomo_client()
                    for _ in range(6):
                        await asyncio.sleep(0.5)
                        if await client.probe_endpoint(client.api_url) is None:
                            break
                    steps.append("已静默退出 Clash Verge")
                else:
                    steps.append("已尝试退出 Clash Verge")
            msg = (
                "已停止 AI 保安并释放 Clash / 系统代理，现在可放心打开其他代理或加速客户端"
                if stop_clash
                else "已暂停 AI 保安后台巡检与自动切换（保留 Clash 当前运行）"
            )
            self._add_event("warn", f"⏸️ {msg}")
            return {
                "ok": True,
                "guard_paused": True,
                "stop_clash": stop_clash,
                "steps": steps,
                "message": msg,
            }

    async def resume_guard(self, start_clash: bool = True) -> dict[str, Any]:
        """Resume monitoring/healing and optionally bring Clash Verge and system proxy back silently."""
        async with self._lock:
            self.config.guard_paused = False
            self.consecutive_failures = 0
            save_config(self.config)
            steps = ["已恢复 AI 保安后台巡检与守护状态"]
            mihomo_ready = False
            if start_clash and sys.platform == "darwin":
                client = self._mihomo_client()
                if await client.probe_endpoint(client.api_url) is not None:
                    mihomo_ready = True
                    steps.append("Clash Verge 内核已在运行")
                else:
                    _launch_macos_clash_verge_bg()
                    steps.append("已在后台静默启动 Clash Verge")
                    for _ in range(24):
                        await asyncio.sleep(0.5)
                        if await client.resolve_api_url() is not None:
                            mihomo_ready = True
                            break
                if mihomo_ready:
                    _set_macos_system_proxy(enabled=True, host="127.0.0.1", port=7897)
                    _set_macos_launchctl_proxy_env(enabled=True, host="127.0.0.1", port=7897)
                    steps.append("已恢复系统代理与 launchctl 代理变量 (127.0.0.1:7897)")
                else:
                    steps.append("等待 Clash Verge 内核超时，请确认其已启动")
            self._add_event("ok", "▶️ 已恢复 AI 保安整体运行")
        await self.check_once(trigger_auto_heal=False)
        msg = (
            "已恢复 AI 保安与 Clash Verge 全套运行"
            if (not start_clash or sys.platform != "darwin" or mihomo_ready)
            else "已恢复 AI 保安，但 Clash Verge 内核仍在启动中，请稍后刷新体检"
        )
        return {
            "ok": True,
            "guard_paused": False,
            "start_clash": start_clash,
            "mihomo_ready": mihomo_ready,
            "steps": steps,
            "message": msg,
        }

    def start_background(self) -> None:
        try:
            loop = asyncio.get_running_loop()
            self.feishu.start(main_loop=loop)
        except RuntimeError:
            pass
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop_background(self) -> None:
        self.feishu.stop()
        self._stop_event.set()
        for task in (self._task, self._bg_quota_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._task = None
        self._bg_quota_task = None

    async def get_outing_status(self) -> dict[str, Any]:
        """Return outing keep-awake state, hardware power telemetry, and Feishu bridge state."""
        net_ok = (self.latest_report.overall_status == "healthy") if self.latest_report else None
        out = self.outing.status(network_healthy=net_ok)
        out["feishu"] = self.feishu.status_dict()
        return out

    def get_antigravity_quota(self, refresh: bool = False) -> dict[str, Any]:
        """Return cached or freshly queried 0-token Antigravity quota from `agy usage`."""
        return self.ag_quota.get(agy_bin=self.feishu.config.agy_bin, refresh=refresh)

    def start_speedtest(self, mode: str = "lite", tag: str = "自动") -> tuple[bool, str]:
        proxy_url = None
        if self.latest_report and self.latest_report.proxy_state.port_listening:
            proxy_url = self.latest_report.proxy_state.effective_proxy_url

        def _on_complete(result: dict[str, Any]) -> None:
            if result.get("ok") is False:
                self._add_event("warn", f"国内网络测速失败：{result.get('error', '未知错误')}")
                return
            m = result.get("mode", "lite")
            t = result.get("tag", "自动")
            tw = result.get("tower_avg_ms")
            ls = result.get("tower_loss_pct")
            tw_s = f"{tw:.1f} ms" if tw is not None else "--"
            ls_s = f"{ls:.1f}%" if ls is not None else "--"
            ul = result.get("upload_mbps")
            ul_s = f"{ul:.2f} Mbps" if ul is not None else "--"
            if m == "native":
                dl = result.get("native_dl_mbps")
                dl_s = f"{dl:.2f} Mbps" if dl is not None else "--"
                rpm = result.get("rpm")
                rpm_s = f" · RPM {rpm}" if rpm is not None else ""
                msg = f"原生满速测速完成 [{t}]: 下行 {dl_s} · 上传 {ul_s}{rpm_s} · 基站 {tw_s} (丢包 {ls_s})"
            else:
                dl = result.get("direct_dl_mbps")
                dl_s = f"{dl:.2f} Mbps" if dl is not None else "--"
                msg = f"轻量测速完成 [{t}]: 直连 {dl_s} · 上传 {ul_s} · 基站 {tw_s} (丢包 {ls_s})"
            lvl = result.get("verdict_level", "info")
            ev_lvl = "ok" if lvl == "ok" else ("warn" if lvl in ("warn", "danger") else "info")
            self._add_event(ev_lvl, msg)

        return self.speedtest.start(mode=mode, tag=tag, proxy_url=proxy_url, on_complete=_on_complete)

    def clear_speedtest_history(self) -> None:
        self.speedtest.clear_history()
        self._add_event("info", "已清空国内网络测速历史记录")

    def snapshot(self) -> dict[str, Any]:
        allowed_nodes, _ = self._resolve_whitelist()
        cfg_dict = asdict(self.config)
        has_secret = bool((self.config.mihomo_secret or "").strip())
        cfg_dict["mihomo_secret"] = ""
        cfg_dict["has_mihomo_secret"] = has_secret
        return {
            "version": __version__,
            "config": cfg_dict,
            "report": self.latest_report.to_dict() if self.latest_report else None,
            "mihomo": asdict(self.latest_mihomo),
            "history": list(self.history),
            "events": list(self.events),
            "ip_history": list(self.ip_history),
            "custom_sites": list(self.config.custom_sites),
            "consecutive_failures": self.consecutive_failures,
            "antigravity_watchdog": self.ag_watchdog.status_dict(),
            "antigravity_quota": self.ag_quota.peek(),
            "anti_ban": self.get_anti_ban_status(),
            "cn_blocked_nodes": sorted(self.cn_blocked_nodes),
            "quarantined_families": sorted(self._active_quarantined_families()),
            "whitelist_count": len(allowed_nodes) if allowed_nodes is not None else 0,
            "allowed_nodes": load_allowed_nodes(self.config.allowed_nodes_file),
            "guard_paused": bool(self.config.guard_paused),
            "manual_lock": bool(self.config.manual_lock),
            "speedtest": self.speedtest.status_dict(),
        }
