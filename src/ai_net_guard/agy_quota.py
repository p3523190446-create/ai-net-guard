"""Zero-token Antigravity (`agy usage`) quota inspection with TTL caching."""

from __future__ import annotations

import copy
import datetime
import re
import subprocess
import sys
import threading
import time
from typing import Any

from .agy_bridge import (
    _build_subprocess_env,
    _resolve_isolated_pgid,
    resolve_agy_bin,
    terminate_process_group_sync,
)

ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ANSI_SINGLE_RE = re.compile(r"\x1b[@-Z\\-_]")
CSI_ERASE_LINE_RE = re.compile(r"\x1b\[(?:0|1|2)?K")
SPINNER_LINE_RE = re.compile(r"^[\s⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒|/\\-]*fetching\s+usage\.{0,3}\s*$", re.IGNORECASE)
QUOTA_LINE_RE = re.compile(
    r"^(?P<group>.+?)(?:\t+|\s{2,})(?P<window>.+?)(?:\t+|\s{2,})(?P<pct>\d+(?:\.\d+)?)\s*%(?:(?:\t+|\s+)(?P<reset>.+))?$"
)
QUOTA_FALLBACK_RE = re.compile(
    r"^(?P<group>.*?(?:gemini|claude|gpt)[^\t]*?)\s+"
    r"(?P<window>(?:weekly|five[\s-]*hour|5[\s-]*hour|5h)[^\d%]*?)\s+"
    r"(?P<pct>\d+(?:\.\d+)?)\s*%(?:\s+(?P<reset>.+))?$",
    re.IGNORECASE,
)


def _strip_ansi(text: str) -> str:
    cleaned = ANSI_OSC_RE.sub("", text)
    cleaned = ANSI_CSI_RE.sub("", cleaned)
    return ANSI_SINGLE_RE.sub("", cleaned)


def strip_terminal_control(raw: str) -> list[str]:
    """Strip ANSI escape codes and collapse carriage-return spinner frames into clean lines."""
    normalized = (raw or "").replace("\r\n", "\n")
    result: list[str] = []
    for raw_line in normalized.split("\n"):
        if "\r" in raw_line:
            buf = ""
            for seg in raw_line.split("\r"):
                if CSI_ERASE_LINE_RE.search(seg):
                    buf = _strip_ansi(seg)
                    continue
                clean_seg = _strip_ansi(seg)
                if clean_seg:
                    buf = clean_seg
            line = buf.strip()
        else:
            line = _strip_ansi(raw_line).strip()
        if not line:
            continue
        if SPINNER_LINE_RE.match(line):
            continue
        result.append(line)
    return result


def format_reset_display(reset_raw: str) -> str:
    """Format ISO-8601 UTC timestamps into readable local time while preserving localized strings."""
    clean = (reset_raw or "").strip()
    if not clean or clean.lower() in ("--", "n/a", "none", "unknown"):
        return ""
    if "T" in clean and (clean.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", clean)):
        try:
            iso_norm = clean[:-1] + "+00:00" if clean.endswith("Z") else clean
            dt_local = datetime.datetime.fromisoformat(iso_norm).astimezone()
            tz_name = (dt_local.tzname() or "").strip()
            if tz_name and len(tz_name) <= 5 and tz_name.isascii():
                return dt_local.strftime("%Y-%m-%d %H:%M") + f" {tz_name}"
            return dt_local.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            return clean
    return clean


def _classify_family(group: str) -> str:
    low = group.lower()
    if "gemini" in low:
        return "gemini"
    if "claude" in low or "gpt" in low:
        return "claude_gpt"
    return "other"


def _classify_window(window: str) -> str:
    low = window.lower()
    if "weekly" in low or "week" in low or "7d" in low or "周" in low:
        return "weekly"
    if "five" in low or "5 hour" in low or "5-hour" in low or "5h" in low or "5小时" in low:
        return "five_hour"
    return "other"


def _parse_pct(raw_pct: str) -> int | float | None:
    try:
        val = float(raw_pct)
    except ValueError:
        return None
    if val < 0.0 or val > 100.0:
        return None
    if val.is_integer():
        return int(val)
    return round(val, 1)


def _empty_quota_buckets() -> dict[str, Any]:
    return {
        "gemini": {
            "label": "Gemini Models",
            "weekly": None,
            "five_hour": None,
        },
        "claude_gpt": {
            "label": "Claude and GPT models",
            "weekly": None,
            "five_hour": None,
        },
        "items": [],
        "min_remaining_pct": None,
    }


def parse_agy_usage_output(raw: str) -> dict[str, Any]:
    """Parse cleaned `agy usage` CLI output (both piped TSV and TTY ANSI spinner formats)."""
    lines = strip_terminal_control(raw)
    buckets = _empty_quota_buckets()
    items: list[dict[str, Any]] = []

    for line in lines:
        if line.lower().rstrip(":") == "quota":
            continue
        match = QUOTA_LINE_RE.match(line) or QUOTA_FALLBACK_RE.match(line)
        if not match:
            continue
        group = match.group("group").strip()
        window_label = match.group("window").strip()
        pct = _parse_pct(match.group("pct"))
        if pct is None:
            continue
        reset_raw = (match.group("reset") or "").strip()
        reset_display = format_reset_display(reset_raw)
        family = _classify_family(group)
        window = _classify_window(window_label)

        entry = {
            "family": family,
            "group": group,
            "window": window,
            "window_label": window_label,
            "remaining_pct": pct,
            "reset_at": reset_raw,
            "reset_display": reset_display,
        }
        items.append(entry)

        if family in ("gemini", "claude_gpt"):
            buckets[family]["label"] = group
            if window in ("weekly", "five_hour"):
                buckets[family][window] = {
                    "remaining_pct": pct,
                    "reset_at": reset_raw,
                    "reset_display": reset_display,
                }

    pcts = [it["remaining_pct"] for it in items]
    buckets["items"] = items
    buckets["min_remaining_pct"] = min(pcts) if pcts else None
    return {
        "ok": bool(items),
        "raw_lines": lines,
        **buckets,
    }


def fetch_agy_quota(
    agy_bin: str = "",
    timeout_sec: float = 12.0,
    termination_grace_sec: float = 1.5,
) -> dict[str, Any]:
    """Run `agy usage` safely (no shell, strict timeout, process-group cleanup) and parse quota."""
    t0 = time.monotonic()
    checked_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_timeout = max(1.0, min(30.0, float(timeout_sec or 12.0)))

    def _error_result(status: str, error: str, raw_lines: list[str] | None = None) -> dict[str, Any]:
        return {
            "ok": False,
            "status": status,
            "error": error,
            "cached": False,
            "checked_at": checked_at,
            "duration_ms": round((time.monotonic() - t0) * 1000),
            "raw_lines": raw_lines or [],
            **_empty_quota_buckets(),
        }

    bin_path = resolve_agy_bin(agy_bin)
    if not bin_path:
        return _error_result(
            "missing_bin",
            "未找到本机 Antigravity CLI（agy），请先确认已安装并在 PATH 或 ~/.local/bin 中可用。",
        )

    env = _build_subprocess_env(bin_path)
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        popen_kwargs["start_new_session"] = True

    proc: subprocess.Popen[bytes] | None = None
    recorded_pgid: int | None = None
    try:
        proc = subprocess.Popen([bin_path, "usage"], **popen_kwargs)
        recorded_pgid = _resolve_isolated_pgid(proc)
        stdout_b, stderr_b = proc.communicate(timeout=clean_timeout)
    except subprocess.TimeoutExpired:
        if proc is not None or recorded_pgid is not None:
            terminate_process_group_sync(
                proc, grace_sec=termination_grace_sec, pgid=recorded_pgid
            )
        return _error_result(
            "timeout",
            f"查询 Antigravity 额度超时（超过 {clean_timeout:g} 秒），请检查网络或稍后重试。",
        )
    except OSError as exc:
        return _error_result("spawn_error", f"启动 agy usage 失败：{exc}")
    finally:
        if proc is not None:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    stdout_txt = (stdout_b or b"").decode("utf-8", errors="replace")
    stderr_txt = (stderr_b or b"").decode("utf-8", errors="replace")

    if proc.returncode != 0:
        clean_err_lines = strip_terminal_control(stderr_txt or stdout_txt)
        detail = " / ".join(clean_err_lines[-3:])[:240]
        msg = f"agy usage 执行失败（退出码 {proc.returncode}）"
        if detail:
            msg = f"{msg}：{detail}"
        return _error_result("command_error", msg, raw_lines=clean_err_lines)

    parsed = parse_agy_usage_output(stdout_txt)
    if not parsed["ok"] and stderr_txt.strip():
        parsed = parse_agy_usage_output(f"{stdout_txt}\n{stderr_txt}")

    if not parsed["ok"]:
        return _error_result(
            "parse_error",
            "未能从 agy usage 输出中解析额度数据（可能未登录或输出格式已变更）。",
            raw_lines=parsed.get("raw_lines", []),
        )

    return {
        "ok": True,
        "status": "ok",
        "error": "",
        "cached": False,
        "checked_at": checked_at,
        "duration_ms": round((time.monotonic() - t0) * 1000),
        "gemini": parsed["gemini"],
        "claude_gpt": parsed["claude_gpt"],
        "items": parsed["items"],
        "min_remaining_pct": parsed["min_remaining_pct"],
        "raw_lines": parsed["raw_lines"],
    }


class AgyQuotaCache:
    """Thread-safe short-TTL cache (with brief negative caching) for zero-token `agy usage` queries."""

    def __init__(
        self,
        ttl_sec: float = 15.0,
        timeout_sec: float = 12.0,
        error_ttl_sec: float = 5.0,
    ) -> None:
        self.ttl_sec = max(1.0, float(ttl_sec))
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.error_ttl_sec = max(0.0, float(error_ttl_sec))
        self._cache_lock = threading.Lock()
        self._fetch_lock = threading.Lock()
        self._cached_payload: dict[str, Any] | None = None
        self._cached_mono: float = 0.0
        self._cached_ttl: float = 0.0
        self._cached_bin: str = ""

    def clear(self) -> None:
        with self._cache_lock:
            self._cached_payload = None
            self._cached_mono = 0.0
            self._cached_ttl = 0.0
            self._cached_bin = ""

    def _read_fresh(self, agy_bin: str, now: float) -> dict[str, Any] | None:
        with self._cache_lock:
            if (
                self._cached_payload is not None
                and self._cached_bin == agy_bin
                and self._cached_ttl > 0.0
                and (now - self._cached_mono) < self._cached_ttl
            ):
                payload = copy.deepcopy(self._cached_payload)
                payload["cached"] = True
                payload["cache_ttl_sec"] = self._cached_ttl
                payload["cache_age_sec"] = round(max(0.0, now - self._cached_mono), 1)
                return payload
        return None

    def get(self, agy_bin: str = "", refresh: bool = False) -> dict[str, Any]:
        clean_bin = (agy_bin or "").strip()
        if not refresh:
            hit = self._read_fresh(clean_bin, time.monotonic())
            if hit is not None:
                return hit

        with self._fetch_lock:
            if not refresh:
                hit = self._read_fresh(clean_bin, time.monotonic())
                if hit is not None:
                    return hit

            fresh = fetch_agy_quota(agy_bin=clean_bin, timeout_sec=self.timeout_sec)
            effective_ttl = self.ttl_sec if fresh.get("ok") else self.error_ttl_sec
            fresh["cached"] = False
            fresh["cache_ttl_sec"] = effective_ttl
            fresh["cache_age_sec"] = 0.0
            if effective_ttl > 0.0:
                with self._cache_lock:
                    self._cached_payload = copy.deepcopy(fresh)
                    self._cached_mono = time.monotonic()
                    self._cached_ttl = effective_ttl
                    self._cached_bin = clean_bin
            return fresh


def _format_window_line(label: str, slot: dict[str, Any] | None) -> str:
    if not slot:
        return f"• {label}：--"
    pct = slot.get("remaining_pct")
    pct_str = f"{pct}%" if pct is not None else "--"
    reset = str(slot.get("reset_display") or slot.get("reset_at") or "").strip()
    if reset:
        return f"• {label}：{pct_str}（重置：{reset}）"
    return f"• {label}：{pct_str}"


def format_quota_for_feishu(quota: dict[str, Any], machine_name: str = "") -> str:
    """Render quota status as clean plain text for Feishu (zero raw Markdown syntax)."""
    prefix = f"{machine_name} " if machine_name else ""
    if not quota.get("ok"):
        err = str(quota.get("error") or "未知错误").strip()
        return f"【{prefix}Antigravity 实时额度】\n查询失败：{err}"

    lines = [f"【{prefix}Antigravity 实时额度（0 Token）】"]
    gemini = quota.get("gemini") or {}
    claude_gpt = quota.get("claude_gpt") or {}

    if gemini.get("weekly") or gemini.get("five_hour"):
        lines.append("Gemini 模型：")
        lines.append(_format_window_line("周额度剩余", gemini.get("weekly")))
        lines.append(_format_window_line("5小时剩余", gemini.get("five_hour")))

    if claude_gpt.get("weekly") or claude_gpt.get("five_hour"):
        lines.append("Claude / GPT 模型：")
        lines.append(_format_window_line("周额度剩余", claude_gpt.get("weekly")))
        lines.append(_format_window_line("5小时剩余", claude_gpt.get("five_hour")))

    extra_items = [
        it
        for it in (quota.get("items") or [])
        if it.get("family") == "other" or it.get("window") not in ("weekly", "five_hour")
    ]
    for it in extra_items:
        lines.append(
            _format_window_line(f"{it.get('group', '其他')} {it.get('window_label', '')}".strip(), it)
        )

    checked_at = str(quota.get("checked_at") or "").strip()
    cache_tag = "（缓存命中）" if quota.get("cached") else ""
    if checked_at:
        lines.append(f"更新时间：{checked_at}{cache_tag}")

    return "\n".join(lines)
