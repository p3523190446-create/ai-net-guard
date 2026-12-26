"""Zero-token Antigravity (`agy usage`) quota inspection with TTL caching."""

from __future__ import annotations

import copy
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .agy_bridge import (
    _build_subprocess_env,
    _resolve_isolated_pgid,
    resolve_agy_bin,
    terminate_process_group_sync,
)
from .config import get_quota_history_path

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


_TZ_OFFSETS_HOURS: dict[str, float] = {
    "UTC": 0.0,
    "GMT": 0.0,
    "Z": 0.0,
    "CST": 8.0,
    "HKT": 8.0,
    "SGT": 8.0,
    "BJT": 8.0,
    "JST": 9.0,
    "KST": 9.0,
    "PST": -8.0,
    "PDT": -7.0,
    "MST": -7.0,
    "MDT": -6.0,
    "CDT": -5.0,
    "EST": -5.0,
    "EDT": -4.0,
    "CET": 1.0,
    "CEST": 2.0,
}

_LOCAL_TS_RE = re.compile(
    r"^(?P<ymd>\d{4}-\d{2}-\d{2})[ T](?P<hm>\d{2}:\d{2}(?::\d{2})?)(?:\s+(?P<tz>[A-Za-z0-9+:-]+))?$"
)


def parse_reset_datetime(reset_raw: str) -> datetime.datetime | None:
    """Parse ISO-8601 or localized `YYYY-MM-DD HH:MM TZ` reset timestamps into aware datetime."""
    clean = (reset_raw or "").strip()
    if not clean or clean.lower() in ("--", "n/a", "none", "unknown"):
        return None
    if "T" in clean and (clean.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", clean)):
        try:
            iso_norm = clean[:-1] + "+00:00" if clean.endswith("Z") else clean
            return datetime.datetime.fromisoformat(iso_norm)
        except ValueError:
            pass
    m = _LOCAL_TS_RE.match(clean)
    if not m:
        return None
    ymd = m.group("ymd")
    hm = m.group("hm")
    tz_tok = (m.group("tz") or "").strip().upper()
    fmt = "%Y-%m-%d %H:%M:%S" if hm.count(":") == 2 else "%Y-%m-%d %H:%M"
    try:
        naive = datetime.datetime.strptime(f"{ymd} {hm}", fmt)
    except ValueError:
        return None

    local_now = datetime.datetime.now().astimezone()
    local_tz = local_now.tzinfo or datetime.UTC
    local_tzname = (local_now.tzname() or "").strip().upper()

    if not tz_tok:
        return naive.replace(tzinfo=local_tz)
    if tz_tok == local_tzname:
        return naive.replace(tzinfo=local_tz)
    if tz_tok in _TZ_OFFSETS_HOURS:
        return naive.replace(tzinfo=datetime.timezone(datetime.timedelta(hours=_TZ_OFFSETS_HOURS[tz_tok])))
    m_off = re.match(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$", tz_tok)
    if m_off:
        sign = 1 if m_off.group(1) == "+" else -1
        hours = int(m_off.group(2))
        mins = int(m_off.group(3) or "0")
        return naive.replace(tzinfo=datetime.timezone(datetime.timedelta(hours=sign * hours, minutes=sign * mins)))
    return naive.replace(tzinfo=local_tz)


def format_duration_short(seconds: float | None) -> str:
    """Format a positive duration in seconds as compact human text like `1h 15m` or `4d 7h`."""
    if seconds is None:
        return ""
    sec = round(seconds)
    if sec <= 0:
        return "0m"
    if sec < 60:
        return "<1m"
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    if days > 0:
        return f"{days}d {hours}h" if hours > 0 else f"{days}d"
    if hours > 0:
        return f"{hours}h {mins}m" if mins > 0 else f"{hours}h"
    return f"{mins}m"


def _same_reset_window(reset_a: str, reset_b: str) -> bool:
    a = (reset_a or "").strip()
    b = (reset_b or "").strip()
    if a == b:
        return True
    dt_a = parse_reset_datetime(a)
    dt_b = parse_reset_datetime(b)
    if dt_a is not None and dt_b is not None:
        return abs((dt_a.astimezone(datetime.UTC) - dt_b.astimezone(datetime.UTC)).total_seconds()) <= 180.0
    return False


def load_quota_history(
    history_path: Path | None = None,
    max_keep: int = 200,
) -> list[dict[str, Any]]:
    """Load persisted quota snapshots (oldest -> newest) from quota_history.jsonl."""
    path = history_path or get_quota_history_path()
    if not path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict) and isinstance(obj.get("ts"), (int, float)):
                    entries.append(obj)
            except ValueError:
                continue
    except OSError:
        return []
    entries.sort(key=lambda x: float(x.get("ts", 0.0)))
    return entries[-max_keep:]


def _extract_history_snapshot(quota: dict[str, Any], now_epoch: float) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ts": round(now_epoch, 2),
        "checked_at": str(quota.get("checked_at") or datetime.datetime.fromtimestamp(now_epoch).strftime("%Y-%m-%d %H:%M:%S")),
    }
    for fam in ("gemini", "claude_gpt"):
        fam_raw = quota.get(fam) if isinstance(quota.get(fam), dict) else {}
        fam_snap: dict[str, Any] = {}
        for win in ("weekly", "five_hour"):
            slot = fam_raw.get(win)
            if isinstance(slot, dict) and slot.get("remaining_pct") is not None:
                fam_snap[win] = {
                    "remaining_pct": slot["remaining_pct"],
                    "reset_at": str(slot.get("reset_at") or ""),
                }
            else:
                fam_snap[win] = None
        out[fam] = fam_snap
    return out


def _snapshot_values_equal(a: dict[str, Any], b: dict[str, Any]) -> bool:
    for fam in ("gemini", "claude_gpt"):
        fa = a.get(fam) if isinstance(a.get(fam), dict) else {}
        fb = b.get(fam) if isinstance(b.get(fam), dict) else {}
        for win in ("weekly", "five_hour"):
            sa = fa.get(win)
            sb = fb.get(win)
            if (sa is None) != (sb is None):
                return False
            if sa is not None and sb is not None:
                if sa.get("remaining_pct") != sb.get("remaining_pct"):
                    return False
                if not _same_reset_window(str(sa.get("reset_at") or ""), str(sb.get("reset_at") or "")):
                    return False
    return True


def append_quota_history(
    quota: dict[str, Any],
    history_path: Path | None = None,
    now_epoch: float | None = None,
    min_interval_sec: float = 60.0,
    max_keep: int = 200,
) -> list[dict[str, Any]]:
    """Persist a lightweight quota snapshot with deduplication/throttling and atomic rewrite."""
    path = history_path or get_quota_history_path()
    existing = load_quota_history(path, max_keep=max_keep)
    if not quota.get("ok"):
        return existing

    now = time.time() if now_epoch is None else float(now_epoch)
    entry = _extract_history_snapshot(quota, now)

    if existing:
        last = existing[-1]
        elapsed = now - float(last.get("ts", 0.0))
        if elapsed < min_interval_sec and (_snapshot_values_equal(last, entry) or elapsed < 10.0):
            return existing

    updated = [*existing, entry][-max_keep:]
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "\n".join(json.dumps(x, ensure_ascii=False) for x in updated) + "\n"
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
    return updated


def _compute_bucket_metrics(
    slot: dict[str, Any] | None,
    family: str,
    window: str,
    history: list[dict[str, Any]],
    now_dt: datetime.datetime,
    min_window_sec: float = 600.0,
    max_window_sec: float = 7200.0,
) -> dict[str, Any] | None:
    if not isinstance(slot, dict):
        return None
    enriched = dict(slot)
    cur_pct_raw = enriched.get("remaining_pct")
    if cur_pct_raw is None:
        return enriched
    cur_pct = float(cur_pct_raw)
    cur_reset_at = str(enriched.get("reset_at") or "").strip()
    now_utc = now_dt.astimezone(datetime.UTC)
    now_epoch = now_utc.timestamp()

    reset_dt = parse_reset_datetime(cur_reset_at)
    reset_in_sec: int | None = None
    reset_in_display = ""
    if reset_dt is not None:
        delta_sec = int((reset_dt.astimezone(datetime.UTC) - now_utc).total_seconds())
        if delta_sec <= 0:
            reset_in_sec = 0
            reset_in_display = "即将重置"
        else:
            reset_in_sec = delta_sec
            reset_in_display = format_duration_short(delta_sec)

    # Walk backward from newest history samples within [now - max_window_sec, now - 1s),
    # stopping immediately at any reset_at change or upward quota jump (window reset).
    rev_segment: list[tuple[float, float]] = [(now_epoch, cur_pct)]
    for item in reversed(history):
        h_ts = float(item.get("ts", 0.0))
        if h_ts >= now_epoch - 1.0:
            continue
        if (now_epoch - h_ts) > max_window_sec:
            break
        fam_data = item.get(family)
        if not isinstance(fam_data, dict):
            continue
        h_slot = fam_data.get(window)
        if not isinstance(h_slot, dict) or h_slot.get("remaining_pct") is None:
            continue
        h_reset = str(h_slot.get("reset_at") or "").strip()
        if not _same_reset_window(h_reset, cur_reset_at):
            break
        h_pct = float(h_slot["remaining_pct"])
        # Monotonic non-increasing guard: earlier sample must have >= remaining pct than later sample
        if h_pct < rev_segment[-1][1]:
            break
        rev_segment.append((h_ts, h_pct))

    segment = list(reversed(rev_segment))
    sample_count = len(segment)
    span_sec = segment[-1][0] - segment[0][0] if sample_count >= 2 else 0.0

    burn_rate: float | None = None
    eta_sec: int | None = None
    eta_display = ""
    will_cap = False

    if sample_count >= 2 and span_sec >= min_window_sec:
        drop = max(0.0, segment[0][1] - segment[-1][1])
        burn_rate = round(drop / (span_sec / 3600.0), 1)
        if burn_rate > 0.0:
            if cur_pct <= 0.0:
                eta_sec = 0
                eta_display = "已耗尽"
            else:
                eta_sec = round((cur_pct / burn_rate) * 3600.0)
                eta_display = format_duration_short(eta_sec)
            if reset_in_sec is not None and reset_in_sec > 0 and eta_sec < reset_in_sec:
                will_cap = True
    elif cur_pct <= 0.0:
        eta_sec = 0
        eta_display = "已耗尽"
        if reset_in_sec is not None and reset_in_sec > 0:
            will_cap = True

    enriched["reset_in_sec"] = reset_in_sec
    enriched["reset_in_display"] = reset_in_display
    enriched["burn_rate_pct_per_hour"] = burn_rate
    enriched["eta_to_zero_sec"] = eta_sec
    enriched["eta_to_zero_display"] = eta_display
    enriched["will_cap_before_reset"] = will_cap
    enriched["sample_count"] = sample_count
    return enriched


def _describe_burn_tail(slot: dict[str, Any] | None) -> str:
    if not isinstance(slot, dict):
        return ""
    pct_raw = slot.get("remaining_pct")
    if pct_raw is not None and float(pct_raw) <= 0.0:
        return "已耗尽，等待重置"
    rate = slot.get("burn_rate_pct_per_hour")
    sample_count = int(slot.get("sample_count") or 1)
    if rate is None:
        return f"采样积累中（已采集 {sample_count} 个点，持续使用后显示燃速）"
    if rate <= 0.0:
        return "近期无消耗"
    eta_disp = str(slot.get("eta_to_zero_display") or "")
    if slot.get("will_cap_before_reset"):
        return f"当前燃速 {rate:.1f}%/h，约 {eta_disp} 耗尽，预计重置前触顶"
    if eta_disp:
        return f"当前燃速 {rate:.1f}%/h，约 {eta_disp} 耗尽（预计重置前够用）"
    return f"当前燃速 {rate:.1f}%/h"


def _compute_family_bottleneck(family_data: dict[str, Any]) -> dict[str, Any]:
    fh = family_data.get("five_hour")
    wk = family_data.get("weekly")
    fh_pct = float(fh["remaining_pct"]) if isinstance(fh, dict) and fh.get("remaining_pct") is not None else None
    wk_pct = float(wk["remaining_pct"]) if isinstance(wk, dict) and wk.get("remaining_pct") is not None else None
    if fh_pct is None and wk_pct is None:
        return {
            "binding_window": "unknown",
            "severity": "ok",
            "summary": "暂无该模型家族额度数据",
        }

    fh_cap = bool(fh.get("will_cap_before_reset")) if isinstance(fh, dict) else False
    wk_cap = bool(wk.get("will_cap_before_reset")) if isinstance(wk, dict) else False

    if fh_pct is not None and wk_pct is None:
        binding = "five_hour"
    elif wk_pct is not None and fh_pct is None:
        binding = "weekly"
    else:
        assert fh_pct is not None and wk_pct is not None
        if fh_cap and not wk_cap:
            binding = "five_hour"
        elif wk_cap and not fh_cap:
            binding = "weekly"
        elif fh_cap and wk_cap:
            fh_eta = fh.get("eta_to_zero_sec") if isinstance(fh, dict) else None
            wk_eta = wk.get("eta_to_zero_sec") if isinstance(wk, dict) else None
            if fh_eta is not None and wk_eta is not None and wk_eta < fh_eta:
                binding = "weekly"
            else:
                binding = "five_hour"
        elif (fh_pct + 10.0 < wk_pct) or (fh_pct < 25.0 <= wk_pct):
            binding = "five_hour"
        elif (wk_pct + 10.0 < fh_pct) or (wk_pct < 25.0 <= fh_pct):
            binding = "weekly"
        elif fh_pct < wk_pct and fh_pct < 50.0:
            binding = "five_hour"
        elif wk_pct < fh_pct and wk_pct < 50.0:
            binding = "weekly"
        else:
            binding = "balanced"

    pcts = [p for p in (fh_pct, wk_pct) if p is not None]
    min_pct = min(pcts) if pcts else 100.0
    etas = [
        int(s["eta_to_zero_sec"])
        for s in (fh, wk)
        if isinstance(s, dict) and s.get("will_cap_before_reset") and s.get("eta_to_zero_sec") is not None
    ]
    min_cap_eta = min(etas) if etas else None
    any_cap = fh_cap or wk_cap

    if min_pct <= 15.0 or (any_cap and min_cap_eta is not None and min_cap_eta <= 3600):
        severity = "critical"
    elif (
        min_pct < 35.0
        or any_cap
        or (
            binding == "five_hour"
            and fh_pct is not None
            and wk_pct is not None
            and fh_pct <= 50.0
            and (wk_pct - fh_pct) >= 20.0
        )
    ):
        severity = "warn"
    else:
        severity = "ok"

    focus_slot = fh if binding == "five_hour" else (wk if binding == "weekly" else (fh or wk))
    burn_tail = _describe_burn_tail(focus_slot)

    if binding == "five_hour" and isinstance(fh, dict):
        reset_part = f"，距重置 {fh['reset_in_display']}" if fh.get("reset_in_display") else ""
        summary = f"5h 窗口为主瓶颈（剩余 {fh['remaining_pct']}%{reset_part}；{burn_tail}）"
    elif binding == "weekly" and isinstance(wk, dict):
        reset_part = f"，距重置 {wk['reset_in_display']}" if wk.get("reset_in_display") else ""
        summary = f"周额度为主瓶颈（剩余 {wk['remaining_pct']}%{reset_part}；{burn_tail}）"
    else:
        fh_s = f"{fh['remaining_pct']}%" if isinstance(fh, dict) else "--"
        wk_s = f"{wk['remaining_pct']}%" if isinstance(wk, dict) else "--"
        summary = f"5h 与周额度均衡（5h {fh_s} / 周 {wk_s}；{burn_tail}）"

    return {
        "binding_window": binding,
        "severity": severity,
        "summary": summary,
    }


def enrich_quota_analysis(
    quota: dict[str, Any],
    history: list[dict[str, Any]] | None = None,
    now_dt: datetime.datetime | None = None,
    min_window_sec: float = 600.0,
) -> dict[str, Any]:
    """Attach relative countdowns, monotonic burn-rate/ETA, and 5h-vs-weekly bottleneck analysis."""
    out = copy.deepcopy(quota)
    if not out.get("ok"):
        out.setdefault("overall_severity", "warn")
        out.setdefault("overall_bottleneck_summary", str(out.get("error") or ""))
        return out

    now = now_dt if now_dt is not None else datetime.datetime.now().astimezone()
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.datetime.now().astimezone().tzinfo or datetime.UTC)
    hist = history if history is not None else []

    sev_rank = {"ok": 0, "warn": 1, "critical": 2}
    worst_sev = "ok"
    worst_summary = ""

    for fam in ("gemini", "claude_gpt"):
        fam_raw = out.get(fam)
        if not isinstance(fam_raw, dict):
            fam_raw = {"label": "Gemini Models" if fam == "gemini" else "Claude and GPT models", "weekly": None, "five_hour": None}
            out[fam] = fam_raw
        fam_raw["weekly"] = _compute_bucket_metrics(
            fam_raw.get("weekly"), fam, "weekly", hist, now, min_window_sec=min_window_sec
        )
        fam_raw["five_hour"] = _compute_bucket_metrics(
            fam_raw.get("five_hour"), fam, "five_hour", hist, now, min_window_sec=min_window_sec
        )
        bn = _compute_family_bottleneck(fam_raw)
        fam_raw["bottleneck"] = bn
        if sev_rank.get(bn["severity"], 0) > sev_rank.get(worst_sev, 0):
            worst_sev = bn["severity"]
            short_name = "Gemini" if fam == "gemini" else "Claude/GPT"
            worst_summary = f"{short_name}：{bn['summary']}"
        elif not worst_summary and bn.get("binding_window") != "unknown":
            short_name = "Gemini" if fam == "gemini" else "Claude/GPT"
            worst_summary = f"{short_name}：{bn['summary']}"

    out["overall_severity"] = worst_sev
    out["overall_bottleneck_summary"] = worst_summary
    return out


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
        history_path: Path | None = None,
    ) -> None:
        self.ttl_sec = max(1.0, float(ttl_sec))
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.error_ttl_sec = max(0.0, float(error_ttl_sec))
        self._history_path = history_path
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

    def peek(self, max_stale_sec: float = 900.0) -> dict[str, Any] | None:
        """Return last cached quota snapshot without spawning `agy usage` (or None if cold/stale)."""
        now = time.monotonic()
        with self._cache_lock:
            if self._cached_payload is None:
                return None
            age = max(0.0, now - self._cached_mono)
            if age > max_stale_sec:
                return None
            payload = copy.deepcopy(self._cached_payload)
            payload["cached"] = True
            payload["cache_ttl_sec"] = self._cached_ttl
            payload["cache_age_sec"] = round(age, 1)
            return payload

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
            if fresh.get("ok"):
                now_dt = datetime.datetime.now().astimezone()
                now_epoch = now_dt.timestamp()
                hist = append_quota_history(fresh, history_path=self._history_path, now_epoch=now_epoch)
                fresh = enrich_quota_analysis(fresh, history=hist, now_dt=now_dt)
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
    reset_in = str(slot.get("reset_in_display") or "").strip()
    meta_parts: list[str] = []
    if reset_in:
        meta_parts.append("即将重置" if reset_in == "即将重置" else f"{reset_in}后重置")
    if reset:
        meta_parts.append(reset)
    rate = slot.get("burn_rate_pct_per_hour")
    if isinstance(rate, (int, float)) and rate > 0:
        eta_disp = str(slot.get("eta_to_zero_display") or "")
        if slot.get("will_cap_before_reset"):
            meta_parts.append(f"燃速 {rate:.1f}%/h 约{eta_disp}耗尽 预警触顶")
        elif eta_disp:
            meta_parts.append(f"燃速 {rate:.1f}%/h 约{eta_disp}耗尽")
    if meta_parts:
        return f"• {label}：{pct_str}（{' · '.join(meta_parts)}）"
    return f"• {label}：{pct_str}"


def _bottleneck_label(bn: dict[str, Any] | None) -> str:
    if not isinstance(bn, dict):
        return ""
    bw = bn.get("binding_window")
    if bw == "five_hour":
        return "（瓶颈：5h 窗口）"
    if bw == "weekly":
        return "（瓶颈：周额度）"
    if bw == "balanced":
        return "（双窗均衡）"
    return ""


def format_quota_for_feishu(quota: dict[str, Any], machine_name: str = "") -> str:
    """Render quota status as clean plain text for Feishu (zero raw Markdown syntax)."""
    prefix = f"{machine_name} " if machine_name else ""
    if not quota.get("ok"):
        err = str(quota.get("error") or "未知错误").strip()
        return f"【{prefix}Antigravity 实时额度】\n查询失败：{err}"

    # Ensure bottleneck & countdown metadata exist even when caller passed raw parsed dict
    data = quota
    if not isinstance((quota.get("gemini") or {}).get("bottleneck"), dict) and not isinstance(
        (quota.get("claude_gpt") or {}).get("bottleneck"), dict
    ):
        data = enrich_quota_analysis(quota)

    lines = [f"【{prefix}Antigravity 实时额度（0 Token）】"]
    gemini = data.get("gemini") or {}
    claude_gpt = data.get("claude_gpt") or {}

    if gemini.get("weekly") or gemini.get("five_hour"):
        lines.append(f"Gemini 模型{_bottleneck_label(gemini.get('bottleneck'))}：")
        lines.append(_format_window_line("5小时剩余", gemini.get("five_hour")))
        lines.append(_format_window_line("周额度剩余", gemini.get("weekly")))
        g_bn = gemini.get("bottleneck") or {}
        if g_bn.get("severity") in ("warn", "critical") and g_bn.get("summary"):
            lines.append(f"  提示：{g_bn['summary']}")

    if claude_gpt.get("weekly") or claude_gpt.get("five_hour"):
        lines.append(f"Claude / GPT 模型{_bottleneck_label(claude_gpt.get('bottleneck'))}：")
        lines.append(_format_window_line("5小时剩余", claude_gpt.get("five_hour")))
        lines.append(_format_window_line("周额度剩余", claude_gpt.get("weekly")))
        c_bn = claude_gpt.get("bottleneck") or {}
        if c_bn.get("severity") in ("warn", "critical") and c_bn.get("summary"):
            lines.append(f"  提示：{c_bn['summary']}")

    extra_items = [
        it
        for it in (data.get("items") or [])
        if it.get("family") == "other" or it.get("window") not in ("weekly", "five_hour")
    ]
    for it in extra_items:
        lines.append(
            _format_window_line(f"{it.get('group', '其他')} {it.get('window_label', '')}".strip(), it)
        )

    checked_at = str(data.get("checked_at") or "").strip()
    cache_tag = "（缓存命中）" if data.get("cached") else ""
    if checked_at:
        lines.append(f"更新时间：{checked_at}{cache_tag}")

    return "\n".join(lines)
