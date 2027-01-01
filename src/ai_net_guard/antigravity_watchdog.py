"""Antigravity language_server.log watchdog for high-threshold silent self-healing."""

from __future__ import annotations

import datetime
import os
import re
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any

STREAM_ERROR_DETAIL_RE = re.compile(
    r"(?:"
    r"unexpected\s+EOF"
    r"|tls:\s*bad\s+record\s+MAC"
    r"|bad\s+record\s+MAC"
    r"|stream\s+reading\s+error:.*?(?:EOF|wsarecv:|wsasend:|forcibly\s+closed|TLS|reset|pipe|timeout|deadline)"
    r"|streamGenerateContent[^\"]*\":\s*(?:EOF|read:|write:|net/http:\s*TLS\s+handshake\s+timeout)"
    r"|broken\s+pipe"
    r"|connection\s+reset\s+by\s+peer"
    r"|forcibly\s+closed\s+by\s+the\s+remote\s+host"
    r"|wsarecv:"
    r"|wsasend:"
    r"|TLS\s+handshake\s+timeout"
    r"|context\s+deadline\s+exceeded"
    r"|i/o\s+timeout"
    r"|http2:\s*client\s+connection"
    r")",
    re.IGNORECASE,
)
RETRY_EOF_RE = re.compile(
    r"[\w_]+\.go:\d+\]\s*Run:\s*attempt\s+(\d+)\s+failed\s*\((.+?)\)(?:,\s*retrying|\s*$)",
    re.IGNORECASE,
)
TERMINAL_EOF_RE = re.compile(
    r"errorreport\.go:\d+\]\s*agent\s+executor\s+error:.*?(?:stream\s+reading\s+error|unexpected\s+EOF|bad\s+record\s+MAC|broken\s+pipe|connection\s+reset\s+by\s+peer|wsarecv:|wsasend:|forcibly\s+closed\s+by\s+the\s+remote\s+host|TLS\s+handshake\s+timeout)",
    re.IGNORECASE,
)
OAUTH_EOF_RE = re.compile(
    r"oauth2\.googleapis\.com/token[^\"]*\":\s*(?:EOF|connection\s+reset|timeout|net/http:\s*TLS\s+handshake\s+timeout|wsarecv:|wsasend:)",
    re.IGNORECASE,
)
RESUMING_RE = re.compile(
    r"Resuming\s+(\d+)\s+conversation\(s\)\s+interrupted\s+by\s+server\s+restart",
    re.IGNORECASE,
)
CN_LOCATION_RE = re.compile(
    r"(?:Detected location:\s*CN|User location is not supported for the API use|UNSUPPORTED_LOCATION)",
    re.IGNORECASE,
)
STREAM_IDLE_TIMEOUT_RE = re.compile(
    r"stream\s+idle\s+timeout(?:\s*\([^)]*\))?",
    re.IGNORECASE,
)
REMOTE_PLUGIN_WATCH_RE = re.compile(
    r"remote_plugin_watch\.go|Remote\s+plugin\s+watch:",
    re.IGNORECASE,
)
GLOG_TS_RE = re.compile(r"\b[IWEF](\d{2})(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\b")
GO_STD_TS_RE = re.compile(r"\b(\d{4})/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\b")


def _parse_log_line_ts(line: str, ref_dt: datetime.datetime) -> datetime.datetime | None:
    """Parse Go standard or glog-style timestamp from a log line."""
    m_std = GO_STD_TS_RE.search(line)
    if m_std:
        try:
            return datetime.datetime(
                int(m_std.group(1)),
                int(m_std.group(2)),
                int(m_std.group(3)),
                int(m_std.group(4)),
                int(m_std.group(5)),
                int(m_std.group(6)),
            )
        except ValueError:
            return None

    m_glog = GLOG_TS_RE.search(line)
    if m_glog:
        month, day, hour, minute, second = (int(m_glog.group(i)) for i in range(1, 6))
        try:
            dt = datetime.datetime(ref_dt.year, month, day, hour, minute, second)
        except ValueError:
            return None
        if (dt - ref_dt).days > 2:
            try:
                dt = dt.replace(year=ref_dt.year - 1)
            except ValueError:
                return None
        elif (ref_dt - dt).days > 300:
            try:
                dt = dt.replace(year=ref_dt.year + 1)
            except ValueError:
                return None
        return dt

    return None


def _classify_stream_error(detail: str) -> str:
    low = detail.lower()
    if "bad record mac" in low:
        return "tls_bad_record_mac"
    if "unexpected eof" in low:
        return "unexpected_eof"
    if "streamgeneratecontent" in low and ": eof" in low:
        return "post_eof"
    if "connection reset" in low or "broken pipe" in low or "forcibly closed" in low:
        return "connection_reset_or_pipe"
    if "timeout" in low or "deadline exceeded" in low:
        return "timeout"
    if "wsarecv:" in low or "wsasend:" in low:
        return "connection_reset_or_pipe"
    return "other"


def default_antigravity_log_path() -> Path:
    """Return the default Antigravity language server log path for the current OS."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "Antigravity" / "logs" / "language_server.log"
    return Path.home() / "Library" / "Logs" / "Antigravity" / "language_server.log"


class AntigravityWatchdog:
    """Incrementally tails Antigravity logs to detect stalled EOF retry loops."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        enabled: bool = True,
        eof_threshold: int = 4,
        window_sec: int = 420,
        cooldown_sec: int = 300,
        silent_heal: bool = True,
        seek_to_end: bool = True,
        cn_threshold: int = 2,
        cn_heal_enabled: bool = True,
    ) -> None:
        self.log_path = Path(log_path).expanduser() if log_path else default_antigravity_log_path()
        self.enabled = bool(enabled)
        self.eof_threshold = max(1, int(eof_threshold))
        self.window_sec = max(30, int(window_sec))
        self.cooldown_sec = max(10, int(cooldown_sec))
        self.silent_heal = bool(silent_heal)
        self.cn_threshold = max(1, int(cn_threshold))
        self.cn_heal_enabled = bool(cn_heal_enabled)

        self._offset: int = 0
        self._inode: int | None = None
        self._diag_baseline_offset: int = 0
        self._diag_baseline_inode: int | None = None
        self._eof_events: deque[tuple[float, str]] = deque()
        self._cn_events: deque[tuple[float, str]] = deque()
        self._last_heal_mono: float | None = None
        self._suppress_until_mono: float = 0.0

        self.last_eof_time: str = ""
        self.last_eof_detail: str = ""
        self.last_cn_time: str = ""
        self.last_cn_detail: str = ""
        self.last_heal_time: str = ""
        self.last_heal_result: str = ""
        self.total_heals: int = 0

        self._init_cursor(seek_to_end=seek_to_end)

    def _init_cursor(self, seek_to_end: bool) -> None:
        try:
            st = self.log_path.stat()
        except OSError:
            return
        self._inode = st.st_ino
        self._offset = st.st_size if seek_to_end else 0

    def update_settings(
        self,
        enabled: bool | None = None,
        eof_threshold: int | None = None,
        window_sec: int | None = None,
        cooldown_sec: int | None = None,
        silent_heal: bool | None = None,
        log_path: str | Path | None = None,
        cn_threshold: int | None = None,
        cn_heal_enabled: bool | None = None,
    ) -> None:
        """Update watchdog thresholds and paths dynamically."""
        if enabled is not None:
            self.enabled = bool(enabled)
        if eof_threshold is not None:
            self.eof_threshold = max(1, int(eof_threshold))
        if window_sec is not None:
            self.window_sec = max(30, int(window_sec))
        if cooldown_sec is not None:
            self.cooldown_sec = max(10, int(cooldown_sec))
        if silent_heal is not None:
            self.silent_heal = bool(silent_heal)
        if cn_threshold is not None:
            self.cn_threshold = max(1, int(cn_threshold))
        if cn_heal_enabled is not None:
            self.cn_heal_enabled = bool(cn_heal_enabled)
        if log_path:
            new_path = Path(log_path).expanduser()
            if new_path != self.log_path:
                self.log_path = new_path
                self._offset = 0
                self._inode = None
                self._diag_baseline_offset = 0
                self._diag_baseline_inode = None
                self._init_cursor(seek_to_end=True)

    def _prune_window(self, now: float) -> None:
        cutoff = now - self.window_sec
        while self._eof_events and self._eof_events[0][0] < cutoff:
            self._eof_events.popleft()
        while self._cn_events and self._cn_events[0][0] < cutoff:
            self._cn_events.popleft()

    def _read_new_lines(self) -> list[str]:
        try:
            st = self.log_path.stat()
        except OSError:
            return []

        if self._inode is None or st.st_ino != self._inode or st.st_size < self._offset:
            self._inode = st.st_ino
            self._offset = 0

        if st.st_size == self._offset:
            return []

        try:
            with self.log_path.open("rb") as fh:
                fh.seek(self._offset)
                chunk = fh.read()
                self._offset = fh.tell()
        except OSError:
            return []

        if not chunk:
            return []
        return chunk.decode("utf-8", errors="replace").splitlines()

    def poll(self, now_mono: float | None = None) -> dict[str, Any]:
        """Incrementally inspect new log lines and report if silent auto-heal should fire."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        lines = self._read_new_lines()
        self._prune_window(now)

        if not self.enabled:
            return {
                "new_eofs": 0,
                "saw_terminal_error": False,
                "recent_eof_count": len(self._eof_events),
                "new_cn_hits": 0,
                "recent_cn_count": len(self._cn_events),
                "in_cooldown": False,
                "should_heal": False,
                "heal_trigger": "",
                "reason": "",
                "status": self.status_dict(now_mono=now),
            }

        new_eofs = 0
        new_cn_hits = 0
        saw_terminal_error = False
        in_flush_grace = now < self._suppress_until_mono
        now_wall = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for line in lines:
            if not in_flush_grace:
                if TERMINAL_EOF_RE.search(line):
                    saw_terminal_error = True
                    new_eofs += 1
                    kind = _classify_stream_error(line)
                    detail = f"agent executor error: {kind}"
                    self._eof_events.append((now, detail))
                    self.last_eof_time = now_wall
                    self.last_eof_detail = detail
                else:
                    m = RETRY_EOF_RE.search(line)
                    if m:
                        err_body = m.group(2)
                        if STREAM_ERROR_DETAIL_RE.search(err_body):
                            new_eofs += 1
                            detail = f"Run attempt {m.group(1)} failed ({err_body[:120]})"
                            self._eof_events.append((now, detail))
                            self.last_eof_time = now_wall
                            self.last_eof_detail = detail

            m_cn = CN_LOCATION_RE.search(line)
            if m_cn:
                new_cn_hits += 1
                cn_detail = f"Geo-blocked: {m_cn.group(0)}"
                self._cn_events.append((now, cn_detail))
                self.last_cn_time = now_wall
                self.last_cn_detail = cn_detail

        self._prune_window(now)
        recent_count = len(self._eof_events)
        recent_cn_count = len(self._cn_events)
        in_cooldown = (
            self._last_heal_mono is not None and (now - self._last_heal_mono) < self.cooldown_sec
        )
        threshold_hit = recent_count >= self.eof_threshold
        cn_threshold_hit = self.cn_heal_enabled and recent_cn_count >= self.cn_threshold
        should_heal = (not in_cooldown) and (threshold_hit or saw_terminal_error or cn_threshold_hit)

        reason = ""
        heal_trigger = ""
        if should_heal:
            if cn_threshold_hit:
                heal_trigger = "geo_cn"
                reason = "Antigravity 出口 IP 被 Google 判定为 CN（User location is not supported）"
            elif saw_terminal_error and not threshold_hit:
                heal_trigger = "terminal_eof"
                reason = "Antigravity 出现终态流式传输错误（EOF / TLS MAC / 断连）"
            else:
                heal_trigger = "eof_threshold"
                mins = max(1, round(self.window_sec / 60))
                reason = f"Antigravity {mins} 分钟内连续出现 {recent_count} 次流式断流/传输错误"

        return {
            "new_eofs": new_eofs,
            "saw_terminal_error": saw_terminal_error,
            "recent_eof_count": recent_count,
            "new_cn_hits": new_cn_hits,
            "recent_cn_count": recent_cn_count,
            "in_cooldown": in_cooldown,
            "should_heal": should_heal,
            "heal_trigger": heal_trigger,
            "reason": reason,
            "status": self.status_dict(now_mono=now),
        }

    def reset_diag_baseline(self) -> None:
        """Advance diagnostic read baseline to current EOF so resolved errors stop alarming."""
        try:
            st = self.log_path.stat()
        except OSError:
            self._diag_baseline_offset = 0
            self._diag_baseline_inode = None
            return
        self._diag_baseline_inode = st.st_ino
        self._diag_baseline_offset = st.st_size

    def suppress_after_flush(self, grace_sec: float = 20.0, now_mono: float | None = None) -> None:
        """Ignore EOF bursts caused directly by closing Clash connections during a flush/switch."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        self._suppress_until_mono = max(self._suppress_until_mono, now + max(1.0, float(grace_sec)))
        self._eof_events.clear()
        self.reset_diag_baseline()

    def mark_healed(
        self,
        ok: bool,
        message: str,
        selected_node: str | None = None,
        now_mono: float | None = None,
    ) -> None:
        """Record a heal attempt, enter cooldown, and clear the current EOF and CN windows."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        self._last_heal_mono = now
        self._suppress_until_mono = max(self._suppress_until_mono, now + 20.0)
        self.last_heal_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        suffix = f" -> {selected_node}" if selected_node and selected_node not in message else ""
        prefix = "成功" if ok else "未完成"
        self.last_heal_result = f"{prefix}: {message}{suffix}"
        if ok:
            self.total_heals += 1
            self.reset_diag_baseline()
        self._eof_events.clear()
        self._cn_events.clear()

    def status_dict(self, now_mono: float | None = None) -> dict[str, Any]:
        """Return a JSON-serializable watchdog status snapshot."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        self._prune_window(now)
        recent_count = len(self._eof_events)
        recent_cn_count = len(self._cn_events)
        cooldown_remaining = 0
        if self._last_heal_mono is not None:
            cooldown_remaining = max(0, round(self.cooldown_sec - (now - self._last_heal_mono)))

        if not self.enabled:
            status = "disabled"
        elif recent_cn_count >= self.cn_threshold:
            status = "geo_blocked"
        elif recent_count >= self.eof_threshold:
            status = "stalled"
        elif recent_count > 0 or recent_cn_count > 0:
            status = "watching"
        else:
            status = "healthy"

        return {
            "enabled": self.enabled,
            "log_path": str(self.log_path),
            "log_exists": self.log_path.exists(),
            "status": status,
            "recent_eof_count": recent_count,
            "threshold": self.eof_threshold,
            "recent_cn_count": recent_cn_count,
            "cn_threshold": self.cn_threshold,
            "cn_heal_enabled": self.cn_heal_enabled,
            "window_sec": self.window_sec,
            "cooldown_sec": self.cooldown_sec,
            "cooldown_remaining_sec": cooldown_remaining,
            "in_flush_grace": now < self._suppress_until_mono,
            "silent_heal": self.silent_heal,
            "last_eof_time": self.last_eof_time,
            "last_eof_detail": self.last_eof_detail,
            "last_cn_time": self.last_cn_time,
            "last_cn_detail": self.last_cn_detail,
            "last_heal_time": self.last_heal_time,
            "last_heal_result": self.last_heal_result,
            "total_heals": self.total_heals,
        }

    def inspect_recent_log(
        self,
        max_lines: int = 500,
        max_age_sec: int | None = None,
        now_mono: float | None = None,
    ) -> dict[str, Any]:
        """Read-only tail inspection of language_server.log without mutating poll offset."""
        breakdown: dict[str, int] = {
            "tls_bad_record_mac": 0,
            "unexpected_eof": 0,
            "post_eof": 0,
            "connection_reset_or_pipe": 0,
            "timeout": 0,
            "stream_idle_timeout": 0,
            "other": 0,
        }
        empty_result: dict[str, Any] = {
            "log_exists": self.log_path.exists(),
            "stream_retry_count": 0,
            "terminal_error_count": 0,
            "oauth_error_count": 0,
            "cn_hit_count": 0,
            "stream_idle_timeout_count": 0,
            "resumed_conversations_events": 0,
            "error_breakdown": breakdown,
            "recent_samples": [],
            "last_stream_error_line": "",
        }
        if not self.log_path.is_file():
            return empty_result

        try:
            st = self.log_path.stat()
            if self._diag_baseline_inode is not None and (
                st.st_ino != self._diag_baseline_inode or st.st_size < self._diag_baseline_offset
            ):
                self._diag_baseline_inode = st.st_ino
                self._diag_baseline_offset = 0

            now_m = time.monotonic() if now_mono is None else float(now_mono)
            if now_m < self._suppress_until_mono:
                self._diag_baseline_inode = st.st_ino
                self._diag_baseline_offset = st.st_size
                empty_result["log_exists"] = True
                return empty_result

            if max_age_sec is not None and max_age_sec > 0 and (time.time() - st.st_mtime) > max_age_sec:
                empty_result["log_exists"] = True
                return empty_result

            size = st.st_size
            tail_start = max(0, size - 512 * 1024)
            if self._diag_baseline_inode == st.st_ino and self._diag_baseline_offset > 0:
                start_pos = max(tail_start, self._diag_baseline_offset)
            else:
                start_pos = tail_start

            if start_pos >= size:
                empty_result["log_exists"] = True
                return empty_result

            with self.log_path.open("rb") as fh:
                if start_pos > 0:
                    fh.seek(start_pos)
                raw = fh.read()
        except OSError:
            return empty_result

        lines = raw.decode("utf-8", errors="replace").splitlines()
        if max_lines > 0 and len(lines) > max_lines:
            lines = lines[-max_lines:]

        parsed_ts: list[datetime.datetime | None] | None = None
        latest_ts: datetime.datetime | None = None
        if max_age_sec is not None and max_age_sec > 0:
            ref_dt = datetime.datetime.now()
            parsed_ts = [_parse_log_line_ts(ln, ref_dt) for ln in lines]
            latest_ts = max((ts for ts in parsed_ts if ts is not None), default=None)

        stream_retry_count = 0
        terminal_error_count = 0
        oauth_error_count = 0
        cn_hit_count = 0
        stream_idle_timeout_count = 0
        resumed_events = 0
        samples: list[str] = []
        last_stream_error_line = ""

        for idx, line in enumerate(lines):
            if (
                max_age_sec is not None
                and max_age_sec > 0
                and latest_ts is not None
                and parsed_ts is not None
            ):
                ts = parsed_ts[idx]
                if ts is not None and (latest_ts - ts).total_seconds() > max_age_sec:
                    continue

            if REMOTE_PLUGIN_WATCH_RE.search(line):
                continue

            matched_stream = False
            matched_idle_timeout = bool(STREAM_IDLE_TIMEOUT_RE.search(line))
            if matched_idle_timeout:
                stream_idle_timeout_count += 1
                breakdown["stream_idle_timeout"] = breakdown.get("stream_idle_timeout", 0) + 1

            if TERMINAL_EOF_RE.search(line):
                terminal_error_count += 1
                kind = _classify_stream_error(line)
                breakdown[kind] = breakdown.get(kind, 0) + 1
                matched_stream = True
            else:
                m_retry = RETRY_EOF_RE.search(line)
                if m_retry and STREAM_ERROR_DETAIL_RE.search(m_retry.group(2)):
                    stream_retry_count += 1
                    kind = _classify_stream_error(m_retry.group(2))
                    breakdown[kind] = breakdown.get(kind, 0) + 1
                    matched_stream = True

            if matched_stream or matched_idle_timeout:
                trimmed = line[:220]
                last_stream_error_line = trimmed
                samples.append(trimmed)
                continue

            if OAUTH_EOF_RE.search(line):
                oauth_error_count += 1
                samples.append(line[:220])
            elif CN_LOCATION_RE.search(line):
                cn_hit_count += 1
                samples.append(line[:220])
            elif RESUMING_RE.search(line):
                resumed_events += 1
                samples.append(line[:220])

        return {
            "log_exists": True,
            "stream_retry_count": stream_retry_count,
            "terminal_error_count": terminal_error_count,
            "oauth_error_count": oauth_error_count,
            "cn_hit_count": cn_hit_count,
            "stream_idle_timeout_count": stream_idle_timeout_count,
            "resumed_conversations_events": resumed_events,
            "error_breakdown": breakdown,
            "recent_samples": samples[-8:],
            "last_stream_error_line": last_stream_error_line,
        }
