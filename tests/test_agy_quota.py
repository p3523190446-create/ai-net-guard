"""Tests for 0-token Antigravity (`agy usage`) quota inspection, caching, API, and Feishu commands."""

from __future__ import annotations

import asyncio
import os
import re
import stat
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from ai_net_guard.agy_quota import (
    AgyQuotaCache,
    append_quota_history,
    enrich_quota_analysis,
    fetch_agy_quota,
    format_quota_for_feishu,
    format_reset_display,
    load_quota_history,
    parse_agy_usage_output,
    strip_terminal_control,
)
from ai_net_guard.config import AppConfig
from ai_net_guard.feishu_bot import handle_feishu_command
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.outing import OutingManager
from ai_net_guard.server import create_app

REAL_PTY_SAMPLE = (
    "\x1b]0;agy usage\x07"
    "\r⠋ Fetching usage...\r⠙ Fetching usage...\r⠹ Fetching usage..."
    "\r\x1b[KQuota:\r\n"
    "\x1b[32mGemini Models\x1b[0m          Weekly Limit Remaining     \x1b[33m19%\x1b[0m  2026-12-20 06:39 CST\r\n"
    "Gemini Models          Five Hour Limit Remaining  84%  2026-12-20 07:47 CST\r\n"
    "Claude and GPT models  Weekly Limit Remaining     59%  2026-12-25 00:05 CST\r\n"
    "Claude and GPT models  Five Hour Limit Remaining  35%  2026-12-20 03:45 CST\r\n"
)

REAL_TSV_SAMPLE = (
    "Gemini Models\tWeekly Limit Remaining\t16%\t2026-12-19T22:39:40Z\n"
    "Gemini Models\tFive Hour Limit Remaining\t74%\t2026-12-19T23:47:35Z\n"
    "Claude and GPT models\tWeekly Limit Remaining\t59%\t2026-12-24T16:05:14Z\n"
    "Claude and GPT models\tFive Hour Limit Remaining\t100%\n"
)


@pytest.fixture(autouse=True)
def _isolate_agy_quota_dirs(tmp_path: Path, monkeypatch) -> None:
    """Guarantee no test in this module can ever read/write live user config or state files."""
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "isolated_cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "isolated_state"))


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_strip_terminal_control_handles_spinner_csi_and_osc() -> None:
    raw = (
        "\x1b]0;title\x07"
        "\r⠋ Fetching usage...\r⠙ Fetching usage...\r\x1b[KQuota:\r\n"
        "\r⠹ Fetching usage...\r\x1b[1G\x1b[2K\r\n"
        "\x1b[1;36mGemini Models\x1b[0m\tWeekly Limit Remaining\t42%\t2026-12-20 06:39 CST\r\n"
        "⠋ Fetching usage...\r\n"
    )
    lines = strip_terminal_control(raw)
    assert lines == [
        "Quota:",
        "Gemini Models\tWeekly Limit Remaining\t42%\t2026-12-20 06:39 CST",
    ]


def test_parse_agy_usage_real_pty_ansi_spinner_output() -> None:
    parsed = parse_agy_usage_output(REAL_PTY_SAMPLE)
    assert parsed["ok"] is True
    assert parsed["min_remaining_pct"] == 19
    assert len(parsed["items"]) == 4

    assert parsed["gemini"]["weekly"] == {
        "remaining_pct": 19,
        "reset_at": "2026-12-20 06:39 CST",
        "reset_display": "2026-12-20 06:39 CST",
    }
    assert parsed["gemini"]["five_hour"]["remaining_pct"] == 84
    assert parsed["claude_gpt"]["weekly"]["remaining_pct"] == 59
    assert parsed["claude_gpt"]["five_hour"] == {
        "remaining_pct": 35,
        "reset_at": "2026-12-20 03:45 CST",
        "reset_display": "2026-12-20 03:45 CST",
    }


def test_parse_agy_usage_piped_tsv_iso_and_100pct_without_reset() -> None:
    parsed = parse_agy_usage_output(REAL_TSV_SAMPLE)
    assert parsed["ok"] is True
    assert parsed["min_remaining_pct"] == 16
    assert parsed["gemini"]["weekly"]["remaining_pct"] == 16
    assert parsed["gemini"]["weekly"]["reset_at"] == "2026-12-19T22:39:40Z"
    assert "2026-12-" in parsed["gemini"]["weekly"]["reset_display"]
    assert parsed["claude_gpt"]["five_hour"] == {
        "remaining_pct": 100,
        "reset_at": "",
        "reset_display": "",
    }


def test_parse_agy_usage_partial_decimal_and_bounds() -> None:
    sample = (
        "Gemini Models  Weekly Limit Remaining  0%  2026-12-21 00:00 UTC\n"
        "Claude and GPT models  5-Hour Limit Remaining  12.5%  N/A\n"
        "Broken Row  Weekly Limit Remaining  150%  invalid\n"
    )
    parsed = parse_agy_usage_output(sample)
    assert parsed["ok"] is True
    assert parsed["gemini"]["weekly"]["remaining_pct"] == 0
    assert parsed["gemini"]["five_hour"] is None
    assert parsed["claude_gpt"]["five_hour"]["remaining_pct"] == 12.5
    assert parsed["claude_gpt"]["five_hour"]["reset_display"] == ""
    assert parsed["min_remaining_pct"] == 0
    assert len(parsed["items"]) == 2


def test_parse_agy_usage_empty_and_unparseable() -> None:
    assert parse_agy_usage_output("")["ok"] is False
    assert parse_agy_usage_output("\r⠋ Fetching usage...\r\x1b[K")["ok"] is False
    bad = parse_agy_usage_output("Error: not signed in. Please run agy login.")
    assert bad["ok"] is False
    assert bad["items"] == []
    assert bad["min_remaining_pct"] is None


def test_format_reset_display_variants() -> None:
    assert format_reset_display("") == ""
    assert format_reset_display("--") == ""
    assert format_reset_display("N/A") == ""
    assert format_reset_display("2026-12-20 06:39 CST") == "2026-12-20 06:39 CST"
    iso_out = format_reset_display("2026-12-19T22:39:40Z")
    assert re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?: [A-Za-z0-9+-]+)?$", iso_out)
    assert not iso_out.endswith("Z")


def test_fetch_agy_quota_missing_binary(monkeypatch) -> None:
    monkeypatch.setattr("ai_net_guard.agy_quota.resolve_agy_bin", lambda _: None)
    res = fetch_agy_quota()
    assert res["ok"] is False
    assert res["status"] == "missing_bin"
    assert "agy" in res["error"]
    assert res["gemini"]["weekly"] is None
    assert res["claude_gpt"]["five_hour"] is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX executable shell script test")
def test_fetch_agy_quota_subprocess_success_with_ansi(tmp_path: Path) -> None:
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy",
        (
            f"#!{sys.executable}\n"
            "import sys\n"
            "assert sys.argv[1:] == ['usage']\n"
            f"sys.stdout.write({REAL_PTY_SAMPLE!r})\n"
        ),
    )
    res = fetch_agy_quota(agy_bin=str(fake_agy), timeout_sec=5.0)
    assert res["ok"] is True
    assert res["status"] == "ok"
    assert res["cached"] is False
    assert res["gemini"]["weekly"]["remaining_pct"] == 19
    assert res["claude_gpt"]["five_hour"]["remaining_pct"] == 35
    assert res["duration_ms"] >= 0


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX executable shell script test")
def test_fetch_agy_quota_cli_nonzero_and_parse_error(tmp_path: Path) -> None:
    fail_agy = _write_exec_script(
        tmp_path / "fail_agy",
        (
            f"#!{sys.executable}\n"
            "import sys\n"
            "sys.stderr.write('\\x1b[31mAuthentication expired\\x1b[0m\\n')\n"
            "sys.exit(2)\n"
        ),
    )
    r1 = fetch_agy_quota(agy_bin=str(fail_agy), timeout_sec=5.0)
    assert r1["ok"] is False
    assert r1["status"] == "command_error"
    assert "退出码 2" in r1["error"]
    assert "Authentication expired" in r1["error"]
    assert "\x1b[" not in r1["error"]

    garbled_agy = _write_exec_script(
        tmp_path / "garbled_agy",
        f"#!{sys.executable}\nprint('unexpected banner without percentages')\n",
    )
    r2 = fetch_agy_quota(agy_bin=str(garbled_agy), timeout_sec=5.0)
    assert r2["ok"] is False
    assert r2["status"] == "parse_error"
    assert r2["raw_lines"] == ["unexpected banner without percentages"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group test")
def test_fetch_agy_quota_timeout_cleans_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "pids.txt"
    hang_agy = _write_exec_script(
        tmp_path / "hang_agy",
        (
            f"#!{sys.executable}\n"
            "import os, signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "time.sleep(60)\n"
        ),
    )
    res = fetch_agy_quota(agy_bin=str(hang_agy), timeout_sec=1.0, termination_grace_sec=0.2)
    assert res["ok"] is False
    assert res["status"] == "timeout"
    assert pid_file.is_file()
    parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]
    time.sleep(0.15)
    assert not _pid_alive(parent_pid)
    assert not _pid_alive(child_pid)


def test_quota_cache_ttl_hit_refresh_and_bin_invalidation(tmp_path: Path, monkeypatch) -> None:
    calls = 0

    def fake_fetch(agy_bin: str = "", timeout_sec: float = 12.0) -> dict:
        nonlocal calls
        calls += 1
        return {
            "ok": True,
            "status": "ok",
            "error": "",
            "checked_at": "2026-12-20 04:00:00",
            "duration_ms": 10,
            "gemini": {"label": "Gemini Models", "weekly": {"remaining_pct": 80 - calls, "reset_at": "", "reset_display": ""}, "five_hour": None},
            "claude_gpt": {"label": "Claude and GPT models", "weekly": None, "five_hour": None},
            "items": [{"family": "gemini", "remaining_pct": 80 - calls}],
            "min_remaining_pct": 80 - calls,
            "raw_lines": [],
        }

    monkeypatch.setattr("ai_net_guard.agy_quota.fetch_agy_quota", fake_fetch)
    cache = AgyQuotaCache(ttl_sec=15.0, timeout_sec=5.0, history_path=tmp_path / "qh.jsonl")

    r1 = cache.get(agy_bin="/bin/a")
    assert r1["cached"] is False
    assert r1["min_remaining_pct"] == 79
    assert calls == 1

    r2 = cache.get(agy_bin="/bin/a")
    assert r2["cached"] is True
    assert r2["min_remaining_pct"] == 79
    assert calls == 1

    r3 = cache.get(agy_bin="/bin/a", refresh=True)
    assert r3["cached"] is False
    assert r3["min_remaining_pct"] == 78
    assert calls == 2

    # Different agy_bin invalidates previous cache entry
    r4 = cache.get(agy_bin="/bin/b", refresh=False)
    assert r4["cached"] is False
    assert r4["min_remaining_pct"] == 77
    assert calls == 3


def test_quota_cache_negative_caching_ttl_and_refresh_bypass(tmp_path: Path, monkeypatch) -> None:
    seq = [
        {"ok": False, "status": "timeout", "error": "timeout", "gemini": {}, "claude_gpt": {}, "items": [], "min_remaining_pct": None, "raw_lines": []},
        {"ok": True, "status": "ok", "error": "", "gemini": {}, "claude_gpt": {}, "items": [{"remaining_pct": 50}], "min_remaining_pct": 50, "raw_lines": []},
    ]
    calls = 0

    def fake_fetch(agy_bin: str = "", timeout_sec: float = 12.0) -> dict:
        nonlocal calls
        res = dict(seq[calls])
        calls += 1
        return res

    monkeypatch.setattr("ai_net_guard.agy_quota.fetch_agy_quota", fake_fetch)
    cache = AgyQuotaCache(ttl_sec=15.0, error_ttl_sec=5.0, history_path=tmp_path / "qh1.jsonl")

    first = cache.get()
    assert first["ok"] is False
    assert first["cached"] is False
    assert calls == 1

    # Within error_ttl_sec, concurrent/repeat callers hit brief negative cache (prevents timeout pile-up)
    second = cache.get()
    assert second["ok"] is False
    assert second["cached"] is True
    assert second["cache_ttl_sec"] == 5.0
    assert calls == 1

    # ?refresh=1 bypasses negative cache immediately
    third = cache.get(refresh=True)
    assert third["ok"] is True
    assert third["cached"] is False
    assert calls == 2

    # Subsequent healthy read hits positive 15s cache
    fourth = cache.get()
    assert fourth["ok"] is True
    assert fourth["cached"] is True
    assert fourth["cache_ttl_sec"] == 15.0
    assert calls == 2

    # Also verify expiry after short error_ttl_sec
    calls = 0
    short_cache = AgyQuotaCache(ttl_sec=15.0, error_ttl_sec=0.05, history_path=tmp_path / "qh2.jsonl")
    assert short_cache.get()["ok"] is False
    assert short_cache.get()["cached"] is True
    time.sleep(0.08)
    recovered = short_cache.get()
    assert recovered["ok"] is True
    assert recovered["cached"] is False
    assert calls == 2


def test_quota_cache_coalesces_concurrent_cold_misses(tmp_path: Path, monkeypatch) -> None:
    calls = 0
    call_lock = threading.Lock()

    def slow_fetch(agy_bin: str = "", timeout_sec: float = 12.0) -> dict:
        nonlocal calls
        time.sleep(0.08)
        with call_lock:
            calls += 1
            n = calls
        return {
            "ok": True,
            "status": "ok",
            "error": "",
            "checked_at": "2026-12-20 04:00:00",
            "duration_ms": 80,
            "gemini": {"label": "Gemini Models", "weekly": {"remaining_pct": 66, "reset_at": "", "reset_display": ""}, "five_hour": None},
            "claude_gpt": {"label": "Claude and GPT models", "weekly": None, "five_hour": None},
            "items": [{"family": "gemini", "remaining_pct": 66}],
            "min_remaining_pct": 66,
            "raw_lines": [f"call-{n}"],
        }

    monkeypatch.setattr("ai_net_guard.agy_quota.fetch_agy_quota", slow_fetch)
    cache = AgyQuotaCache(ttl_sec=15.0, history_path=tmp_path / "qh.jsonl")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = [fut.result() for fut in [pool.submit(cache.get) for _ in range(8)]]

    assert len(results) == 8
    assert calls == 1
    assert sum(1 for r in results if not r["cached"]) == 1
    assert sum(1 for r in results if r["cached"]) == 7


def test_format_quota_for_feishu_clean_plain_text_without_markdown() -> None:
    parsed = parse_agy_usage_output(REAL_PTY_SAMPLE)
    parsed["checked_at"] = "2026-12-20 04:01:00"
    parsed["cached"] = True

    msg = format_quota_for_feishu(parsed, machine_name="Mac")
    assert "Mac Antigravity 实时额度（0 Token）" in msg
    assert "19%" in msg
    assert "84%" in msg
    assert "59%" in msg
    assert "35%" in msg
    assert "2026-12-20 06:39 CST" in msg
    assert "缓存命中" in msg
    for forbidden in ("**", "`", "###", "---", "→"):
        assert forbidden not in msg

    err_msg = format_quota_for_feishu({"ok": False, "error": "查询超时"}, machine_name="Mac")
    assert "查询失败" in err_msg
    for forbidden in ("**", "`", "###", "---", "→"):
        assert forbidden not in err_msg


def test_api_antigravity_quota_endpoint_and_ui_badge(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    fetch_count = 0

    def fake_fetch(agy_bin: str = "", timeout_sec: float = 12.0) -> dict:
        nonlocal fetch_count
        fetch_count += 1
        parsed = parse_agy_usage_output(REAL_PTY_SAMPLE)
        return {
            **parsed,
            "status": "ok",
            "error": "",
            "checked_at": f"2026-12-20 04:00:0{fetch_count}",
            "duration_ms": 25,
        }

    monkeypatch.setattr("ai_net_guard.agy_quota.fetch_agy_quota", fake_fetch)

    app = create_app(config=AppConfig(ag_log_path=str(log_file)), start_monitor=False)
    app.state.monitor.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)

    with TestClient(app) as client:
        r1 = client.get("/api/antigravity/quota")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["ok"] is True
        assert d1["cached"] is False
        assert d1["gemini"]["weekly"]["remaining_pct"] == 19
        assert d1["claude_gpt"]["five_hour"]["remaining_pct"] == 35
        assert fetch_count == 1

        r2 = client.get("/api/antigravity/quota")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["cached"] is True
        assert fetch_count == 1

        r3 = client.get("/api/antigravity/quota?refresh=1")
        assert r3.status_code == 200
        d3 = r3.json()
        assert d3["cached"] is False
        assert fetch_count == 2

        html = client.get("/").text
        assert 'id="ag-quota-panel"' in html
        assert 'id="ag-quota-badge"' in html
        assert 'id="ag-quota-gemini"' in html
        assert 'id="ag-quota-claude"' in html
        assert "loadAntigravityQuota" in html


def test_feishu_quota_commands_strict_whitelist_and_zero_tokens(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")
    monitor = NetworkMonitor(config=AppConfig(ag_log_path=str(log_file)))
    monitor.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)

    refresh_flags: list[bool] = []

    def fake_quota(refresh: bool = False) -> dict:
        refresh_flags.append(refresh)
        parsed = parse_agy_usage_output(REAL_TSV_SAMPLE)
        return {**parsed, "status": "ok", "error": "", "cached": not refresh, "checked_at": "2026-12-20 04:05:00"}

    monkeypatch.setattr(monitor, "get_antigravity_quota", fake_quota)

    # 1) Empty whitelist MUST block quota query (strictly whitelisted)
    blocked_empty = asyncio.run(
        handle_feishu_command(
            text="额度",
            sender_open_id="ou_unbound",
            monitor=monitor,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert blocked_empty["authorized"] is False
    assert blocked_empty["ok"] is False
    assert "ou_unbound" in blocked_empty["reply"]
    assert refresh_flags == []

    # 2) Non-whitelisted sender MUST be rejected
    blocked_stranger = asyncio.run(
        handle_feishu_command(
            text="quota",
            sender_open_id="ou_stranger",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert blocked_stranger["authorized"] is False
    assert refresh_flags == []

    # 3) Whitelisted sender works for all 0-token quota aliases (case + full-width spaces + mention)
    with patch("ai_net_guard.feishu_bot.run_agy_task") as mock_agent:
        for text_in in ("额度", "查额度", "quota", "USAGE", "  @_user_1\u3000额度  "):
            res = asyncio.run(
                handle_feishu_command(
                    text=text_in,
                    sender_open_id="ou_owner",
                    monitor=monitor,
                    allowed_open_ids=["ou_owner"],
                    enforce_whitelist=True,
                )
            )
            assert res["ok"] is True
            assert res["authorized"] is True
            assert res["route"] == "builtin"
            assert "16%" in res["reply"]
            assert "100%" in res["reply"]
            for forbidden in ("**", "`", "###", "---", "→"):
                assert forbidden not in res["reply"]

        res_refresh = asyncio.run(
            handle_feishu_command(
                text="刷新额度",
                sender_open_id="ou_owner",
                monitor=monitor,
                allowed_open_ids=["ou_owner"],
                enforce_whitelist=True,
            )
        )
        assert res_refresh["ok"] is True
        assert res_refresh["route"] == "builtin"
        assert refresh_flags[-1] is True
        assert mock_agent.call_count == 0

    # 4) Natural-language sentence starting with 额度 still routes to Agent
    nl_res = asyncio.run(
        handle_feishu_command(
            text="额度为什么这周消耗这么快",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert nl_res["route"] == "agent"

    # 5) Help text documents quota command and stays free of raw Markdown syntax
    help_res = asyncio.run(
        handle_feishu_command(
            text="帮助",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert "额度" in help_res["reply"]
    assert "quota" in help_res["reply"]
    for forbidden in ("**", "`", "###", "---", "→"):
        assert forbidden not in help_res["reply"]


def test_fetch_agy_quota_closes_pipes_on_timeout(monkeypatch) -> None:
    import subprocess as sp

    closed = {"stdout": False, "stderr": False}

    class _FakePipe:
        def __init__(self, name: str) -> None:
            self._name = name

        def close(self) -> None:
            closed[self._name] = True

    class _FakeProc:
        pid = 999999
        returncode = None

        def __init__(self) -> None:
            self.stdout = _FakePipe("stdout")
            self.stderr = _FakePipe("stderr")

        def communicate(self, timeout: float | None = None):
            raise sp.TimeoutExpired(cmd=["agy", "usage"], timeout=timeout or 1.0)

    monkeypatch.setattr("ai_net_guard.agy_quota.resolve_agy_bin", lambda _: "/usr/local/bin/agy")
    monkeypatch.setattr("ai_net_guard.agy_quota.subprocess.Popen", lambda *a, **kw: _FakeProc())
    monkeypatch.setattr("ai_net_guard.agy_quota.terminate_process_group_sync", lambda *a, **kw: None)

    res = fetch_agy_quota(timeout_sec=1.0)
    assert res["ok"] is False
    assert res["status"] == "timeout"
    assert closed["stdout"] is True
    assert closed["stderr"] is True


def test_format_quota_for_feishu_includes_other_window_for_known_families() -> None:
    raw = (
        "Gemini Models\tWeekly Limit Remaining\t25%\t2026-12-22 00:00 CST\n"
        "Gemini Models\tMonthly Limit Remaining\t72%\t2027-01-01 00:00 CST\n"
        "Claude and GPT models\tDaily Burst Remaining\t90%\t2026-12-20 12:00 CST\n"
    )
    parsed = parse_agy_usage_output(raw)
    msg = format_quota_for_feishu(parsed, machine_name="Mac")
    assert "Monthly Limit Remaining" in msg
    assert "72%" in msg
    assert "Daily Burst Remaining" in msg
    assert "90%" in msg
    for forbidden in ("**", "`", "###", "---", "→"):
        assert forbidden not in msg


def test_feishu_quota_refresh_collapses_spaces_and_guard_ui_poll_interval(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")
    monitor = NetworkMonitor(config=AppConfig(ag_log_path=str(log_file)))
    monitor.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)

    seen_refresh: list[bool] = []

    def fake_quota(refresh: bool = False) -> dict:
        seen_refresh.append(refresh)
        parsed = parse_agy_usage_output(REAL_TSV_SAMPLE)
        return {**parsed, "status": "ok", "error": "", "cached": False, "checked_at": "2026-12-20 04:10:00"}

    monkeypatch.setattr(monitor, "get_antigravity_quota", fake_quota)

    for text_in in ("quota   refresh", "/quota  refresh", "额度   刷新", "查额度\t刷新"):
        res = asyncio.run(
            handle_feishu_command(
                text=text_in,
                sender_open_id="ou_owner",
                monitor=monitor,
                allowed_open_ids=["ou_owner"],
                enforce_whitelist=True,
            )
        )
        assert res["ok"] is True
        assert res["route"] == "builtin"
    assert seen_refresh == [True, True, True, True]

    html_path = Path(__file__).resolve().parents[1] / "src" / "ai_net_guard" / "static" / "index.html"
    html = html_path.read_text(encoding="utf-8")
    assert "network_error" in html
    assert "20000" in html


def test_quota_bottleneck_five_hour_vs_weekly_and_single_sample_honesty() -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 27, 2, 43, 0, tzinfo=dt.timezone(dt.timedelta(hours=8)))
    raw = (
        "Gemini Models\tWeekly Limit Remaining\t71%\t2026-12-27 06:39 CST\n"
        "Gemini Models\tFive Hour Limit Remaining\t95%\t2026-12-27 07:37 CST\n"
        "Claude and GPT models\tWeekly Limit Remaining\t74%\t2027-01-01 10:16 CST\n"
        "Claude and GPT models\tFive Hour Limit Remaining\t50%\t2026-12-27 04:01 CST\n"
    )
    parsed = parse_agy_usage_output(raw)
    enriched = enrich_quota_analysis(parsed, history=[], now_dt=now)

    c = enriched["claude_gpt"]
    assert c["bottleneck"]["binding_window"] == "five_hour"
    assert c["bottleneck"]["severity"] == "warn"
    assert "5h 窗口为主瓶颈" in c["bottleneck"]["summary"]
    assert "采样积累中" in c["bottleneck"]["summary"]
    assert c["five_hour"]["reset_in_sec"] == 78 * 60
    assert c["five_hour"]["reset_in_display"] == "1h 18m"
    assert c["five_hour"]["burn_rate_pct_per_hour"] is None
    assert c["five_hour"]["will_cap_before_reset"] is False
    assert c["weekly"]["reset_in_display"].startswith("5d")

    g = enriched["gemini"]
    assert g["bottleneck"]["binding_window"] == "weekly"
    assert g["weekly"]["reset_in_display"] == "3h 56m"
    assert g["five_hour"]["burn_rate_pct_per_hour"] is None

    # Tighter 5h case (35% vs 80%)
    tight_raw = (
        "Claude and GPT models\tWeekly Limit Remaining\t80%\t2027-01-01 10:16 CST\n"
        "Claude and GPT models\tFive Hour Limit Remaining\t35%\t2026-12-27 04:01 CST\n"
    )
    tight = enrich_quota_analysis(parse_agy_usage_output(tight_raw), history=[], now_dt=now)
    assert tight["claude_gpt"]["bottleneck"]["binding_window"] == "five_hour"
    assert tight["claude_gpt"]["bottleneck"]["severity"] == "warn"


def test_quota_burn_rate_cap_warning_and_reset_jump_segmentation(tmp_path: Path) -> None:
    import datetime as dt

    tz8 = dt.timezone(dt.timedelta(hours=8))
    now = dt.datetime(2026, 12, 27, 3, 0, 0, tzinfo=tz8)
    now_ep = now.timestamp()
    reset_5h = "2026-12-27 05:00 CST"  # 2h away (7200s)
    reset_wk = "2027-01-01 10:00 CST"

    # History: 30 min ago Claude 5h was 70%, now 50% -> burn rate = 40%/h -> ETA 75m < 120m -> will_cap_before_reset=True!
    # Also include an earlier sample from a previous reset window (90 min ago at 15% before reset!)
    history = [
        {
            "ts": now_ep - 5400,
            "claude_gpt": {
                "five_hour": {"remaining_pct": 15, "reset_at": "2026-12-27 00:00 CST"},
                "weekly": {"remaining_pct": 80, "reset_at": reset_wk},
            },
            "gemini": {
                "five_hour": {"remaining_pct": 40, "reset_at": reset_5h},
                "weekly": {"remaining_pct": 90, "reset_at": reset_wk},
            },
        },
        {
            "ts": now_ep - 1800,
            "claude_gpt": {
                "five_hour": {"remaining_pct": 70, "reset_at": reset_5h},
                "weekly": {"remaining_pct": 76, "reset_at": reset_wk},
            },
            "gemini": {
                "five_hour": {"remaining_pct": 90, "reset_at": reset_5h},
                "weekly": {"remaining_pct": 90, "reset_at": reset_wk},
            },
        },
    ]
    current_raw = (
        f"Gemini Models\tWeekly Limit Remaining\t90%\t{reset_wk}\n"
        f"Gemini Models\tFive Hour Limit Remaining\t90%\t{reset_5h}\n"
        f"Claude and GPT models\tWeekly Limit Remaining\t74%\t{reset_wk}\n"
        f"Claude and GPT models\tFive Hour Limit Remaining\t50%\t{reset_5h}\n"
    )
    enriched = enrich_quota_analysis(parse_agy_usage_output(current_raw), history=history, now_dt=now)

    c5 = enriched["claude_gpt"]["five_hour"]
    assert c5["burn_rate_pct_per_hour"] == 40.0
    assert c5["eta_to_zero_sec"] == 4500
    assert c5["eta_to_zero_display"] == "1h 15m"
    assert c5["will_cap_before_reset"] is True
    assert enriched["claude_gpt"]["bottleneck"]["binding_window"] == "five_hour"
    assert "预计重置前触顶" in enriched["claude_gpt"]["bottleneck"]["summary"]

    # Gemini 5h jumped from 40% -> 90% earlier (upward reset jump) and then stayed 90% -> 90% for 30m:
    # Monotonic guard MUST cut off the 40% sample and NEVER yield a negative burn rate!
    g5 = enriched["gemini"]["five_hour"]
    assert g5["burn_rate_pct_per_hour"] == 0.0
    assert g5["will_cap_before_reset"] is False
    assert "近期无消耗" in enriched["gemini"]["bottleneck"]["summary"]

    # History JSONL persistence & throttling
    hist_file = tmp_path / "quota_history.jsonl"
    h1 = append_quota_history(enriched, history_path=hist_file, now_epoch=now_ep, min_interval_sec=60.0)
    assert len(h1) == 1
    # Identical snapshot 20s later is throttled
    h2 = append_quota_history(enriched, history_path=hist_file, now_epoch=now_ep + 20, min_interval_sec=60.0)
    assert len(h2) == 1
    # Snapshot 65s later is appended
    h3 = append_quota_history(enriched, history_path=hist_file, now_epoch=now_ep + 65, min_interval_sec=60.0)
    assert len(h3) == 2
    assert len(load_quota_history(hist_file)) == 2

    # Feishu formatting includes bottleneck + countdown + burn warning with zero Markdown syntax
    msg = format_quota_for_feishu(enriched, machine_name="Mac")
    assert "瓶颈：5h 窗口" in msg
    assert "2h后重置" in msg
    assert "40.0%/h" in msg
    for forbidden in ("**", "`", "###", "---", "→"):
        assert forbidden not in msg


def test_quota_cache_peek_and_api_returns_bottleneck_fields(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    def fake_fetch(agy_bin: str = "", timeout_sec: float = 12.0) -> dict:
        parsed = parse_agy_usage_output(REAL_PTY_SAMPLE)
        return {**parsed, "status": "ok", "error": "", "checked_at": "2026-12-27 02:45:00", "duration_ms": 15}

    monkeypatch.setattr("ai_net_guard.agy_quota.fetch_agy_quota", fake_fetch)
    cache = AgyQuotaCache(ttl_sec=15.0, history_path=tmp_path / "qh.jsonl")
    assert cache.peek() is None
    res = cache.get()
    assert res["ok"] is True
    assert "bottleneck" in res["gemini"]
    assert "bottleneck" in res["claude_gpt"]
    for fam in ("gemini", "claude_gpt"):
        for win in ("weekly", "five_hour"):
            slot = res[fam][win]
            assert "reset_in_sec" in slot
            assert "reset_in_display" in slot
            assert "burn_rate_pct_per_hour" in slot
            assert "eta_to_zero_sec" in slot
            assert "will_cap_before_reset" in slot
    peeked = cache.peek()
    assert peeked is not None
    assert peeked["cached"] is True
    # Cold-start first fetch must NOT double-count itself as 2 samples
    assert res["gemini"]["five_hour"]["sample_count"] == 1
    assert res["claude_gpt"]["five_hour"]["sample_count"] == 1


def test_quota_edge_cases_none_pct_slots_and_zero_pct_exhausted_summary() -> None:
    import datetime as dt

    now = dt.datetime(2026, 12, 27, 3, 0, 0, tzinfo=dt.timezone(dt.timedelta(hours=8)))
    # Dict slots with remaining_pct=None must NOT raise AssertionError
    malformed = {
        "ok": True,
        "gemini": {
            "label": "Gemini Models",
            "weekly": {"remaining_pct": None, "reset_at": "", "reset_display": ""},
            "five_hour": {"remaining_pct": None, "reset_at": "", "reset_display": ""},
        },
        "claude_gpt": {
            "label": "Claude and GPT models",
            "weekly": {"remaining_pct": 80, "reset_at": "2027-01-01 10:00 CST", "reset_display": "2027-01-01 10:00 CST"},
            "five_hour": {"remaining_pct": 0, "reset_at": "2026-12-27 04:00 CST", "reset_display": "2026-12-27 04:00 CST"},
        },
        "items": [],
        "min_remaining_pct": 0,
    }
    enriched = enrich_quota_analysis(malformed, history=[], now_dt=now)
    assert enriched["gemini"]["bottleneck"]["binding_window"] == "unknown"
    assert enriched["claude_gpt"]["bottleneck"]["binding_window"] == "five_hour"
    assert enriched["claude_gpt"]["bottleneck"]["severity"] == "critical"
    assert "已耗尽，等待重置" in enriched["claude_gpt"]["bottleneck"]["summary"]
