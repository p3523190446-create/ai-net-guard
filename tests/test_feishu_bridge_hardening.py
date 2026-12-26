"""Deep hardening tests for Feishu <-> agy CLI bridge lifecycle, security, prefixes, chunking, and concurrency."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai_net_guard.agy_bridge import (
    _resolve_isolated_pgid,
    format_mobile_reply,
    open_validated_outbound_file,
    parse_agy_json_output,
    resolve_agy_bin,
    run_agy_task,
    split_feishu_chunks,
    terminate_process_group_async,
    terminate_process_group_sync,
    validate_outbound_file,
)
from ai_net_guard.config import AppConfig
from ai_net_guard.feishu_bot import (
    MSG_DEDUP_MAX_SIZE,
    FeishuBotService,
    FeishuConfig,
    handle_feishu_command,
)
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.outing import OutingManager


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


def _make_monitor(tmp_path: Path, monkeypatch) -> NetworkMonitor:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")
    mon = NetworkMonitor(config=AppConfig(ag_log_path=str(log_file)))
    mon.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)
    return mon


# ---------------------------------------------------------------------------
# 1. Process-group isolation, cancel, and timeout cleanup
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX session/pgid test")
def test_run_agy_task_isolates_process_group_and_strips_ansi_json(tmp_path: Path) -> None:
    pgid_file = tmp_path / "pgid.txt"
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy",
        (
            f"#!{sys.executable}\n"
            "import json, os\n"
            f"open({str(pgid_file)!r}, 'w').write(f'{{os.getpid()}},{{os.getpgrp()}}')\n"
            "payload = {'conversation_id': 'conv-xyz-1', 'status': 'SUCCESS', 'response': '一切正常', 'duration_seconds': 0.5}\n"
            "print('\\x1b[36m' + json.dumps(payload, ensure_ascii=False) + '\\x1b[0m')\n"
        ),
    )
    res = asyncio.run(
        run_agy_task(
            prompt="检查状态",
            agy_bin=str(fake_agy),
            timeout_sec=10,
        )
    )
    assert res.ok is True
    assert res.conversation_id == "conv-xyz-1"
    assert res.reply == "一切正常"
    pid, pgid = [int(x) for x in pgid_file.read_text(encoding="utf-8").split(",")]
    assert pid == pgid
    assert pgid != os.getpgrp()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX executable shell script test")
def test_run_agy_task_uses_turn_wall_clock_duration_not_cumulative_session_age(tmp_path: Path) -> None:
    """Bug 3 regression: resumed `agy -r` reports cumulative conversation age (e.g. 182532.17s = 50.7h)."""
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy_resumed",
        (
            f"#!{sys.executable}\n"
            "import json\n"
            "payload = {\n"
            "    'conversation_id': 'conv-old-50h',\n"
            "    'status': 'SUCCESS',\n"
            "    'response': '本轮只跑了一秒',\n"
            "    'duration_seconds': 182532.17,\n"
            "}\n"
            "print(json.dumps(payload, ensure_ascii=False))\n"
        ),
    )
    res = asyncio.run(
        run_agy_task(
            prompt="查一下最新日志",
            conversation_id="conv-old-50h",
            agy_bin=str(fake_agy),
            timeout_sec=10,
        )
    )
    assert res.ok is True
    assert res.duration_sec < 5.0
    assert res.session_duration_sec == 182532.17


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-group cancel test")
def test_run_agy_task_cancel_terminates_process_group_and_child(tmp_path: Path) -> None:
    pid_file = tmp_path / "cancel_pids.txt"
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy_cancel",
        (
            f"#!{sys.executable}\n"
            "import os, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "time.sleep(60)\n"
        ),
    )

    async def _scenario() -> tuple[str, int, int]:
        holder: dict = {"proc": None, "pgid": None, "cancelled": False}
        task = asyncio.create_task(
            run_agy_task(
                prompt="长时间任务",
                agy_bin=str(fake_agy),
                timeout_sec=30,
                process_holder=holder,
                termination_grace_sec=0.3,
            )
        )
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            await asyncio.sleep(0.03)
        assert pid_file.is_file()
        parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]
        assert _pid_alive(parent_pid)
        assert _pid_alive(child_pid)

        holder["cancelled"] = True
        task.cancel()
        res = await task
        return res.status, parent_pid, child_pid

    status, parent_pid, child_pid = asyncio.run(_scenario())
    assert status == "cancelled"
    time.sleep(0.15)
    assert not _pid_alive(parent_pid)
    assert not _pid_alive(child_pid)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM->SIGKILL escalation test")
def test_run_agy_task_cancel_escalates_sigterm_to_sigkill_for_stubborn_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "stubborn_pids.txt"
    sigterm_flag = tmp_path / "saw_sigterm.txt"
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy_stubborn",
        (
            f"#!{sys.executable}\n"
            "import os, signal, subprocess, sys, time\n"
            f"def _on_term(_s, _f): open({str(sigterm_flag)!r}, 'w').write('yes')\n"
            "signal.signal(signal.SIGTERM, _on_term)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "while True:\n"
            "    time.sleep(0.2)\n"
        ),
    )

    async def _scenario() -> tuple[str, int, int]:
        holder: dict = {"proc": None, "pgid": None, "cancelled": False}
        task = asyncio.create_task(
            run_agy_task(
                prompt="顽固进程测试",
                agy_bin=str(fake_agy),
                timeout_sec=30,
                process_holder=holder,
                termination_grace_sec=0.25,
            )
        )
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            await asyncio.sleep(0.03)
        assert pid_file.is_file()
        parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]
        holder["cancelled"] = True
        task.cancel()
        res = await task
        return res.status, parent_pid, child_pid

    status, parent_pid, child_pid = asyncio.run(_scenario())
    assert status == "cancelled"
    assert sigterm_flag.is_file()
    time.sleep(0.15)
    assert not _pid_alive(parent_pid)
    assert not _pid_alive(child_pid)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX timeout cleanup test")
def test_run_agy_task_timeout_cleans_stubborn_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "timeout_pids.txt"
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy_timeout",
        (
            f"#!{sys.executable}\n"
            "import os, signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "time.sleep(60)\n"
        ),
    )
    res = asyncio.run(
        run_agy_task(
            prompt="超时任务",
            agy_bin=str(fake_agy),
            timeout_sec=1,
            hard_timeout_buffer_sec=0.05,
            termination_grace_sec=0.2,
        )
    )
    assert res.ok is False
    assert res.status == "timeout"
    assert "超时" in res.reply
    assert pid_file.is_file()
    parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]
    time.sleep(0.15)
    assert not _pid_alive(parent_pid)
    assert not _pid_alive(child_pid)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX service cancel test")
def test_feishu_service_dispatch_cancel_and_busy_lock(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    pid_file = tmp_path / "svc_pids.txt"
    fake_agy = _write_exec_script(
        tmp_path / "fake_agy_svc",
        (
            f"#!{sys.executable}\n"
            "import os, subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "time.sleep(60)\n"
        ),
    )
    sent_messages: list[tuple[str, str]] = []
    monkeypatch.setattr(
        mon.feishu,
        "_send_text_message",
        lambda target, text: (sent_messages.append((target, text)) or True),
    )

    async def _scenario() -> None:
        mon.feishu._main_loop = asyncio.get_running_loop()
        spec = {
            "prompt": "跑一个慢任务",
            "mode": "readonly",
            "mode_label": "只读查找/分析",
            "model": "gemini-4-hydrogen-medium",
            "timeout_sec": 30,
            "machine_name": "Mac",
            "agy_bin": str(fake_agy),
            "fresh_session": False,
        }
        ok1, msg1 = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
        assert ok1 is True
        assert msg1 == ""

        # Immediate second dispatch before event loop schedules first MUST be rejected cleanly
        ok2, msg2 = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
        assert ok2 is False
        assert "还在运行中" in msg2

        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            await asyncio.sleep(0.03)
        assert pid_file.is_file()
        parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]

        cancel_res = await handle_feishu_command(
            text="取消",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
        assert cancel_res["ok"] is True
        assert "已发送取消指令" in cancel_res["reply"]

        if mon.feishu._active_task is not None:
            await asyncio.wait_for(mon.feishu._active_task, timeout=5.0)

        await asyncio.sleep(0.15)
        assert not _pid_alive(parent_pid)
        assert not _pid_alive(child_pid)
        assert mon.feishu.get_active_task_summary() is None
        assert any("已取消" in txt for _, txt in sent_messages)

    asyncio.run(_scenario())


def test_feishu_service_cancel_before_schedule_prevents_spawn(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    spawn_called = False

    async def fake_run(*args, **kwargs):  # pragma: no cover
        nonlocal spawn_called
        spawn_called = True
        raise AssertionError("Should not run after pre-schedule cancel")

    monkeypatch.setattr("ai_net_guard.feishu_bot.run_agy_task", fake_run)

    async def _scenario() -> None:
        mon.feishu._main_loop = asyncio.get_running_loop()
        spec = {
            "prompt": "任务",
            "mode": "readonly",
            "mode_label": "只读查找/分析",
            "model": "gemini-4-hydrogen-medium",
            "timeout_sec": 30,
            "machine_name": "Mac",
            "agy_bin": "",
            "fresh_session": False,
        }
        ok, _ = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
        assert ok is True
        c_ok, c_msg = mon.feishu.cancel_active_task()
        assert c_ok is True
        assert "已发送取消指令" in c_msg
        await asyncio.sleep(0.05)
        assert spawn_called is False
        assert mon.feishu.get_active_task_summary() is None

    asyncio.run(_scenario())


# ---------------------------------------------------------------------------
# 2. Full-width Chinese punctuation, whitespace & multiline prompt edge cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_text", "exp_mode", "exp_fresh", "exp_model", "exp_prompt"),
    [
        ("cli：排查端口占用", "cli_fresh", True, FeishuConfig().agent_deep_model, "排查端口占用"),
        ("  \u3000CLI ：\n第一行\n第二行  ", "cli_fresh", True, FeishuConfig().agent_deep_model, "第一行\n第二行"),
        ("新分析：\u00a0分析崩溃日志", "cli_fresh", True, FeishuConfig().agent_deep_model, "分析崩溃日志"),
        ("深度：\n1. 架构瓶颈\n2. 内存泄漏", "readonly", False, FeishuConfig().agent_deep_model, "1. 架构瓶颈\n2. 内存泄漏"),
        ("执行：\n跑 pytest\n汇报结果", "exec", False, FeishuConfig().agent_model, "跑 pytest\n汇报结果"),
        ("新执行：清理临时文件", "exec", True, FeishuConfig().agent_model, "清理临时文件"),
        ("\u200b@_user_1\u3000neon：总结今天进度", "readonly", False, "gemini-4-neon-medium", "总结今天进度"),
        ("neon-h cli：检查守护进程", "cli_fresh", True, "gemini-4-neon-high", "检查守护进程"),
        ("opus 执行：\n运行单测\n检查 lint", "exec", False, "claude-opus-5-5-medium", "运行单测\n检查 lint"),
        ("opus执行：跑全量测试", "exec", False, "claude-opus-5-5-medium", "跑全量测试"),
        ("opus 新执行：重建缓存", "exec", True, "claude-opus-5-5-medium", "重建缓存"),
        ("sonnet 新分析：查日志", "cli_fresh", True, "claude-sonnet-5-5-medium", "查日志"),
        ("carbon 深度：对比两个方案", "readonly", False, "gemini-4-carbon-medium", "对比两个方案"),
    ],
)
def test_fullwidth_prefixes_whitespace_and_multiline_prompts(
    tmp_path: Path,
    monkeypatch,
    raw_text: str,
    exp_mode: str,
    exp_fresh: bool,
    exp_model: str,
    exp_prompt: str,
) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    mon.feishu.config.allow_exec_mode = True
    res = asyncio.run(
        handle_feishu_command(
            text=raw_text,
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert res["ok"] is True
    assert res["route"] == "agent"
    spec = res["agent_spec"]
    assert spec["mode"] == exp_mode
    assert spec["fresh_session"] is exp_fresh
    assert spec["model"] == exp_model
    assert spec["prompt"] == exp_prompt


@pytest.mark.parametrize(
    "empty_cmd",
    [
        "cli：",
        "cli:   \n  ",
        "深度：",
        "执行：   ",
        "新执行：\n",
        "新分析：",
        "查：",
        "neon：",
        "opus 执行：  ",
        "发文件",
        "发文件：   ",
    ],
)
def test_empty_body_after_prefix_returns_builtin_hint(tmp_path: Path, monkeypatch, empty_cmd: str) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    mon.feishu.config.allow_exec_mode = True
    res = asyncio.run(
        handle_feishu_command(
            text=empty_cmd,
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert res["ok"] is False
    assert res["route"] == "builtin"
    assert "请" in res["reply"]


def test_send_file_and_model_switch_accept_fullwidth_colons(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    note = fake_home / "notes.txt"
    note.write_text("hello", encoding="utf-8")

    r_file = asyncio.run(
        handle_feishu_command(
            text=f"发文件：「{note}」",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert r_file["ok"] is True
    assert r_file["route"] == "builtin"
    assert r_file["files_to_send"] == [str(note.resolve())]

    r_mod = asyncio.run(
        handle_feishu_command(
            text="模型：neon",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert r_mod["ok"] is True
    assert mon.feishu.config.agent_model == "gemini-4-neon-medium"

    r_deep_mod = asyncio.run(
        handle_feishu_command(
            text="深度模型：carbon-h",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert r_deep_mod["ok"] is True
    assert mon.feishu.config.agent_deep_model == "gemini-4-carbon-high"


# ---------------------------------------------------------------------------
# 3. `发文件` path traversal, symlink escape, and sensitive-file blocklist
# ---------------------------------------------------------------------------


def test_validate_outbound_file_blocks_traversal_control_chars_and_special_files(
    tmp_path: Path, monkeypatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "docs").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret outside", encoding="utf-8")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    assert validate_outbound_file("")[0] is None
    assert validate_outbound_file("notes.txt\x00.pdf")[0] is None
    assert validate_outbound_file("notes.txt\nother")[0] is None
    assert validate_outbound_file(f"file://{fake_home}/notes.txt")[0] is None
    assert validate_outbound_file("../outside.txt")[0] is None
    assert validate_outbound_file("docs/../../outside.txt")[0] is None
    assert validate_outbound_file(str(outside))[0] is None
    assert validate_outbound_file(str(fake_home / "docs"))[0] is None

    empty_file = fake_home / "empty.txt"
    empty_file.write_text("", encoding="utf-8")
    assert validate_outbound_file(str(empty_file))[0] is None

    if sys.platform != "win32" and hasattr(os, "mkfifo"):
        fifo = fake_home / "pipe.fifo"
        os.mkfifo(fifo)
        p, err = validate_outbound_file(str(fifo))
        assert p is None
        assert "普通文件" in err


@pytest.mark.parametrize(
    "rel_path",
    [
        ".ssh/id_rsa",
        ".ssh/config",
        ".aws/credentials",
        ".aws/config",
        ".gnupg/secring.gpg",
        ".kube/config",
        ".docker/config.json",
        ".config/ai-net-guard/config.json",
        ".config/ai-net-guard/feishu.json",
        ".config/gh/hosts.yml",
        "Library/Keychains/login.keychain-db",
        "Library/Cookies/Cookies.binarycookies",
        ".gemini/antigravity/mcp_config.json",
        "project/.env",
        "project/.env.production",
        "project/prod.env",
        "project/app.env.bak",
        "certs/server.pem",
        "certs/private.key",
        "certs/private.key.bak",
        "certs/client.p12",
        "vault/keepass.kdbx",
        "vault/app.keystore",
        "backup/login.keychain",
        "backup/MCP_CONFIG.JSON",
        "backup/FEISHU.JSON",
        ".netrc",
        ".npmrc",
        ".git-credentials",
    ],
)
def test_validate_outbound_file_blocks_sensitive_paths_and_names(
    tmp_path: Path, monkeypatch, rel_path: str
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    target = fake_home / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("sensitive-content", encoding="utf-8")

    valid, err = validate_outbound_file(str(target))
    assert valid is None, f"Expected {rel_path} to be blocked"
    assert err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink tests")
def test_validate_outbound_file_blocks_symlink_escapes_and_loops(tmp_path: Path, monkeypatch) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    docs = fake_home / "docs"
    docs.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    outside = tmp_path / "etc_shadow_mock.txt"
    outside.write_text("outside secret", encoding="utf-8")

    # 1) Symlink inside $HOME pointing outside $HOME
    escape_link = docs / "escape.txt"
    escape_link.symlink_to(outside)
    assert validate_outbound_file(str(escape_link))[0] is None

    # 2) Relative symlink pointing into ~/.ssh
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir()
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE KEY", encoding="utf-8")
    rel_ssh_link = docs / "harmless.txt"
    rel_ssh_link.symlink_to(Path("..") / ".ssh" / "id_ed25519")
    assert validate_outbound_file(str(rel_ssh_link))[0] is None

    # 3) Directory symlink pointing into ~/.config/ai-net-guard
    ang_cfg_dir = fake_home / ".config" / "ai-net-guard"
    ang_cfg_dir.mkdir(parents=True)
    (ang_cfg_dir / "config.json").write_text('{"mihomo_secret":"x"}', encoding="utf-8")
    dir_link = docs / "cfg_alias"
    dir_link.symlink_to(ang_cfg_dir)
    assert validate_outbound_file(str(dir_link / "config.json"))[0] is None

    # 4) Harmless symlink pointing to mcp_config.json and Keychain file
    mcp = fake_home / ".gemini" / "antigravity" / "mcp_config.json"
    mcp.parent.mkdir(parents=True)
    mcp.write_text("{}", encoding="utf-8")
    mcp_link = docs / "readme.txt"
    mcp_link.symlink_to(mcp)
    assert validate_outbound_file(str(mcp_link))[0] is None

    kc = fake_home / "Library" / "Keychains" / "login.keychain-db"
    kc.parent.mkdir(parents=True)
    kc.write_text("kc", encoding="utf-8")
    kc_link = docs / "kc.txt"
    kc_link.symlink_to(kc)
    assert validate_outbound_file(str(kc_link))[0] is None

    # 5) Symlink located inside sensitive dir pointing to safe file
    safe_file = docs / "report.txt"
    safe_file.write_text("safe report", encoding="utf-8")
    inside_ssh_link = ssh_dir / "safe_alias.txt"
    inside_ssh_link.symlink_to(safe_file)
    assert validate_outbound_file(str(inside_ssh_link))[0] is None

    # 6) Cyclic symlink loop does not crash
    loop_a = docs / "loop_a"
    loop_b = docs / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    assert validate_outbound_file(str(loop_a))[0] is None

    # 7) Safe symlink inside $HOME pointing to normal file inside $HOME IS allowed
    safe_link = docs / "latest.txt"
    safe_link.symlink_to(safe_file)
    resolved, err = validate_outbound_file(str(safe_link))
    assert resolved == safe_file.resolve()
    assert err == ""


# ---------------------------------------------------------------------------
# 4. Chunking, truncation, concurrent dedup/alert lock safety, and UI JS check
# ---------------------------------------------------------------------------


def test_format_mobile_reply_handles_tiny_limits_and_ansi_json() -> None:
    assert len(format_mobile_reply("a" * 100, max_chars=20)) == 20
    assert len(format_mobile_reply("a" * 100, max_chars=50)) == 50
    multiline = "第一段内容\n第二段内容\n" + "x" * 200
    trimmed = format_mobile_reply(multiline, max_chars=120)
    assert len(trimmed) <= 120
    assert "截断" in trimmed

    ansi_json = "\x1b[32m{\"conversation_id\":\"c1\",\"status\":\"SUCCESS\",\"response\":\"ok\"}\x1b[0m"
    assert parse_agy_json_output(ansi_json)["conversation_id"] == "c1"


def test_split_feishu_chunks_boundaries_and_truncation() -> None:
    assert split_feishu_chunks("短回复", max_chars=100) == ["短回复"]
    assert split_feishu_chunks("", max_chars=100) == [""]

    # Multi-paragraph split
    para = "\n\n".join(f"段落{i}：" + ("内容" * 30) for i in range(6))
    chunks = split_feishu_chunks(para, max_chars=160, max_chunks=4)
    assert 2 <= len(chunks) <= 4
    assert chunks[0].startswith("[1/")
    for c in chunks:
        assert len(c) <= 160

    # Overflow beyond max_chunks truncates cleanly with notice on final chunk
    giant = "\n".join(f"line-{i}-" + ("z" * 40) for i in range(60))
    capped = split_feishu_chunks(giant, max_chars=150, max_chunks=3)
    assert len(capped) == 3
    for c in capped:
        assert len(c) <= 150
    assert capped[0].startswith("[1/3]\n")
    assert capped[-1].startswith("[3/3]\n")
    assert "截断" in capped[-1]

    # Unbreakable single line still respects max_chars
    solid = "A" * 500
    solid_chunks = split_feishu_chunks(solid, max_chars=120, max_chunks=3)
    assert len(solid_chunks) == 3
    for c in solid_chunks:
        assert len(c) <= 120


def test_feishu_service_reply_and_send_use_chunking_and_report_errors(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    svc = FeishuBotService(mon)

    replies: list[str] = []
    creates: list[str] = []

    class _FakeResp:
        def __init__(self, ok: bool = True) -> None:
            self._ok = ok
            self.code = 0 if ok else 999
            self.msg = "" if ok else "rate limited"

        def success(self) -> bool:
            return self._ok

    class _FakeMsgApi:
        def __init__(self, ok: bool = True) -> None:
            self._ok = ok

        def reply(self, req) -> _FakeResp:
            body = json.loads(req.request_body.content)
            replies.append(body["text"])
            return _FakeResp(self._ok)

        def create(self, req) -> _FakeResp:
            body = json.loads(req.request_body.content)
            creates.append(body["text"])
            return _FakeResp(self._ok)

    fake_client = SimpleNamespace(im=SimpleNamespace(v1=SimpleNamespace(message=_FakeMsgApi(ok=True))))
    monkeypatch.setattr(svc, "_build_api_client", lambda: fake_client)

    long_msg = "\n\n".join(f"Section {i}: " + ("text " * 400) for i in range(4))
    ok = svc._reply_message("om_msg_1", long_msg, fallback_target_id="oc_room")
    assert ok is True
    assert len(replies) == 1
    assert len(creates) >= 1
    assert replies[0].startswith("[1/")

    # SDK failure sets clear last_error
    fail_client = SimpleNamespace(im=SimpleNamespace(v1=SimpleNamespace(message=_FakeMsgApi(ok=False))))
    monkeypatch.setattr(svc, "_build_api_client", lambda: fail_client)
    assert svc._send_text_message("oc_room", "hello") is False
    assert "999" in svc.last_error


def test_concurrent_message_id_dedup_is_thread_safe_and_bounded(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    svc = FeishuBotService(mon)

    # 1) 16 threads race on the exact same 20 message IDs -> each ID accepted ONCE
    accepted: dict[str, int] = {}
    acc_lock = threading.Lock()
    barrier = threading.Barrier(16)

    def race_worker() -> None:
        barrier.wait()
        for idx in range(20):
            mid = f"  om_shared_{idx}  " if idx % 2 else f"om_shared_{idx}"
            if not svc._is_duplicate_message(mid):
                with acc_lock:
                    accepted[mid.strip()] = accepted.get(mid.strip(), 0) + 1

    threads = [threading.Thread(target=race_worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(accepted) == 20
    assert all(cnt == 1 for cnt in accepted.values())

    # 2) Exceeding MSG_DEDUP_MAX_SIZE keeps map strictly bounded
    for i in range(MSG_DEDUP_MAX_SIZE + 80):
        assert svc._is_duplicate_message(f"om_burst_{i}") is False
    assert len(svc._seen_message_ids) <= MSG_DEDUP_MAX_SIZE


def test_concurrent_send_alert_cooldown_thread_safety(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    svc = FeishuBotService(mon)
    svc.config.enabled = True
    svc.config.notify_on_alert = True
    svc.config.app_id = "test_app_id"
    svc.config.app_secret = "test_app_secret"
    svc.config.notify_chat_id = "oc_room"

    sent: list[str] = []
    sent_lock = threading.Lock()

    def fake_send(target: str, text: str) -> bool:
        with sent_lock:
            sent.append(text)
        return True

    monkeypatch.setattr(svc, "_send_text_message", fake_send)
    barrier = threading.Barrier(10)

    def alert_worker() -> None:
        barrier.wait()
        svc.send_alert("low_battery", "电量告警", cooldown_sec=600)

    threads = [threading.Thread(target=alert_worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(sent) == 1


def test_embedded_dashboard_js_syntax_passes_node_check() -> None:
    html_path = Path(__file__).resolve().parents[1] / "src" / "ai_net_guard" / "static" / "index.html"
    html = html_path.read_text(encoding="utf-8")
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL)
    assert len(scripts) == 1
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", encoding="utf-8") as fh:
        fh.write(scripts[0])
        fh.flush()
        res = subprocess.run([node, "--check", fh.name], capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr


# ---------------------------------------------------------------------------
# 5. Cold-start red-team P1 & P2 regression tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX asyncio subprocess sync-kill test")
def test_terminate_process_group_sync_on_asyncio_subprocess_and_recorded_pgid(tmp_path: Path) -> None:
    pid_file = tmp_path / "async_sync_pids.txt"
    stubborn = _write_exec_script(
        tmp_path / "stubborn_async",
        (
            f"#!{sys.executable}\n"
            "import os, signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
            f"open({str(pid_file)!r}, 'w').write(f'{{os.getpid()}},{{child.pid}}')\n"
            "time.sleep(60)\n"
        ),
    )

    async def _run() -> tuple[int, int]:
        proc = await asyncio.create_subprocess_exec(
            str(stubborn),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        pgid = _resolve_isolated_pgid(proc)
        assert pgid == proc.pid
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            await asyncio.sleep(0.03)
        parent_pid, child_pid = [int(x) for x in pid_file.read_text(encoding="utf-8").split(",")]
        # Calling sync terminator on an asyncio.subprocess.Process MUST NOT raise TypeError
        terminate_process_group_sync(proc, grace_sec=0.2, pgid=pgid)
        await asyncio.wait_for(proc.wait(), timeout=3.0)
        return parent_pid, child_pid

    parent_pid, child_pid = asyncio.run(_run())
    time.sleep(0.15)
    assert not _pid_alive(parent_pid)
    assert not _pid_alive(child_pid)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX orphan grandchild pgid test")
def test_recorded_pgid_kills_surviving_grandchild_after_leader_exits(tmp_path: Path) -> None:
    child_pid_file = tmp_path / "orphan_child.txt"
    leader = _write_exec_script(
        tmp_path / "fast_leader",
        (
            f"#!{sys.executable}\n"
            "import subprocess, sys\n"
            "child = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'],\n"
            "    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
            ")\n"
            f"open({str(child_pid_file)!r}, 'w').write(str(child.pid))\n"
            "sys.exit(0)\n"
        ),
    )

    async def _run() -> int:
        proc = await asyncio.create_subprocess_exec(
            str(leader),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        recorded_pgid = proc.pid
        await asyncio.wait_for(proc.wait(), timeout=5.0)
        assert child_pid_file.is_file()
        child_pid = int(child_pid_file.read_text(encoding="utf-8").strip())
        assert _pid_alive(child_pid)
        # Leader is already dead & reaped; recorded_pgid MUST still kill surviving grandchild
        await terminate_process_group_async(proc, grace_sec=0.2, pgid=recorded_pgid)
        return child_pid

    child_pid = asyncio.run(_run())
    time.sleep(0.15)
    assert not _pid_alive(child_pid)


def test_task_pending_never_locks_on_closed_loop_schedule_error_or_cancel(
    tmp_path: Path, monkeypatch
) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    spec = {
        "prompt": "测试任务",
        "mode": "readonly",
        "mode_label": "只读查找/分析",
        "model": "gemini-4-hydrogen-medium",
        "timeout_sec": 30,
        "machine_name": "Mac",
        "agy_bin": "",
        "fresh_session": False,
    }

    # 1) call_soon_threadsafe raises RuntimeError -> resets _task_pending
    class _FailingLoop:
        def is_closed(self) -> bool:
            return False

        def is_running(self) -> bool:
            return True

        def call_soon_threadsafe(self, fn):
            raise RuntimeError("Event loop is closed")

    mon.feishu._main_loop = _FailingLoop()  # type: ignore[assignment]
    ok, msg = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
    assert ok is False
    assert "事件循环" in msg
    assert mon.feishu._task_pending is False
    assert mon.feishu.get_active_task_summary() is None

    # 2) create_task raises RuntimeError inside _schedule -> resets _task_pending
    scheduled_cbs: list = []

    class _CreateTaskFailsLoop:
        def is_closed(self) -> bool:
            return False

        def is_running(self) -> bool:
            return True

        def call_soon_threadsafe(self, fn):
            scheduled_cbs.append(fn)

        def create_task(self, coro):
            coro.close()
            raise RuntimeError("loop shutting down")

    mon.feishu._main_loop = _CreateTaskFailsLoop()  # type: ignore[assignment]
    ok2, _ = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
    assert ok2 is True
    assert len(scheduled_cbs) == 1
    scheduled_cbs.pop()()
    assert mon.feishu._task_pending is False
    assert mon.feishu.get_active_task_summary() is None

    # 3) cancel_active_task when task is None and loop is not running -> resets _task_pending
    class _StoppedLoop:
        def is_closed(self) -> bool:
            return False

        def is_running(self) -> bool:
            return False

        def call_soon_threadsafe(self, fn):
            scheduled_cbs.append(fn)

    mon.feishu._main_loop = _StoppedLoop()  # type: ignore[assignment]
    ok3, _ = mon.feishu._dispatch_agent_task(spec, chat_id="oc_room", open_id="ou_owner")
    assert ok3 is True
    assert mon.feishu._task_pending is True
    c_ok, _ = mon.feishu.cancel_active_task()
    assert c_ok is True
    assert mon.feishu._task_pending is False
    assert mon.feishu.get_active_task_summary() is None


def test_validate_outbound_file_blocks_unc_ads_trailing_dots_spaces_and_new_sensitive_dirs(
    tmp_path: Path, monkeypatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    # UNC paths, NTFS ADS / stray colons, trailing dots and spaces
    for bad in (
        r"\\evil-server\share\notes.txt",
        "//evil-server/share/notes.txt",
        "notes.txt::$DATA",
        "feishu.json:hidden",
        r"C:\Users\demo\file.txt:stream",
        "feishu.json.",
        "notes.txt ",
        "sub./notes.txt",
        ".ssh /id_rsa",
    ):
        valid, err = validate_outbound_file(bad)
        assert valid is None, f"Expected {bad!r} to be blocked"
        assert err

    # New sensitive dirs & shell histories
    for rel in (
        ".gemini/notes.txt",
        ".gemini/antigravity/scratch.md",
        "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles.yaml",
        ".zsh_history",
        ".bash_history",
    ):
        p = fake_home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("sensitive", encoding="utf-8")
        assert validate_outbound_file(str(p))[0] is None, f"Expected {rel} blocked"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX case-insensitive pre-symlink & hardlink tests")
def test_outbound_file_case_insensitive_presymlink_hardlinks_and_safe_open(
    tmp_path: Path, monkeypatch
) -> None:
    fake_home = tmp_path / "HomeDir"
    fake_home.mkdir()
    desktop = fake_home / "Desktop"
    desktop.mkdir()
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    safe_file = desktop / "report.txt"
    safe_file.write_text("report body", encoding="utf-8")

    # 1) Case-mismatched pre-symlink path (e.g. /homedir/.ssh/link -> /HomeDir/Desktop/report.txt on APFS)
    ssh_link = ssh_dir / "link.txt"
    ssh_link.symlink_to(safe_file)
    alt_case_path = str(ssh_link).replace("HomeDir", "homedir")
    # Even if filesystem is case-sensitive and resolve fails, or case-insensitive (macOS APFS) and resolve succeeds,
    # validate_outbound_file MUST block it!
    assert validate_outbound_file(alt_case_path)[0] is None

    # 2) Hardlink (st_nlink > 1) MUST be blocked by both validate_outbound_file and open_validated_outbound_file
    hardlink = desktop / "hardlink.txt"
    os.link(safe_file, hardlink)
    assert validate_outbound_file(str(hardlink))[0] is None
    assert open_validated_outbound_file(str(hardlink))[1] is None
    hardlink.unlink()

    # 3) Normal single-link file opens cleanly via O_NOFOLLOW + fstat
    resolved, fh, err = open_validated_outbound_file(str(safe_file))
    assert resolved == safe_file.resolve()
    assert fh is not None
    assert err == ""
    with fh:
        assert fh.read() == b"report body"

    # 4) Simulated TOCTOU inode swap between validate and fstat MUST be rejected
    real_fstat = os.fstat

    def fake_swapped_fstat(fd: int):
        st = real_fstat(fd)
        return os.stat_result(
            (st.st_mode, st.st_ino + 999999, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime)
        )

    monkeypatch.setattr("ai_net_guard.agy_bridge.os.fstat", fake_swapped_fstat)
    r_swap, fh_swap, err_swap = open_validated_outbound_file(str(safe_file))
    assert r_swap is None
    assert fh_swap is None
    assert "变更" in err_swap


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX argv inspection script test")
def test_cli_fresh_enforces_sandbox_when_allow_exec_mode_is_false(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    fake_agy = _write_exec_script(
        tmp_path / "echo_argv_agy",
        (
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "print(json.dumps({'conversation_id': 'c-arg', 'status': 'SUCCESS', 'response': json.dumps(sys.argv[1:])}))\n"
        ),
    )

    mon.feishu.config.allow_exec_mode = False
    route_res = asyncio.run(
        handle_feishu_command(
            text="cli：排查端口",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert route_res["ok"] is True
    assert route_res["agent_spec"]["mode"] == "cli_fresh"
    assert route_res["agent_spec"]["allow_exec_mode"] is False

    res_sandboxed = asyncio.run(
        run_agy_task(
            prompt="排查端口",
            mode="cli_fresh",
            agy_bin=str(fake_agy),
            timeout_sec=10,
            allow_exec_mode=False,
        )
    )
    assert res_sandboxed.ok is True
    argv_sandboxed = json.loads(res_sandboxed.reply)
    assert "--sandbox" in argv_sandboxed
    assert "--mode" not in argv_sandboxed

    res_auto = asyncio.run(
        run_agy_task(
            prompt="排查端口",
            mode="cli_fresh",
            agy_bin=str(fake_agy),
            timeout_sec=10,
            allow_exec_mode=True,
        )
    )
    assert res_auto.ok is True
    argv_auto = json.loads(res_auto.reply)
    assert "--mode" in argv_auto
    assert "auto" in argv_auto
    assert "--sandbox" not in argv_auto


def test_windows_cmd_wrapper_safety_and_exe_preference(tmp_path: Path, monkeypatch) -> None:
    fake_home = tmp_path / "winhome"
    local_bin = fake_home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    agy_exe = local_bin / "agy.exe"
    agy_cmd = local_bin / "agy.cmd"
    agy_exe.write_text("exe", encoding="utf-8")
    agy_cmd.write_text("@echo off\r\n", encoding="utf-8")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr("ai_net_guard.agy_bridge.shutil.which", lambda _: None)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localapp"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))

    # Native .exe MUST be preferred over .cmd
    assert resolve_agy_bin() == str(agy_exe)

    # Explicitly configured .cmd wrapper MUST be blocked when prompt contains batch metacharacters/newlines
    res = asyncio.run(
        run_agy_task(
            prompt="hello & calc.exe",
            mode="readonly",
            agy_bin=str(agy_cmd),
            timeout_sec=10,
        )
    )
    assert res.ok is False
    assert res.status == "unsafe_cmd_wrapper"
    assert "agy.exe" in res.reply


@pytest.mark.parametrize(
    "blocked_cmd",
    [
        "新对话",
        "取消",
        "任务状态",
        "模型",
        "模型 neon",
        "额度",
        "发文件 ~/notes.txt",
        "外出开启",
        "外出关闭",
        "熄屏",
        "清连接",
        "切节点",
        "帮我查一下最近日志",
    ],
)
def test_empty_whitelist_blocks_everything_except_help_and_status(
    tmp_path: Path, monkeypatch, blocked_cmd: str
) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)
    res = asyncio.run(
        handle_feishu_command(
            text=blocked_cmd,
            sender_open_id="ou_unbound",
            monitor=mon,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert res["ok"] is False
    assert res["authorized"] is False
    assert "ou_unbound" in res["reply"]


def test_empty_whitelist_still_allows_help_and_status_for_binding(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)

    async def fake_diag():
        return {
            "overall_status": "healthy",
            "summary": "正常",
            "current_node": "SG-1",
            "exit_country": "SG",
            "exit_ip": "1.1.1.1",
            "log_summary": {"stream_retry_count": 0, "terminal_error_count": 0},
        }

    monkeypatch.setattr(mon, "diagnose_antigravity", fake_diag)

    h = asyncio.run(
        handle_feishu_command(
            text="帮助",
            sender_open_id="ou_unbound",
            monitor=mon,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert h["ok"] is True
    assert h["authorized"] is True

    s = asyncio.run(
        handle_feishu_command(
            text="状态",
            sender_open_id="ou_unbound",
            monitor=mon,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert s["ok"] is True
    assert s["authorized"] is True
    assert "ou_unbound" in s["reply"]


def test_windows_taskkill_tree_fallback_invoked_on_nt(monkeypatch) -> None:
    recorded_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        recorded_cmds.append(list(cmd))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("ai_net_guard.agy_bridge.os.name", "nt")
    monkeypatch.setattr("ai_net_guard.agy_bridge.sys.platform", "win32")
    monkeypatch.setattr("ai_net_guard.agy_bridge.subprocess.run", fake_run)

    class _FakeSyncWinProc:
        pid = 4242
        returncode = None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            self.returncode = 1

        def wait(self, timeout: float | None = None):
            if self.returncode is None:
                raise subprocess.TimeoutExpired(cmd=["agy.exe"], timeout=timeout or 0.1)
            return self.returncode

    terminate_process_group_sync(_FakeSyncWinProc(), grace_sec=0.05)
    assert ["taskkill", "/F", "/T", "/PID", "4242"] in recorded_cmds

    recorded_cmds.clear()

    class _FakeAsyncWinProc:
        pid = 5353
        returncode = None

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            self.returncode = 1

        async def wait(self):
            if self.returncode is None:
                await asyncio.sleep(5.0)
            return self.returncode

    asyncio.run(terminate_process_group_async(_FakeAsyncWinProc(), grace_sec=0.05))
    assert ["taskkill", "/F", "/T", "/PID", "5353"] in recorded_cmds


def test_display_off_and_outing_stop_do_not_hijack_natural_language(tmp_path: Path, monkeypatch) -> None:
    mon = _make_monitor(tmp_path, monkeypatch)

    for nl in (
        "帮我分析一下昨晚熄屏后为什么断流",
        "查一下代码里停止托管的逻辑在哪里",
        "外出关闭失败是什么原因",
    ):
        res = asyncio.run(
            handle_feishu_command(
                text=nl,
                sender_open_id="ou_owner",
                monitor=mon,
                allowed_open_ids=["ou_owner"],
                enforce_whitelist=True,
            )
        )
        assert res["route"] == "agent", f"Expected {nl!r} to route to agent, not builtin"

    # Exact quick commands still hit builtin
    monkeypatch.setattr(mon.outing, "display_sleep_now", lambda: (True, "已熄屏"))
    monkeypatch.setattr(sys, "platform", "darwin")
    exact_off = asyncio.run(
        handle_feishu_command(
            text="熄屏",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert exact_off["route"] == "builtin"
    assert exact_off["ok"] is True

    exact_stop = asyncio.run(
        handle_feishu_command(
            text="停止托管",
            sender_open_id="ou_owner",
            monitor=mon,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert exact_stop["route"] == "builtin"
    assert exact_stop["ok"] is True


def test_split_feishu_chunks_no_leading_space_and_honors_small_max_chars() -> None:
    spaced = "alpha beta gamma delta epsilon zeta eta theta iota kappa"
    chunks = split_feishu_chunks(spaced, max_chars=26, max_chunks=4)
    assert len(chunks) >= 2
    for chunk in chunks:
        assert len(chunk) <= 26
        body = chunk.split("\n", 1)[1] if "\n" in chunk else chunk
        assert not body.startswith(" ")

    # Tiny max_chars (< 40) MUST strictly obey max_chars without silently expanding to 40
    tiny = split_feishu_chunks("0123456789abcdefghij", max_chars=8, max_chunks=4)
    assert len(tiny) == 3
    assert all(len(c) <= 8 for c in tiny)
    assert "".join(tiny) == "0123456789abcdefghij"
