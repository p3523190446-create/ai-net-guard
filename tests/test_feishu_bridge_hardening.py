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
    format_mobile_reply,
    parse_agy_json_output,
    run_agy_task,
    split_feishu_chunks,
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
