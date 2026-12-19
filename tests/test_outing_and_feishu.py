"""Tests for Outing keep-awake manager, Feishu command bridge, and agy CLI bridge."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from ai_net_guard.agy_bridge import (
    _build_wrapped_prompt,
    extract_send_files,
    format_mobile_reply,
    parse_agy_json_output,
    resolve_agy_bin,
    validate_outbound_file,
)
from ai_net_guard.config import AppConfig
from ai_net_guard.feishu_bot import FeishuConfig, handle_feishu_command
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.outing import OutingManager, parse_pmset_custom
from ai_net_guard.server import create_app


def test_parse_pmset_custom_profiles() -> None:
    sample = """Battery Power:
 displaysleep         2
 sleep                1
AC Power:
 displaysleep         10
 sleep                0
"""
    parsed = parse_pmset_custom(sample)
    assert parsed["battery"]["sleep"] == 1
    assert parsed["ac"]["sleep"] == 0
    assert parsed["ac"]["displaysleep"] == 10


def test_outing_manager_lifecycle_and_readiness(tmp_path: Path) -> None:
    mgr = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)
    st0 = mgr.status(
        power_override={
            "ac_connected": False,
            "battery_pct": 25,
            "screen_locked": False,
            "ac_sleep": 0,
            "battery_sleep": 1,
        }
    )
    assert st0["active"] is False
    assert any(c["key"] == "ac" and c["status"] == "fail" for c in st0["readiness_checks"])

    st1 = mgr.start(mode="safe_screen_off", duration_minutes=120)
    assert st1["active"] is True
    assert st1["mode"] == "safe_screen_off"
    assert st1["duration_minutes"] == 120

    st2 = mgr.stop()
    assert st2["active"] is False


def test_validate_outbound_file_and_extract(tmp_path: Path, monkeypatch) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    good = fake_home / "notes.txt"
    good.write_text("hello", encoding="utf-8")
    p, err = validate_outbound_file(str(good))
    assert p == good.resolve()
    assert err == ""

    env_file = fake_home / ".env.local"
    env_file.write_text("SECRET=1", encoding="utf-8")
    assert validate_outbound_file(str(env_file))[0] is None

    feishu_cfg = fake_home / ".config" / "ai-net-guard" / "feishu.json"
    feishu_cfg.parent.mkdir(parents=True)
    feishu_cfg.write_text("{}", encoding="utf-8")
    assert validate_outbound_file(str(feishu_cfg))[0] is None

    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir()
    ssh_file = ssh_dir / "config"
    ssh_file.write_text("Host *", encoding="utf-8")
    assert validate_outbound_file(str(ssh_file))[0] is None

    key_file = fake_home / "client.pem"
    key_file.write_text("KEY", encoding="utf-8")
    assert validate_outbound_file(str(key_file))[0] is None

    assert validate_outbound_file(str(outside))[0] is None

    big = fake_home / "big.bin"
    big.write_bytes(b"a" * 100)
    assert validate_outbound_file(str(big), max_bytes=50)[0] is None

    f1 = fake_home / "a.txt"
    f2 = fake_home / "b.txt"
    f3 = fake_home / "c.txt"
    f4 = fake_home / "d.txt"
    for f in (f1, f2, f3, f4):
        f.write_text("ok", encoding="utf-8")

    raw = (
        f"找到了以下文件：\n"
        f"[[SEND_FILE:{f1}]]\n"
        f"[[SEND_FILE:{f2}]]\n"
        f"[[SEND_FILE:{f3}]]\n"
        f"[[SEND_FILE:{f4}]]\n"
        f"[[SEND_FILE:{env_file}]]\n"
    )
    cleaned, files, warnings = extract_send_files(raw)
    assert "SEND_FILE" not in cleaned
    assert len(files) == 3
    assert len(warnings) == 2


def test_parse_agy_json_and_format_mobile_reply() -> None:
    raw = "debug line\n" + '{"conversation_id":"abc-123","status":"SUCCESS","response":"完成","duration_seconds":3.2}'
    parsed = parse_agy_json_output(raw)
    assert parsed["conversation_id"] == "abc-123"
    assert parsed["status"] == "SUCCESS"
    assert parsed["response"] == "完成"

    linked = "参考 [notes.md](file:///tmp/notes.md#L1-L5) 里的内容。"
    assert format_mobile_reply(linked) == "参考 notes.md 里的内容。"
    long_txt = "字" * 4000
    trimmed = format_mobile_reply(long_txt, max_chars=200)
    assert len(trimmed) <= 200
    assert "截断" in trimmed


def test_resolve_agy_bin_posix_and_windows(tmp_path: Path, monkeypatch) -> None:
    fake_home = tmp_path / "home"
    local_bin = fake_home / ".local" / "bin"
    local_bin.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr("ai_net_guard.agy_bridge.shutil.which", lambda _: None)

    monkeypatch.setattr(sys, "platform", "darwin")
    agy_posix = local_bin / "agy"
    agy_posix.write_text("#!/bin/sh\n", encoding="utf-8")
    assert resolve_agy_bin() == str(agy_posix)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    agy_win = local_bin / "agy.exe"
    agy_win.write_text("exe", encoding="utf-8")
    assert resolve_agy_bin() == str(agy_win)

    custom = tmp_path / "custom-agy"
    custom.write_text("bin", encoding="utf-8")
    assert resolve_agy_bin(str(custom)) == str(custom)


def test_feishu_routing_permissions_dedup_and_api(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")
    monitor = NetworkMonitor(config=AppConfig(ag_log_path=str(log_file)))
    monitor.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)

    # Whitelist rejection
    rejected = asyncio.run(
        handle_feishu_command(
            text="状态",
            sender_open_id="ou_stranger",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert rejected["authorized"] is False

    # Empty whitelist blocks Agent route and reports sender Open ID
    blocked_agent = asyncio.run(
        handle_feishu_command(
            text="帮我查一下最近修改的文件",
            sender_open_id="ou_newuser",
            monitor=monitor,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert blocked_agent["authorized"] is False
    assert "ou_newuser" in blocked_agent["reply"]

    # Builtin help preserves legacy assertions
    help_res = asyncio.run(
        handle_feishu_command(
            text="@_user_1 帮助",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert help_res["ok"] is True
    assert help_res["route"] == "builtin"
    assert "查日志" in help_res["reply"]
    assert "外出开启" in help_res["reply"]

    # Long sentence with "查日志" routes to Agent instead of short status dump
    routed_agent = asyncio.run(
        handle_feishu_command(
            text="@_user_1 查日志分析今天为什么断流",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert routed_agent["route"] == "agent"
    assert routed_agent["agent_spec"]["mode"] == "readonly"

    # Deep prefix switches model
    deep_res = asyncio.run(
        handle_feishu_command(
            text="深度: 分析项目架构瓶颈",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert deep_res["route"] == "agent"
    assert deep_res["agent_spec"]["model"] == FeishuConfig().agent_deep_model

    # Exec prefix requires allow_exec_mode
    monitor.feishu.config.allow_exec_mode = False
    exec_denied = asyncio.run(
        handle_feishu_command(
            text="执行: 创建一个测试文件",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert exec_denied["ok"] is False
    assert exec_denied["route"] == "builtin"

    fresh_exec_denied = asyncio.run(
        handle_feishu_command(
            text="新执行: 跑检查",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert fresh_exec_denied["ok"] is False
    assert fresh_exec_denied["route"] == "builtin"

    # cli: / 新分析: routes to cli_fresh with fresh_session=True and deep model
    cli_blocked = asyncio.run(
        handle_feishu_command(
            text="cli: 检查日志",
            sender_open_id="ou_stranger",
            monitor=monitor,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert cli_blocked["authorized"] is False

    cli_res = asyncio.run(
        handle_feishu_command(
            text="cli: 检查日志",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert cli_res["ok"] is True
    assert cli_res["route"] == "agent"
    assert cli_res["agent_spec"]["mode"] == "cli_fresh"
    assert cli_res["agent_spec"]["fresh_session"] is True
    assert cli_res["agent_spec"]["model"] == FeishuConfig().agent_deep_model

    fresh_analysis_res = asyncio.run(
        handle_feishu_command(
            text="新分析: 排查服务端口",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert fresh_analysis_res["route"] == "agent"
    assert fresh_analysis_res["agent_spec"]["mode"] == "cli_fresh"
    assert fresh_analysis_res["agent_spec"]["fresh_session"] is True

    cli_prompt = _build_wrapped_prompt("排查日志", "cli_fresh", "Mac")
    assert "全新独立 CLI 对话" in cli_prompt
    assert "严禁修改、删除或覆盖" in cli_prompt

    monitor.feishu.config.allow_exec_mode = True
    exec_ok = asyncio.run(
        handle_feishu_command(
            text="执行: 创建一个测试文件",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert exec_ok["ok"] is True
    assert exec_ok["route"] == "agent"
    assert exec_ok["agent_spec"]["mode"] == "exec"
    assert exec_ok["agent_spec"]["fresh_session"] is False

    fresh_exec_ok = asyncio.run(
        handle_feishu_command(
            text="新执行: 跑检查",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert fresh_exec_ok["ok"] is True
    assert fresh_exec_ok["route"] == "agent"
    assert fresh_exec_ok["agent_spec"]["mode"] == "exec"
    assert fresh_exec_ok["agent_spec"]["fresh_session"] is True

    # Mobile model view & switch commands
    view_model = asyncio.run(
        handle_feishu_command(
            text="模型",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert view_model["ok"] is True
    assert view_model["route"] == "builtin"
    assert "neon" in view_model["reply"]

    blocked_switch = asyncio.run(
        handle_feishu_command(
            text="模型 neon",
            sender_open_id="ou_newuser",
            monitor=monitor,
            allowed_open_ids=[],
            enforce_whitelist=True,
        )
    )
    assert blocked_switch["authorized"] is False

    set_default = asyncio.run(
        handle_feishu_command(
            text="模型 neon",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert set_default["ok"] is True
    assert monitor.feishu.config.agent_model == "gemini-4-neon-medium"

    set_deep = asyncio.run(
        handle_feishu_command(
            text="模型 深度 neon-h",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert set_deep["ok"] is True
    assert monitor.feishu.config.agent_deep_model == "gemini-4-neon-high"

    # Single-turn model override prefixes
    once_neon = asyncio.run(
        handle_feishu_command(
            text="neon: 分析一下日志",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert once_neon["route"] == "agent"
    assert once_neon["agent_spec"]["model"] == "gemini-4-neon-medium"
    assert once_neon["agent_spec"]["mode"] == "readonly"
    assert once_neon["agent_spec"]["fresh_session"] is False

    once_neon_cli = asyncio.run(
        handle_feishu_command(
            text="neon-h cli: 排查服务端口",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert once_neon_cli["route"] == "agent"
    assert once_neon_cli["agent_spec"]["model"] == "gemini-4-neon-high"
    assert once_neon_cli["agent_spec"]["mode"] == "cli_fresh"
    assert once_neon_cli["agent_spec"]["fresh_session"] is True

    monitor.feishu.config.allow_exec_mode = False
    once_opus_denied = asyncio.run(
        handle_feishu_command(
            text="opus 执行: 跑测试",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert once_opus_denied["ok"] is False

    monitor.feishu.config.allow_exec_mode = True
    once_opus_exec = asyncio.run(
        handle_feishu_command(
            text="opus 执行: 跑测试",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert once_opus_exec["ok"] is True
    assert once_opus_exec["agent_spec"]["model"] == "claude-opus-5-5-medium"
    assert once_opus_exec["agent_spec"]["mode"] == "exec"
    assert once_opus_exec["agent_spec"]["fresh_session"] is False

    once_opus_fresh_exec = asyncio.run(
        handle_feishu_command(
            text="opus 新执行: 跑测试",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert once_opus_fresh_exec["ok"] is True
    assert once_opus_fresh_exec["agent_spec"]["mode"] == "exec"
    assert once_opus_fresh_exec["agent_spec"]["fresh_session"] is True

    # Message ID deduplication
    assert monitor.feishu._is_duplicate_message("om_1") is False
    assert monitor.feishu._is_duplicate_message("om_1") is True
    assert monitor.feishu._is_duplicate_message("om_2") is False

    app = create_app(config=AppConfig(ag_log_path=str(log_file)), start_monitor=False)
    app.state.monitor.outing = OutingManager(state_file=tmp_path / "outing2.json", dry_run=True)
    with TestClient(app) as client:
        with patch(
            "ai_net_guard.outing.get_power_telemetry",
            return_value={"ac_connected": True, "battery_pct": 100, "screen_locked": False},
        ):
            r_start = client.post("/api/outing/start", json={"mode": "safe_screen_off", "duration_minutes": 60})
            assert r_start.status_code == 200
            assert r_start.json()["active"] is True
            r_stop = client.post("/api/outing/stop")
            assert r_stop.status_code == 200
            assert r_stop.json()["active"] is False

        r_cfg = client.post(
            "/api/feishu/config",
            json={"machine_name": "TestMac", "agent_enabled": True, "allow_exec_mode": True},
        )
        assert r_cfg.status_code == 200
        assert r_cfg.json()["machine_name"] == "TestMac"

        app.state.monitor.feishu.last_sender_open_id = "ou_tester"
        r_bind = client.post("/api/feishu/bind-last-sender")
        assert r_bind.status_code == 200
        assert r_bind.json()["ok"] is True
        assert "ou_tester" in r_bind.json()["status"]["allowed_open_ids"]

        r_fs = client.get("/api/feishu/status")
        assert r_fs.status_code == 200
        assert r_fs.json()["sdk_installed"] is True

        r_home = client.get("/")
        assert r_home.status_code == 200
        html = r_home.text
        assert html.count('class="tab-btn') == 7
        assert 'id="tab-guard"' in html
        assert 'id="fs-machine-name"' in html
        assert 'id="sup-timeline-rows"' not in html
        assert 'id="ag-upload-badge"' not in html
        assert "normalizeTab" in html
