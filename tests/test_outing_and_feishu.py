"""Tests for Outing keep-awake manager, Feishu command bridge, and consolidated guard UI."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from ai_net_guard.config import AppConfig
from ai_net_guard.feishu_bot import handle_feishu_command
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


def test_feishu_router_and_outing_endpoints(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")
    monitor = NetworkMonitor(config=AppConfig(ag_log_path=str(log_file)))
    monitor.outing = OutingManager(state_file=tmp_path / "outing.json", dry_run=True)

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

    help_res = asyncio.run(
        handle_feishu_command(
            text="帮助",
            sender_open_id="ou_owner",
            monitor=monitor,
            allowed_open_ids=["ou_owner"],
            enforce_whitelist=True,
        )
    )
    assert help_res["ok"] is True
    assert "查日志" in help_res["reply"]
    assert "外出开启" in help_res["reply"]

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

        r_fs = client.get("/api/feishu/status")
        assert r_fs.status_code == 200
        assert r_fs.json()["sdk_installed"] is True

        r_home = client.get("/")
        assert r_home.status_code == 200
        html = r_home.text
        assert html.count('class="tab-btn') == 7
        assert 'id="tab-guard"' in html
        assert 'id="sup-timeline-rows"' not in html
        assert 'id="ag-upload-badge"' not in html
        assert "normalizeTab" in html
