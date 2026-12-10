"""Tests for Antigravity CN geo-block detection, strict node whitelist, connection closing, and atomic config."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from ai_net_guard.antigravity_watchdog import AntigravityWatchdog
from ai_net_guard.config import (
    AppConfig,
    get_cn_blocked_nodes_path,
    get_config_path,
    load_allowed_nodes,
    load_config,
    save_config,
)
from ai_net_guard.diagnostics import (
    DiagnosticReport,
    DomesticIpInfo,
    ExitCheck,
    Finding,
    ProbeResult,
    ProxyState,
)
from ai_net_guard.mihomo import MihomoClient, MihomoStatus
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.server import create_app

CN_GEO_LINE_1 = (
    "E1201 23:40:01.123456 12345 errorreport.go:307] "
    "PERMISSION_DENIED (code 403): Your location is not eligible for this service at this time. Detected location: CN.\n"
)
CN_GEO_LINE_2 = (
    "W1201 23:40:05.654321 12345 client.go:88] "
    "googleapi: Error 400: User location is not supported for the API use, FAILED_PRECONDITION\n"
)
CN_GEO_LINE_3 = "ERROR: upstream returned status=UNSUPPORTED_LOCATION\n"


def _healthy_report() -> DiagnosticReport:
    return DiagnosticReport(
        timestamp="2026-12-01 23:50:00",
        overall_status="healthy",
        summary="四层网络健康",
        proxy_state=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        exit_check=ExitCheck(reachable=True, ip_1="1.1.1.1", ip_2="1.1.1.1", loc="US", colo="LAX"),
        probes=[
            ProbeResult("deepseek_direct", "DeepSeek", "direct", "https://api.deepseek.com", True, "ok", 401, 200, "正常"),
            ProbeResult("google_204", "Google", "proxy", "https://www.google.com/generate_204", True, "ok", 204, 300, "正常"),
            ProbeResult("antigravity", "Antigravity", "proxy", "https://antigravity.google", True, "ok", 200, 350, "正常"),
            ProbeResult("gemini_api", "Gemini", "proxy", "https://generativelanguage.googleapis.com", True, "ok", 404, 310, "正常"),
        ],
        cards={},
        findings=[Finding("ok", "健康", "一切正常", "无需操作")],
        domestic_ip=DomesticIpInfo(reachable=True, ip="120.0.0.1"),
    )


def test_cn_log_matching_threshold_cooldown_and_geo_blocked_status(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    wd = AntigravityWatchdog(
        log_path=log_file,
        cn_threshold=2,
        cn_heal_enabled=True,
        window_sec=420,
        cooldown_sec=300,
        seek_to_end=False,
    )

    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(CN_GEO_LINE_1)

    res1 = wd.poll(now_mono=100.0)
    assert res1["new_cn_hits"] == 1
    assert res1["recent_cn_count"] == 1
    assert res1["should_heal"] is False
    assert res1["heal_trigger"] == ""
    assert res1["status"]["status"] == "watching"

    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(CN_GEO_LINE_2)

    res2 = wd.poll(now_mono=110.0)
    assert res2["new_cn_hits"] == 1
    assert res2["recent_cn_count"] == 2
    assert res2["should_heal"] is True
    assert res2["heal_trigger"] == "geo_cn"
    assert "CN" in res2["reason"]
    assert res2["status"]["status"] == "geo_blocked"
    assert res2["status"]["cn_threshold"] == 2
    assert res2["status"]["cn_heal_enabled"] is True
    assert res2["status"]["last_cn_time"] != ""
    assert "User location is not supported" in res2["status"]["last_cn_detail"]

    # mark_healed clears both EOF and CN events and enters cooldown
    wd.mark_healed(ok=True, message="已切换", selected_node="🇺🇸 圣何塞 · 07 · AnyTLS", now_mono=110.0)
    assert wd.status_dict(now_mono=120.0)["recent_cn_count"] == 0
    assert wd.status_dict(now_mono=120.0)["status"] == "healthy"

    # During cooldown, even 2 more CN hits should not heal
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(CN_GEO_LINE_3 * 2)

    res3 = wd.poll(now_mono=150.0)
    assert res3["new_cn_hits"] == 2
    assert res3["recent_cn_count"] == 2
    assert res3["in_cooldown"] is True
    assert res3["should_heal"] is False
    assert res3["heal_trigger"] == ""
    assert res3["status"]["status"] == "geo_blocked"

    # When disabled, poll returns expected CN keys safely
    wd.update_settings(enabled=False)
    res_disabled = wd.poll(now_mono=500.0)
    assert res_disabled["new_cn_hits"] == 0
    assert res_disabled["recent_cn_count"] == 2
    assert res_disabled["heal_trigger"] == ""
    assert res_disabled["should_heal"] is False
    assert res_disabled["status"]["status"] == "disabled"


def test_strict_whitelist_blocks_non_whitelisted_fallback_and_excludes_blocked() -> None:
    client = MihomoClient(api_url="http://127.0.0.1:9097")
    fake_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🤖 AI-稳定池",
        current_node="🇯🇵 东京 · 01",
        group_nodes=["🇯🇵 东京 · 01", "🇸🇬 新加坡 · 02", "🇺🇸 圣何塞 · 07 · AnyTLS"],
    )

    # 1) Strict whitelist with no matching candidates in group -> must refuse to switch
    with (
        patch.object(client, "get_status", AsyncMock(return_value=fake_status)),
        patch.object(client, "fetch_proxies_map", AsyncMock(return_value={})),
        patch.object(client, "test_node_delay", AsyncMock(return_value=120)) as mock_delay,
        patch.object(client, "switch_node", AsyncMock(return_value=(True, "ok"))) as mock_switch,
        patch.object(client, "close_all_connections", AsyncMock(return_value=True)) as mock_close,
    ):
        ok, msg, chosen = asyncio.run(
            client.test_and_select_best(
                allowed_nodes={"🇩🇪 德国 · 02 · AnyTLS"},
                strict_whitelist=True,
            )
        )
    assert ok is False
    assert chosen is None
    assert "白名单内无可用候选节点" in msg
    mock_delay.assert_not_awaited()
    mock_switch.assert_not_awaited()
    mock_close.assert_not_awaited()

    # 2) Strict whitelist with empty allowed_nodes set -> must also refuse to switch
    with (
        patch.object(client, "get_status", AsyncMock(return_value=fake_status)),
        patch.object(client, "fetch_proxies_map", AsyncMock(return_value={})),
        patch.object(client, "switch_node", AsyncMock(return_value=(True, "ok"))) as mock_switch,
    ):
        ok_empty, _msg_empty, chosen_empty = asyncio.run(
            client.test_and_select_best(allowed_nodes=set(), strict_whitelist=True)
        )
    assert ok_empty is False
    assert chosen_empty is None
    mock_switch.assert_not_awaited()

    # 3) Whitelist + excluded_nodes: excluded node skipped, remaining whitelisted node selected, connections closed
    probed: list[str] = []

    async def fake_delay(node: str, **kwargs):
        probed.append(node)
        return {"🇺🇸 圣何塞 · 07 · AnyTLS": 150, "🇸🇬 新加坡 · 02": 90}.get(node)

    with (
        patch.object(client, "get_status", AsyncMock(return_value=fake_status)),
        patch.object(client, "fetch_proxies_map", AsyncMock(return_value={})),
        patch.object(client, "test_node_delay", side_effect=fake_delay),
        patch.object(client, "switch_node", AsyncMock(return_value=(True, "已切换"))) as mock_switch,
        patch.object(client, "close_all_connections", AsyncMock(return_value=True)) as mock_close,
    ):
        ok2, _msg2, chosen2 = asyncio.run(
            client.test_and_select_best(
                allowed_nodes={"🇸🇬 新加坡 · 02", "🇺🇸 圣何塞 · 07 · AnyTLS"},
                excluded_nodes={"🇸🇬 新加坡 · 02"},
                strict_whitelist=True,
                close_connections=True,
            )
        )
    assert ok2 is True
    assert chosen2 == "🇺🇸 圣何塞 · 07 · AnyTLS"
    assert probed == ["🇺🇸 圣何塞 · 07 · AnyTLS"]
    mock_switch.assert_awaited_once_with("🤖 AI-稳定池", "🇺🇸 圣何塞 · 07 · AnyTLS")
    mock_close.assert_awaited_once()


def test_close_all_connections_and_switch_node_flag() -> None:
    client = MihomoClient(api_url="http://127.0.0.1:9097", secret="sec")

    class _FakeResp:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code
            self.text = ""

    with (
        patch.object(client, "resolve_api_url", AsyncMock(return_value="http://127.0.0.1:9097")),
        patch("httpx.AsyncClient.put", AsyncMock(return_value=_FakeResp(204))) as mock_put,
        patch("httpx.AsyncClient.delete", AsyncMock(return_value=_FakeResp(204))) as mock_delete,
    ):
        ok, _msg = asyncio.run(client.switch_node("🤖 AI-稳定池", "🇺🇸 圣何塞 · 07 · AnyTLS", close_connections=True))

    assert ok is True
    mock_put.assert_awaited_once()
    mock_delete.assert_awaited_once()
    assert mock_delete.await_args.args[0] == "http://127.0.0.1:9097/connections"
    assert mock_delete.await_args.kwargs["headers"] == {"Authorization": "Bearer sec"}


def test_cn_blocked_nodes_persistence_and_exclusion(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    whitelist_file = tmp_path / "good_names.json"
    whitelist_file.write_text(json.dumps(["🇯🇵 东京 · 01", "🇺🇸 圣何塞 · 07 · AnyTLS"]), encoding="utf-8")

    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    cfg = AppConfig(
        ag_log_path=str(log_file),
        ag_cn_threshold=2,
        ag_cn_heal_enabled=True,
        allowed_nodes_file=str(whitelist_file),
        strict_whitelist=True,
    )
    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🤖 AI-稳定池",
        current_node="🇯🇵 东京 · 01",
        group_nodes=["🇯🇵 东京 · 01", "🇺🇸 圣何塞 · 07 · AnyTLS"],
    )

    monitor = NetworkMonitor(config=cfg)
    log_file.write_text(CN_GEO_LINE_1 + CN_GEO_LINE_2, encoding="utf-8")

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=_healthy_report())),
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.test_and_select_best",
            AsyncMock(return_value=(True, "已切换", "🇺🇸 圣何塞 · 07 · AnyTLS")),
        ) as mock_select,
        patch("ai_net_guard.monitor.send_macos_notification"),
    ):
        asyncio.run(monitor.check_once(trigger_auto_heal=True))

    assert "🇯🇵 东京 · 01" in monitor.cn_blocked_nodes
    mock_select.assert_awaited_once()
    kwargs = mock_select.await_args.kwargs
    assert kwargs["allowed_nodes"] == {"🇯🇵 东京 · 01", "🇺🇸 圣何塞 · 07 · AnyTLS"}
    assert "🇯🇵 东京 · 01" in kwargs["excluded_nodes"]
    assert kwargs["strict_whitelist"] is True
    assert kwargs["close_connections"] is True

    # Persisted to state file and reloaded by a new NetworkMonitor instance
    blocked_path = get_cn_blocked_nodes_path()
    assert blocked_path.exists()
    assert json.loads(blocked_path.read_text(encoding="utf-8")) == ["🇯🇵 东京 · 01"]

    reloaded = NetworkMonitor(config=cfg)
    assert reloaded.cn_blocked_nodes == {"🇯🇵 东京 · 01"}


def test_atomic_save_config_and_load_allowed_nodes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    cfg_false = AppConfig(auto_heal=False, ag_watchdog_enabled=False, ag_cn_threshold=3, strict_whitelist=False)
    save_config(cfg_false)
    loaded1 = load_config()
    assert loaded1.auto_heal is False
    assert loaded1.ag_watchdog_enabled is False
    assert loaded1.ag_cn_threshold == 3
    assert loaded1.strict_whitelist is False

    cfg_true = AppConfig(auto_heal=True, ag_watchdog_enabled=True)
    save_config(cfg_true)
    loaded2 = load_config()
    assert loaded2.auto_heal is True
    assert loaded2.ag_watchdog_enabled is True
    # Ensure no leftover .tmp files in config dir
    tmp_leftovers = list(get_config_path().parent.glob("*.tmp"))
    assert tmp_leftovers == []

    # load_allowed_nodes edge cases
    assert load_allowed_nodes("") == []
    assert load_allowed_nodes(str(tmp_path / "missing.json")) == []
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert load_allowed_nodes(str(bad_json)) == []
    mixed_json = tmp_path / "mixed.json"
    mixed_json.write_text(json.dumps(["node-a", "", "  ", 123, "node-b"]), encoding="utf-8")
    assert load_allowed_nodes(str(mixed_json)) == ["node-a", "node-b"]


def test_geo_whitelist_http_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    whitelist_file = tmp_path / "good_names.json"
    whitelist_file.write_text(json.dumps(["🇺🇸 圣何塞 · 07 · AnyTLS", "🇸🇬 新加坡 · 家宽 · 02 · AnyTLS"]), encoding="utf-8")

    # Pre-seed runtime cn_blocked_nodes.json
    get_cn_blocked_nodes_path().write_text(json.dumps(["🇯🇵 东京 · 01"]), encoding="utf-8")

    cfg = AppConfig(
        ag_log_path=str(tmp_path / "missing.log"),
        allowed_nodes_file=str(whitelist_file),
        strict_whitelist=True,
    )
    app = create_app(config=cfg, start_monitor=False)

    with TestClient(app) as tc:
        resp = tc.get("/api/geo-whitelist")
        assert resp.status_code == 200
        data = resp.json()
        assert data["allowed_nodes_file"] == str(whitelist_file)
        assert data["strict_whitelist"] is True
        assert data["whitelist_count"] == 2
        assert data["allowed_nodes"] == ["🇺🇸 圣何塞 · 07 · AnyTLS", "🇸🇬 新加坡 · 家宽 · 02 · AnyTLS"]
        assert data["cn_blocked_nodes"] == ["🇯🇵 东京 · 01"]

        # Update config via /api/config
        cfg_resp = tc.post(
            "/api/config",
            json={"ag_cn_threshold": 3, "ag_cn_heal_enabled": False, "strict_whitelist": False},
        )
        assert cfg_resp.status_code == 200
        snap = cfg_resp.json()
        assert snap["config"]["ag_cn_threshold"] == 3
        assert snap["config"]["ag_cn_heal_enabled"] is False
        assert snap["config"]["strict_whitelist"] is False
        assert snap["whitelist_count"] == 2
        assert snap["cn_blocked_nodes"] == ["🇯🇵 东京 · 01"]

        # Clear CN blocked cache
        del_resp = tc.delete("/api/geo-whitelist/blocked")
        assert del_resp.status_code == 200
        del_data = del_resp.json()
        assert del_data["ok"] is True
        assert del_data["cleared"] == 1
        assert del_data["cn_blocked_nodes"] == []
        assert del_data["snapshot"]["cn_blocked_nodes"] == []

        resp_after = tc.get("/api/geo-whitelist")
        assert resp_after.status_code == 200
        assert resp_after.json()["cn_blocked_nodes"] == []
