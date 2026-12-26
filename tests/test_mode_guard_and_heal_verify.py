"""Tests for Mihomo mode guard, auto-repair without anti-ban cost, and post-heal quarantine."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml
from fastapi.testclient import TestClient

from ai_net_guard.clash_manager import ClashVergeManager
from ai_net_guard.config import AppConfig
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


def _make_report(*, healthy: bool = True) -> DiagnosticReport:
    return DiagnosticReport(
        timestamp="2026-12-20 21:00:00",
        overall_status="healthy" if healthy else "broken",
        summary="五步全链路健康" if healthy else "发现后端假死",
        proxy_state=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        exit_check=ExitCheck(
            reachable=healthy,
            ip_1="45.207.158.199" if healthy else "",
            ip_2="45.207.158.199" if healthy else "",
            loc="TW" if healthy else "",
        ),
        probes=[
            ProbeResult("deepseek_direct", "DeepSeek", "direct", "https://api.deepseek.com", True, "ok", 401, 200, ""),
            ProbeResult(
                "antigravity",
                "Antigravity",
                "proxy",
                "https://antigravity.google",
                healthy,
                "ok" if healthy else "fail",
                200 if healthy else 0,
                300 if healthy else 5500,
                "",
            ),
            ProbeResult(
                "gemini_api",
                "Gemini",
                "proxy",
                "https://generativelanguage.googleapis.com",
                healthy,
                "ok" if healthy else "fail",
                404 if healthy else 0,
                300 if healthy else 5500,
                "",
            ),
            ProbeResult(
                "google_204",
                "Google",
                "proxy",
                "https://www.google.com/generate_204",
                healthy,
                "ok" if healthy else "fail",
                204 if healthy else 0,
                250 if healthy else 5500,
                "",
            ),
        ],
        cards={},
        findings=[Finding("ok", "五步全链路全部健康！", "一切正常", "无需操作")]
        if healthy
        else [Finding("critical", "发现后端假死", "端口开着但数据发不出去", "切节点")],
        domestic_ip=DomesticIpInfo(reachable=True, ip="120.230.109.114"),
    )


def test_mihomo_get_status_reads_mode_and_global_node() -> None:
    proxies_payload = {
        "proxies": {
            "GLOBAL": {"type": "Selector", "now": "🇹🇼 台湾 · 01 · TCP", "all": ["🇹🇼 台湾 · 01 · TCP"]},
            "🎯 出海总控": {
                "type": "Selector",
                "now": "🇸🇬 新加坡 · 优化 · AnyTLS",
                "all": ["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS"],
            },
        }
    }

    class _Resp:
        def __init__(self, data: dict) -> None:
            self.status_code = 200
            self._data = data

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._data

    async def fake_get(self, url: str, **kwargs):
        if str(url).endswith("/configs"):
            return _Resp({"mode": "global"})
        return _Resp(proxies_payload)

    client = MihomoClient(api_url="http://127.0.0.1:9097")
    with (
        patch.object(client, "resolve_api_url", AsyncMock(return_value="http://127.0.0.1:9097")),
        patch.object(client, "probe_endpoint", AsyncMock(return_value="v1.19.35")),
        patch("httpx.AsyncClient.get", fake_get),
    ):
        st = asyncio.run(client.get_status(preferred_group="🎯 出海总控"))

    assert st.connected is True
    assert st.mode == "global"
    assert st.global_node == "🇹🇼 台湾 · 01 · TCP"
    assert st.active_group == "🎯 出海总控"
    assert st.current_node == "🇸🇬 新加坡 · 优化 · AnyTLS"


def test_mihomo_get_status_defaults_mode_to_rule_when_absent() -> None:
    class _Resp:
        status_code = 200

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {
                "proxies": {
                    "🎯 出海总控": {
                        "type": "Selector",
                        "now": "🇸🇬 新加坡 · 优化 · AnyTLS",
                        "all": ["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS"],
                    }
                }
            }

    client = MihomoClient(api_url="http://127.0.0.1:9097")
    with (
        patch.object(client, "resolve_api_url", AsyncMock(return_value="http://127.0.0.1:9097")),
        patch.object(client, "probe_endpoint", AsyncMock(return_value="v1.19.35")),
        patch("httpx.AsyncClient.get", AsyncMock(return_value=_Resp())),
    ):
        st = asyncio.run(client.get_status(preferred_group="🎯 出海总控"))

    assert st.connected is True
    assert st.mode == "rule"
    assert st.global_node == ""


def test_mihomo_set_mode_patches_configs_and_closes_connections() -> None:
    client = MihomoClient(api_url="http://127.0.0.1:9097", secret="sec")

    class _PatchResp:
        status_code = 204
        text = ""

    with (
        patch.object(client, "resolve_api_url", AsyncMock(return_value="http://127.0.0.1:9097")),
        patch("httpx.AsyncClient.patch", AsyncMock(return_value=_PatchResp())) as mock_patch,
        patch.object(client, "close_all_connections", AsyncMock(return_value=True)) as mock_close,
    ):
        ok, msg = asyncio.run(client.set_mode("rule", close_connections=True))

    assert ok is True
    assert "RULE" in msg
    mock_patch.assert_awaited_once()
    call_kwargs = mock_patch.await_args.kwargs
    assert call_kwargs["json"] == {"mode": "rule"}
    mock_close.assert_awaited_once()


def test_check_once_auto_heals_global_mode_without_spending_anti_ban(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    cfg = AppConfig(mihomo_group="🎯 出海总控", ag_log_path=str(tmp_path / "missing.log"))
    monitor = NetworkMonitor(config=cfg)

    global_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇸🇬 新加坡 · 优化 · AnyTLS",
        group_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS"],
        mode="global",
        global_node="🇹🇼 台湾 · 01 · TCP",
    )
    rule_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇸🇬 新加坡 · 优化 · AnyTLS",
        group_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS"],
        mode="rule",
        global_node="🇹🇼 台湾 · 01 · TCP",
    )

    with (
        patch(
            "ai_net_guard.monitor.run_full_diagnostics",
            AsyncMock(side_effect=[_make_report(healthy=False), _make_report(healthy=True)]),
        ),
        patch(
            "ai_net_guard.mihomo.MihomoClient.get_status",
            AsyncMock(side_effect=[global_status, rule_status, rule_status]),
        ),
        patch(
            "ai_net_guard.mihomo.MihomoClient.set_mode",
            AsyncMock(return_value=(True, "已将 Clash 运行模式切换为 RULE")),
        ) as mock_set_mode,
        patch("ai_net_guard.mihomo.MihomoClient.test_and_select_best", AsyncMock()) as mock_switch,
    ):
        report = asyncio.run(monitor.check_once(trigger_auto_heal=True))

    mock_set_mode.assert_awaited_once_with("rule", close_connections=True)
    mock_switch.assert_not_awaited()
    assert report.overall_status == "healthy"
    assert monitor.latest_mihomo.mode == "rule"
    assert monitor.get_anti_ban_status()["heals_today"] == 0
    assert monitor.consecutive_failures == 0


def test_check_once_manual_lock_warns_on_global_mode_without_auto_switch(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    cfg = AppConfig(mihomo_group="🎯 出海总控", manual_lock=True, ag_log_path=str(tmp_path / "missing.log"))
    monitor = NetworkMonitor(config=cfg)

    global_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇸🇬 新加坡 · 优化 · AnyTLS",
        group_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS"],
        mode="global",
        global_node="🇹🇼 台湾 · 01 · TCP",
    )

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=_make_report(healthy=True))),
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=global_status)),
        patch("ai_net_guard.mihomo.MihomoClient.set_mode", AsyncMock()) as mock_set_mode,
    ):
        report = asyncio.run(monitor.check_once(trigger_auto_heal=True))

    mock_set_mode.assert_not_awaited()
    assert report.overall_status == "degraded"
    assert any("GLOBAL 全局模式" in f.title for f in report.findings)


def test_probe_heal_quarantines_failing_and_unrecovered_nodes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    cfg = AppConfig(
        mihomo_group="🎯 出海总控",
        fail_threshold=1,
        heal_cooldown_sec=0,
        max_heals_per_hour=5,
        max_heals_per_day=5,
        ag_log_path=str(tmp_path / "missing.log"),
    )
    monitor = NetworkMonitor(config=cfg)

    st_sg = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇸🇬 新加坡 · 优化 · AnyTLS",
        group_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS", "🇺🇸 圣何塞 · 07 · AnyTLS"],
        mode="rule",
    )
    st_jp = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇯🇵 东京 · 13 · AnyTLS",
        group_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 13 · AnyTLS", "🇺🇸 圣何塞 · 07 · AnyTLS"],
        mode="rule",
    )

    seen_excluded_families: list[set[str]] = []

    async def fake_select_best(**kwargs):
        seen_excluded_families.append(set(kwargs.get("excluded_families") or set()))
        if len(seen_excluded_families) == 1:
            return True, "switched to JP", "🇯🇵 东京 · 13 · AnyTLS"
        return True, "switched to US", "🇺🇸 圣何塞 · 07 · AnyTLS"

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=_make_report(healthy=False))),
        patch(
            "ai_net_guard.mihomo.MihomoClient.get_status",
            AsyncMock(side_effect=[st_sg, st_jp, st_jp, st_jp]),
        ),
        patch("ai_net_guard.mihomo.MihomoClient.test_and_select_best", side_effect=fake_select_best),
        patch("ai_net_guard.monitor.send_macos_notification"),
    ):
        asyncio.run(monitor.check_once(trigger_auto_heal=True))
        # First heal failed post-check, so BOTH SG and JP families must now be quarantined
        assert len(monitor._active_quarantined_families()) >= 2
        assert any("复检仍不可用" in ev["message"] for ev in monitor.events)

        asyncio.run(monitor.check_once(trigger_auto_heal=True))
        assert len(seen_excluded_families) == 2
        assert seen_excluded_families[1] >= seen_excluded_families[0]


def test_api_mihomo_mode_endpoint(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    rule_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇸🇬 新加坡 · 优化 · AnyTLS",
        mode="rule",
    )

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=_make_report(healthy=True))),
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=rule_status)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.set_mode",
            AsyncMock(return_value=(True, "已将 Clash 运行模式切换为 RULE")),
        ) as mock_set_mode,
    ):
        app = create_app(config=AppConfig(), start_monitor=False)
        with TestClient(app) as tc:
            resp = tc.post("/api/mihomo/mode", json={"mode": "rule"})
            assert resp.status_code == 200
            body = resp.json()
            assert body["result"]["ok"] is True
            assert body["result"]["mode"] == "rule"
            assert body["snapshot"]["mihomo"]["mode"] == "rule"
            mock_set_mode.assert_awaited_once_with("rule", close_connections=True)


def test_clash_manager_build_runtime_forces_rule_mode(tmp_path: Path) -> None:
    clash_dir = tmp_path / "clash"
    profiles_dir = clash_dir / "profiles"
    profiles_dir.mkdir(parents=True)

    (clash_dir / "config.yaml").write_text(
        yaml.safe_dump({"mode": "global", "mixed-port": 7897}, allow_unicode=True),
        encoding="utf-8",
    )
    (profiles_dir / "sub1.yaml").write_text(
        yaml.safe_dump(
            {
                "proxies": [
                    {"name": "🇸🇬 新加坡 · 优化 · AnyTLS", "type": "anytls", "server": "sg.example.com", "port": 443}
                ],
                "proxy-groups": [{"name": "天机 TIANJI", "type": "select", "proxies": ["🇸🇬 新加坡 · 优化 · AnyTLS"]}],
                "rules": ["MATCH,天机 TIANJI"],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (clash_dir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {"current": "sub1", "items": [{"uid": "sub1", "type": "remote", "file": "sub1.yaml"}]},
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    cfg = AppConfig(clash_verge_dir=str(clash_dir), allowed_nodes_file=str(tmp_path / "missing.json"))
    mgr = ClashVergeManager(config=cfg, override_script_path=tmp_path / "override.js")
    yaml_text, _stats = mgr.build_runtime_clash_yaml()
    compiled = yaml.safe_load(yaml_text)
    assert compiled["mode"] == "rule"
