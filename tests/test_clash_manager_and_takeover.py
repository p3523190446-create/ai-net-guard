"""Unit and API tests for AI NetGuard v3.0 takeover controls, ClashVergeManager, and 3-device exports."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import yaml
from fastapi.testclient import TestClient

from ai_net_guard.clash_manager import (
    ClashVergeManager,
    normalize_domain_list,
    parse_whitelist_import,
)
from ai_net_guard.config import AppConfig, load_allowed_nodes
from ai_net_guard.mihomo import MihomoClient, node_exit_family
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.server import create_app


def _make_fake_clash_env(tmp_path: Path) -> tuple[AppConfig, Path, Path, Path]:
    clash_dir = tmp_path / "clash"
    profiles_dir = clash_dir / "profiles"
    profiles_dir.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)

    # Minimal config.yaml preserving chassis fields
    (clash_dir / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "mode": "rule",
                "mixed-port": 7897,
                "allow-lan": False,
                "external-controller": "127.0.0.1:9097",
                "external-controller-unix": "/tmp/test-verge.sock",
                "secret": "test-secret",
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (profiles_dir / "Merge.yaml").write_text(
        yaml.safe_dump(
            {
                "profile": {"store-selected": True},
                "sniffer": {"enable": True, "override-destination": True},
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    sub_yaml = {
        "proxies": [
            {"name": "🔒 更多线路需升级套餐", "type": "reject"},
            {"name": "🇸🇬 新加坡 · 优化 · AnyTLS", "type": "anytls", "server": "sg.example.com", "port": 443},
            {"name": "🇯🇵 东京 · 15 · AnyTLS", "type": "anytls", "server": "jp15.example.com", "port": 443},
            {"name": "🇯🇵 东京 · 15 · TCP", "type": "vless", "server": "jp15t.example.com", "port": 443},
            {"name": "🇭🇰 香港 · 06 · TCP", "type": "vless", "server": "hk.example.com", "port": 443},
            {"name": "⚡ 优选 🇯🇵 · 07", "type": "vless", "server": "opt7.example.com", "port": 443},
        ],
        "proxy-groups": [
            {"name": "🌐 节点选择", "type": "select", "proxies": ["🇸🇬 新加坡 · 优化 · AnyTLS"]},
            {"name": "🤖 AI", "type": "select", "proxies": ["🇸🇬 新加坡 · 优化 · AnyTLS"]},
        ],
        "rules": ["DOMAIN-SUFFIX,example.com,🌐 节点选择", "GEOIP,CN,DIRECT", "MATCH,🌐 节点选择"],
    }
    (profiles_dir / "sub1.yaml").write_text(yaml.safe_dump(sub_yaml, allow_unicode=True), encoding="utf-8")
    (clash_dir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {
                "current": "sub1",
                "items": [
                    {
                        "uid": "sub1",
                        "type": "remote",
                        "name": "测试订阅",
                        "file": "sub1.yaml",
                        "url": "https://example.com/s/secret_token_1234567890",
                        "extra": {"upload": 100, "download": 400, "total": 1000, "expire": 1800160942},
                        "updated": int(time.time()),
                    }
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )

    override_js = tmp_path / "clash-ai-override.js"
    repo_js = Path(__file__).resolve().parents[1] / "clash-ai-override.js"
    override_js.write_text(repo_js.read_text(encoding="utf-8"), encoding="utf-8")
    (profiles_dir / "Script.js").write_text(override_js.read_text(encoding="utf-8"), encoding="utf-8")

    wl_file = tmp_path / "good_names.json"
    wl_file.write_text(
        json.dumps(["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 15 · AnyTLS"], ensure_ascii=False),
        encoding="utf-8",
    )

    cfg = AppConfig(
        mihomo_api="http://127.0.0.1:9097",
        mihomo_secret="test-secret",
        mihomo_group="🎯 出海总控",
        allowed_nodes_file=str(wl_file),
        clash_verge_dir=str(clash_dir),
        managed_parent_groups=["🌐 节点选择", "🤖 AI", "✨ Gemini", "🎬 影音"],
    )
    return cfg, clash_dir, state_dir, override_js


def test_node_exit_family_collapses_opt_clones():
    assert node_exit_family("⚡ 优选 🇯🇵 · 06") == node_exit_family("⚡ 优选 🇯🇵 · 10")
    assert node_exit_family("⚡ 优选 🇯🇵 · 07") == "⚡ 优选 🇯🇵"
    # City-specific nodes keep distinct numbers
    assert node_exit_family("🇯🇵 东京 · 15 · AnyTLS") != node_exit_family("🇯🇵 东京 · 13 · AnyTLS")


def test_parse_whitelist_import_formats():
    assert parse_whitelist_import('["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 15 · AnyTLS"]') == [
        "🇸🇬 新加坡 · 优化 · AnyTLS",
        "🇯🇵 东京 · 15 · AnyTLS",
    ]
    assert parse_whitelist_import('{"clean_nodes": ["A", "B", "A"]}') == ["A", "B"]
    assert parse_whitelist_import("# comment\n- Node A\nNode B,\n") == ["Node A", "Node B"]
    with pytest.raises(ValueError):
        parse_whitelist_import('{"bad": 1}')


def test_normalize_domain_list():
    assert normalize_domain_list([
        "https://HuggingFace.co/models",
        "DOMAIN-SUFFIX,Vercel.com,DIRECT",
        ".example.cn",
        "huggingface.co",
        "bad domain",
    ]) == ["huggingface.co", "vercel.com", "example.cn"]


def test_clash_manager_compile_backup_rollback_and_exports(tmp_path: Path):
    cfg, clash_dir, state_dir, override_js = _make_fake_clash_env(tmp_path)
    mgr = ClashVergeManager(cfg, override_script_path=override_js, clash_dir=clash_dir, state_dir=state_dir)

    overview = mgr.get_profiles_overview()
    assert overview["scripts_in_sync"] is True
    assert overview["active_profile"]["used_pct"] == 50.0
    assert "secret_token_1234567890" not in overview["active_profile"]["url_preview"]

    # Build runtime YAML and verify chassis preservation & unified rules
    yaml_text, stats = mgr.build_runtime_clash_yaml(
        pool_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS", "🇯🇵 东京 · 15 · AnyTLS"],
        custom_direct_domains=["campus.edu.cn"],
        custom_proxy_domains=["huggingface.co"],
    )
    compiled = yaml.safe_load(yaml_text)
    assert compiled["mixed-port"] == 7897
    assert compiled["external-controller"] == "127.0.0.1:9097"
    assert compiled["external-controller-unix"] == "/tmp/test-verge.sock"
    assert compiled["secret"] == "test-secret"
    assert compiled["sniffer"]["enable"] is True
    assert stats["pool_count"] == 2
    assert stats["emergency_count"] >= 4
    group_names = [g["name"] for g in compiled["proxy-groups"]]
    assert "🎯 出海总控" in group_names
    assert "🛟 全量应急（人工直选）" in group_names
    assert "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" in compiled["rules"]
    assert "DOMAIN,example.com,DIRECT" in compiled["rules"]
    assert "DOMAIN-SUFFIX,campus.edu.cn,DIRECT" in compiled["rules"]
    assert "DOMAIN-SUFFIX,huggingface.co,🎯 出海总控" in compiled["rules"]

    # Verify marker-block update + backup + rollback
    with patch.object(MihomoClient, "reload_config", new=AsyncMock(return_value=(True, "ok"))), \
         patch.object(MihomoClient, "close_all_connections", new=AsyncMock(return_value=True)):
        res = asyncio.run(
            mgr.save_pool_and_apply(
                pool_nodes=["🇸🇬 新加坡 · 优化 · AnyTLS"],
                custom_direct_domains=["campus.edu.cn"],
                custom_proxy_domains=["huggingface.co"],
            )
        )
        assert res["ok"] is True
        assert load_allowed_nodes(cfg.allowed_nodes_file) == ["🇸🇬 新加坡 · 优化 · AnyTLS"]
        repo_js_text = override_js.read_text(encoding="utf-8")
        clash_js_text = (clash_dir / "profiles" / "Script.js").read_text(encoding="utf-8")
        assert "campus.edu.cn" in repo_js_text
        assert "huggingface.co" in clash_js_text
        # Local managed_parent_groups MUST be injected ONLY into Clash Verge Script.js, NEVER into repo template
        assert "🌐 节点选择" not in repo_js_text
        assert "🌐 节点选择" in clash_js_text
        assert mgr.get_profiles_overview()["scripts_in_sync"] is True

        # Exports check (including sanitized Shadowrocket template)
        sr_public = mgr.export_shadowrocket_conf(include_subscription_url=False)
        assert "<YOUR_SUBSCRIPTION_URL>" in sr_public
        assert "secret_token_1234567890" not in sr_public
        assert "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP" in sr_public

        sr_private = mgr.export_shadowrocket_conf(include_subscription_url=True)
        assert "secret_token_1234567890" in sr_private

        cm_yaml = yaml.safe_load(mgr.export_clash_mi_yaml())
        assert cm_yaml["external-controller"] == "127.0.0.1:9090"
        assert [p["name"] for p in cm_yaml["proxies"]] == ["🇸🇬 新加坡 · 优化 · AnyTLS"]

        # Rollback restores previous 2-node whitelist
        rb = asyncio.run(mgr.rollback_backup(res["backup_id"]))
        assert rb["ok"] is True
        assert load_allowed_nodes(cfg.allowed_nodes_file) == [
            "🇸🇬 新加坡 · 优化 · AnyTLS",
            "🇯🇵 东京 · 15 · AnyTLS",
        ]


def test_import_local_yaml_validation(tmp_path: Path):
    cfg, clash_dir, state_dir, override_js = _make_fake_clash_env(tmp_path)
    mgr = ClashVergeManager(cfg, override_script_path=override_js, clash_dir=clash_dir, state_dir=state_dir)

    with pytest.raises(ValueError):
        asyncio.run(mgr.import_subscription_yaml("foo: bar", name="invalid", reload_mihomo=False))

    valid_yaml = yaml.safe_dump(
        {"proxies": [{"name": "🇯🇵 东京 · 15 · AnyTLS", "type": "anytls", "server": "a.b", "port": 443}]},
        allow_unicode=True,
    )
    res = asyncio.run(mgr.import_subscription_yaml(valid_yaml, name="本地测试", reload_mihomo=False))
    assert res["ok"] is True
    assert res["proxy_count"] == 1


def test_import_subscription_url_auto_directs_hostname(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    cfg, clash_dir, state_dir, override_js = _make_fake_clash_env(tmp_path)
    mgr = ClashVergeManager(cfg, override_script_path=override_js, clash_dir=clash_dir, state_dir=state_dir)

    sub_yaml = yaml.safe_dump(
        {"proxies": [{"name": "🇸🇬 SG-01 · AnyTLS", "type": "anytls", "server": "sg.example.net", "port": 443}]},
        allow_unicode=True,
    )
    with patch.object(
        ClashVergeManager,
        "_fetch_subscription_text",
        new=AsyncMock(return_value=(sub_yaml, {"upload": 1, "download": 2, "total": 100})),
    ):
        res = asyncio.run(
            mgr.import_subscription_url(
                url="https://sub.custom-provider.example/link/abc123",
                name="自定义机场",
                activate=True,
                reload_mihomo=False,
            )
        )
    assert res["ok"] is True
    assert res["subscription_direct_host"] == "sub.custom-provider.example"
    # MUST NOT persist subscription hostname into config.custom_direct_domains (prevents leaking into public exports)
    assert "sub.custom-provider.example" not in cfg.custom_direct_domains
    compiled = yaml.safe_load((clash_dir / "clash-verge.yaml").read_text(encoding="utf-8"))
    assert "DOMAIN,sub.custom-provider.example,DIRECT" in compiled["rules"]
    assert "sub.custom-provider.example" not in mgr.export_shadowrocket_conf(include_subscription_url=False)
    assert "DOMAIN,sub.custom-provider.example,DIRECT" in mgr.export_shadowrocket_conf(include_subscription_url=True)


def test_monitor_reset_anti_ban_and_quarantine(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    mon = NetworkMonitor(config=AppConfig())
    mon._record_auto_heal("test", "node-1")
    mon._record_auto_heal("test", "node-2")
    assert mon.get_anti_ban_status()["heals_today"] == 2

    res = mon.reset_anti_ban()
    assert res["ok"] is True
    assert mon.get_anti_ban_status()["heals_today"] == 0
    assert mon.get_anti_ban_status()["allowed"] is True

    mon._quarantine_current_family("⚡ 优选 🇯🇵 · 07")
    mon.cn_blocked_nodes.add("bad-cn-node")
    qres = mon.clear_quarantine(include_cn=True)
    assert qres["cleared_families"] == 1
    assert qres["cleared_cn"] == 1
    assert mon.cn_blocked_nodes == set()


def test_server_new_endpoints(tmp_path: Path, monkeypatch):
    cfg, _clash_dir, state_dir, override_js = _make_fake_clash_env(tmp_path)
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(state_dir))

    app = create_app(config=cfg, start_monitor=False)
    app.state.clash_manager.override_script_path = override_js
    client = TestClient(app)

    # Anti-ban reset & quarantine clear
    assert client.post("/api/anti-ban/reset").status_code == 200
    assert client.post("/api/quarantine/clear", json={"include_cn": True}).status_code == 200

    # Manual lock toggle via /api/config
    r = client.post("/api/config", json={"manual_lock": True})
    assert r.status_code == 200
    assert r.json()["manual_lock"] is True

    # Profiles & pool GET
    rp = client.get("/api/clash/profiles")
    assert rp.status_code == 200
    assert rp.json()["active_profile"]["name"] == "测试订阅"

    rpool = client.get("/api/clash/pool")
    assert rpool.status_code == 200
    assert rpool.json()["whitelist_count"] == 2

    # Exports
    assert client.get("/api/export/clash-script").status_code == 200
    assert client.get("/api/export/clash-mi").status_code == 200
    assert client.get("/api/export/shadowrocket").status_code == 200
    assert client.get("/api/export/whitelist").status_code == 200
    assert client.get("/api/export/unknown").status_code == 404

    # Whitelist import (non-sync mode)
    rw = client.post("/api/geo-whitelist/import", json={"raw_text": '["Node X", "Node Y"]', "sync_to_clash": False})
    assert rw.status_code == 200
    assert rw.json()["count"] == 2


def test_reload_config_safe_paths_fallback(tmp_path: Path):
    cfg_file = tmp_path / "clash-verge.yaml"
    cfg_file.write_text("mixed-port: 7897\n", encoding="utf-8")

    client = MihomoClient(api_url="http://127.0.0.1:9097", secret="sec")
    calls: list[dict] = []

    class FakeResp:
        def __init__(self, status_code: int, text: str = ""):
            self.status_code = status_code
            self.text = text

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def put(self, url, params=None, json=None, headers=None):
            calls.append({"url": url, "params": params, "json": json})
            if json and "path" in json:
                return FakeResp(400, "path is not subpath of SAFE_PATHS")
            return FakeResp(204, "")

    with patch.object(MihomoClient, "resolve_api_url", new=AsyncMock(return_value="http://127.0.0.1:9097")), \
         patch("ai_net_guard.mihomo.httpx.AsyncClient", FakeAsyncClient):
        ok, msg = asyncio.run(client.reload_config(config_path=str(cfg_file)))
        assert ok is True
        assert "payload" in msg
        assert len(calls) == 2
        assert "path" in calls[0]["json"]
        assert calls[1]["json"]["payload"] == "mixed-port: 7897\n"


def test_guard_pause_and_resume_endpoints_and_system_hooks(tmp_path: Path, monkeypatch):
    cfg, _clash_dir, state_dir, override_js = _make_fake_clash_env(tmp_path)
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(state_dir))

    app = create_app(config=cfg, start_monitor=False)
    app.state.clash_manager.override_script_path = override_js
    client = TestClient(app)

    # Pause without quitting Clash
    rp = client.post("/api/guard/pause", json={"stop_clash": False})
    assert rp.status_code == 200
    assert rp.json()["result"]["guard_paused"] is True
    assert rp.json()["snapshot"]["guard_paused"] is True

    # Antigravity recover & heal_now are blocked while paused
    rrec = client.post("/api/antigravity/recover", json={"reason": "test"})
    assert rrec.status_code == 200
    assert rrec.json()["result"]["ok"] is False
    assert rrec.json()["result"]["paused"] is True

    rheal = client.post("/api/heal")
    assert rheal.status_code == 200
    assert rheal.json()["result"]["paused"] is True

    # Resume without starting Clash
    rr = client.post("/api/guard/resume", json={"start_clash": False})
    assert rr.status_code == 200
    assert rr.json()["result"]["guard_paused"] is False
    assert rr.json()["snapshot"]["guard_paused"] is False

    # Verify stop_clash=True / start_clash=True invoke system helpers cleanly (mocked)
    events: list[tuple[str, bool]] = []
    with patch("ai_net_guard.monitor.sys.platform", "darwin"), \
         patch("ai_net_guard.monitor._set_macos_system_proxy", side_effect=lambda enabled, **kw: events.append(("sysproxy", enabled)) or ["Wi-Fi"]), \
         patch("ai_net_guard.monitor._set_macos_launchctl_proxy_env", side_effect=lambda enabled, **kw: events.append(("env", enabled))), \
         patch("ai_net_guard.monitor._quit_macos_clash_verge", side_effect=lambda: events.append(("quit", True)) or True), \
         patch("ai_net_guard.monitor._launch_macos_clash_verge_bg", side_effect=lambda: events.append(("launch", True)) or True), \
         patch.object(MihomoClient, "probe_endpoint", new=AsyncMock(return_value=None)), \
         patch.object(MihomoClient, "resolve_api_url", new=AsyncMock(return_value="http://127.0.0.1:9097")), \
         patch.object(NetworkMonitor, "check_once", new=AsyncMock()):
        p_res = asyncio.run(app.state.monitor.pause_guard(stop_clash=True))
        assert p_res["ok"] is True
        assert ("sysproxy", False) in events
        assert ("env", False) in events
        assert ("quit", True) in events

        r_res = asyncio.run(app.state.monitor.resume_guard(start_clash=True))
        assert r_res["ok"] is True
        assert r_res["mihomo_ready"] is True
        assert ("launch", True) in events
        assert ("sysproxy", True) in events
        assert ("env", True) in events


