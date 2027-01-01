"""Tests for Antigravity high-threshold silent watchdog and HTTP endpoints."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from ai_net_guard.antigravity_watchdog import AntigravityWatchdog
from ai_net_guard.config import AppConfig
from ai_net_guard.diagnostics import (
    DiagnosticReport,
    ExitCheck,
    Finding,
    ProbeResult,
    ProxyState,
)
from ai_net_guard.mihomo import MihomoStatus
from ai_net_guard.monitor import NetworkMonitor
from ai_net_guard.server import create_app

RETRY_EOF_LINE = (
    "ERROR: logging before google.Init: I1123 18:23:07.690470  617488 run.go:316] "
    "Run: attempt 2 failed (stream reading error: unexpected EOF), retrying in 5.09s\n"
)
TERMINAL_EOF_LINE = (
    "ERROR: logging before google.Init: E1123 18:09:53.546349  573762 errorreport.go:307] "
    "agent executor error: generating and executing: stream reading error: unexpected EOF\n"
)


def _healthy_report() -> DiagnosticReport:
    return DiagnosticReport(
        timestamp="2026-11-23 19:50:00",
        overall_status="healthy",
        summary="四层网络健康",
        proxy_state=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        exit_check=ExitCheck(reachable=True, ip_1="1.1.1.1", ip_2="1.1.1.1", loc="JP", colo="NRT"),
        probes=[
            ProbeResult("deepseek_direct", "DeepSeek", "direct", "https://api.deepseek.com", True, "ok", 401, 200, "正常"),
            ProbeResult("google_204", "Google", "proxy", "https://www.google.com/generate_204", True, "ok", 204, 300, "正常"),
            ProbeResult("antigravity", "Antigravity", "proxy", "https://antigravity.google", True, "ok", 200, 350, "正常"),
            ProbeResult("gemini_api", "Gemini", "proxy", "https://generativelanguage.googleapis.com", True, "ok", 404, 310, "正常"),
        ],
        cards={},
        findings=[Finding("ok", "健康", "一切正常", "无需操作")],
    )


def test_seek_to_end_ignores_historical_eofs(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text(RETRY_EOF_LINE * 6 + TERMINAL_EOF_LINE, encoding="utf-8")

    wd = AntigravityWatchdog(log_path=log_file, seek_to_end=True)
    res = wd.poll(now_mono=100.0)
    assert res["new_eofs"] == 0
    assert res["should_heal"] is False
    assert res["recent_eof_count"] == 0
    assert res["status"]["status"] == "healthy"


def test_threshold_and_terminal_and_cooldown(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    wd = AntigravityWatchdog(
        log_path=log_file,
        eof_threshold=4,
        window_sec=420,
        cooldown_sec=300,
        seek_to_end=False,
    )

    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(RETRY_EOF_LINE * 3)

    res1 = wd.poll(now_mono=100.0)
    assert res1["new_eofs"] == 3
    assert res1["recent_eof_count"] == 3
    assert res1["should_heal"] is False
    assert res1["status"]["status"] == "watching"

    # 4th EOF within window crosses threshold
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(RETRY_EOF_LINE)

    res2 = wd.poll(now_mono=150.0)
    assert res2["new_eofs"] == 1
    assert res2["recent_eof_count"] == 4
    assert res2["should_heal"] is True
    assert res2["status"]["status"] == "stalled"

    # Enter cooldown after heal attempt
    wd.mark_healed(ok=True, message="已切换", selected_node="日本 JP-02", now_mono=150.0)
    assert wd.total_heals == 1
    assert wd.status_dict(now_mono=200.0)["cooldown_remaining_sec"] == 250

    # Even terminal EOF should be debounced during cooldown
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(TERMINAL_EOF_LINE)

    res3 = wd.poll(now_mono=200.0)
    assert res3["in_cooldown"] is True
    assert res3["should_heal"] is False

    # After cooldown expires, terminal error triggers immediately
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(TERMINAL_EOF_LINE)

    res4 = wd.poll(now_mono=460.0)
    assert res4["in_cooldown"] is False
    assert res4["saw_terminal_error"] is True
    assert res4["should_heal"] is True


def test_log_truncation_and_rotation_reset(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("info line 1\ninfo line 2\n" + RETRY_EOF_LINE * 2, encoding="utf-8")

    wd = AntigravityWatchdog(log_path=log_file, eof_threshold=4, seek_to_end=True)
    assert wd.poll(now_mono=10.0)["new_eofs"] == 0

    # Simulate truncation / rotation with smaller content containing new EOFs
    rotated = tmp_path / "language_server.log.new"
    rotated.write_text(TERMINAL_EOF_LINE, encoding="utf-8")
    rotated.replace(log_file)

    res = wd.poll(now_mono=20.0)
    assert res["new_eofs"] == 1
    assert res["saw_terminal_error"] is True
    assert res["should_heal"] is True


def test_silent_heal_does_not_notify_and_api_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    cfg = AppConfig(ag_log_path=str(log_file), ag_silent_heal=True, ag_eof_threshold=4)
    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🤖 AI-稳定池",
        current_node="日本 JP-01",
        group_nodes=["日本 JP-01", "新加坡 SG-02"],
    )

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=_healthy_report())),
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.test_and_select_best",
            AsyncMock(return_value=(True, "已切换（测速 110 ms）", "新加坡 SG-02")),
        ) as mock_select,
        patch("ai_net_guard.monitor.send_macos_notification") as mock_notify,
    ):
        # 1) Monitor check_once silently heals on 4 EOFs without desktop notification
        monitor = NetworkMonitor(config=cfg)
        log_file.write_text(RETRY_EOF_LINE * 4, encoding="utf-8")
        asyncio.run(monitor.check_once(trigger_auto_heal=True))

        mock_select.assert_awaited_once()
        mock_notify.assert_not_called()
        assert monitor.ag_watchdog.total_heals == 1

        # 2) FastAPI endpoints GET /api/antigravity & POST /api/antigravity/recover & panel in /
        app = create_app(config=cfg, start_monitor=False)
        with TestClient(app) as tc:
            home = tc.get("/")
            assert home.status_code == 200
            assert "ag-watchdog-panel" in home.text

            wd_resp = tc.get("/api/antigravity")
            assert wd_resp.status_code == 200
            wd_json = wd_resp.json()
            assert wd_json["enabled"] is True
            assert wd_json["threshold"] == 4
            assert wd_json["silent_heal"] is True

            # Empty body POST works (for simple curl scripts)
            rec1 = tc.post("/api/antigravity/recover")
            assert rec1.status_code == 200
            assert rec1.json()["result"]["ok"] is True
            assert rec1.json()["result"]["selected_node"] == "新加坡 SG-02"

            # JSON body POST works
            rec2 = tc.post("/api/antigravity/recover", json={"reason": "manual-test"})
            assert rec2.status_code == 200
            assert rec2.json()["result"]["reason"] == "manual-test"
            mock_notify.assert_not_called()


def test_antigravity_238_machine_generate_and_inspect_recent_log(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    lines = [
        'ERROR: logging before google.Init: I1205 07:11:50.394121 248154 machine_generate.go:596] Run: attempt 1 failed (stream reading error: local error: tls: bad record MAC), retrying in 4s\n',
        'ERROR: logging before google.Init: I1205 00:39:12.094716 22598 machine_generate.go:596] Run: attempt 1 failed (request failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse": EOF), retrying in 4s\n',
        'ERROR: logging before google.Init: I1205 00:39:01.506255 17835 machine_generate.go:596] Run: attempt 1 failed (request failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse": read tcp 127.0.0.1:62347->127.0.0.1:7897: read: connection reset by peer), retrying in 4s\n',
        'ERROR: logging before google.Init: I1205 00:05:10.100000 11000 machine_generate.go:596] Run: attempt 5 failed (request failed: Post "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse": write tcp 127.0.0.1:51855->127.0.0.1:7897: write: broken pipe), retrying in 40s\n',
    ]
    log_file.write_text("", encoding="utf-8")

    wd = AntigravityWatchdog(log_path=log_file, eof_threshold=4, seek_to_end=False)
    with log_file.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)

    res = wd.poll(now_mono=100.0)
    assert res["new_eofs"] == 4
    assert res["should_heal"] is True
    assert res["heal_trigger"] == "eof_threshold"

    # Also test terminal errorreport.go with tls: bad record MAC
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(
            "ERROR: logging before google.Init: E1205 01:37:55.192018 35860 errorreport.go:282] "
            "agent executor error: generating and executing: stream reading error: local error: tls: bad record MAC\n"
        )
    res2 = wd.poll(now_mono=500.0)
    assert res2["saw_terminal_error"] is True
    assert res2["should_heal"] is True

    # Read-only log inspection counts breakdown without changing poll offset
    summary = wd.inspect_recent_log(max_lines=100)
    assert summary["log_exists"] is True
    assert summary["stream_retry_count"] == 4
    assert summary["terminal_error_count"] == 1
    assert summary["error_breakdown"]["tls_bad_record_mac"] == 2
    assert summary["error_breakdown"]["post_eof"] == 1
    assert summary["error_breakdown"]["connection_reset_or_pipe"] == 2


def test_exit_family_normalization_and_anytls_preference() -> None:
    from ai_net_guard.mihomo import MihomoClient, node_exit_family

    assert (
        node_exit_family("🇯🇵 东京 · 家宽 · 01 · AnyTLS · CD")
        == node_exit_family("🇯🇵 东京 · 家宽 · 01 · TCP · CD")
        == node_exit_family("🇯🇵 东京 · 家宽 · 01 · 备用 · CD")
    )
    assert node_exit_family("🇺🇸 美国 · 家宽 · 05 · TCP") == node_exit_family("🇺🇸 美国 · 家宽 · 05 · AnyTLS")
    assert node_exit_family("🇺🇸 美国 · 家宽 · 05 · AnyTLS") != node_exit_family("🇺🇸 洛杉矶 · 05 · AnyTLS")
    assert node_exit_family("日本 Tokyo-01") != node_exit_family("新加坡 SG-02")

    proxies_map = {
        "🎯 出海总控": {
            "type": "Selector",
            "now": "🇯🇵 东京 · 家宽 · 01 · AnyTLS · CD",
            "all": [
                "🇯🇵 东京 · 家宽 · 01 · AnyTLS · CD",
                "🇯🇵 东京 · 家宽 · 01 · TCP · CD",
                "🇺🇸 美国 · 家宽 · 05 · TCP",
                "🇺🇸 洛杉矶 · 05 · AnyTLS",
            ],
        },
        "🇯🇵 东京 · 家宽 · 01 · AnyTLS · CD": {"type": "AnyTLS"},
        "🇯🇵 东京 · 家宽 · 01 · TCP · CD": {"type": "Vless"},
        "🇺🇸 美国 · 家宽 · 05 · TCP": {"type": "Vless"},
        "🇺🇸 洛杉矶 · 05 · AnyTLS": {"type": "AnyTLS"},
    }
    client = MihomoClient(api_url="http://127.0.0.1:9097")
    fake_status = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇯🇵 东京 · 家宽 · 01 · AnyTLS · CD",
        group_nodes=proxies_map["🎯 出海总控"]["all"],
    )
    probed: list[str] = []

    async def fake_delay(node: str, **kwargs):
        probed.append(node)
        return {
            "🇺🇸 美国 · 家宽 · 05 · TCP": 225,
            "🇺🇸 洛杉矶 · 05 · AnyTLS": 232,
        }.get(node)

    with (
        patch.object(client, "get_status", AsyncMock(return_value=fake_status)),
        patch.object(client, "fetch_proxies_map", AsyncMock(return_value=proxies_map)),
        patch.object(client, "test_node_delay", side_effect=fake_delay),
        patch.object(client, "switch_node", AsyncMock(return_value=(True, "已切换"))),
        patch.object(client, "close_all_connections", AsyncMock(return_value=True)),
    ):
        ok, _msg, chosen = asyncio.run(client.test_and_select_best(preferred_group="🎯 出海总控"))

    assert ok is True
    # Excluded sibling 🇯🇵 东京 · 家宽 · 01 · TCP · CD AND preferred AnyTLS (232) over Vless TCP (225)
    assert "🇯🇵 东京 · 家宽 · 01 · TCP · CD" not in probed
    assert chosen == "🇺🇸 洛杉矶 · 05 · AnyTLS"


def test_reconnect_flushes_connections_and_diagnose_flush_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    log_file = tmp_path / "language_server.log"
    log_file.write_text(
        'ERROR: logging before google.Init: I1205 07:11:50.394121 248154 machine_generate.go:596] '
        'Run: attempt 1 failed (stream reading error: local error: tls: bad record MAC), retrying in 4s\n',
        encoding="utf-8",
    )

    offline_report = DiagnosticReport(
        timestamp="2026-12-05 07:07:13",
        overall_status="broken",
        summary="国内网络断开",
        proxy_state=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        exit_check=ExitCheck(reachable=False),
        probes=[
            ProbeResult("deepseek_direct", "DeepSeek", "direct", "https://api.deepseek.com", False, "fail", 0, 2000, "超时"),
            ProbeResult("antigravity", "Antigravity", "proxy", "https://antigravity.google", False, "fail", 0, 2000, "超时"),
            ProbeResult("gemini_api", "Gemini", "proxy", "https://generativelanguage.googleapis.com", False, "fail", 0, 2000, "超时"),
            ProbeResult("google_204", "Google", "proxy", "https://www.google.com/generate_204", False, "fail", 0, 2000, "超时"),
        ],
        cards={},
        findings=[],
    )
    online_report = _healthy_report()
    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇺🇸 洛杉矶 · 05 · AnyTLS",
        group_nodes=["🇺🇸 洛杉矶 · 05 · AnyTLS", "🇸🇬 新加坡 · 家宽 · 02 · AnyTLS"],
    )

    cfg = AppConfig(ag_log_path=str(log_file), ag_watchdog_enabled=False, mihomo_group="🎯 出海总控")
    with (
        patch(
            "ai_net_guard.monitor.run_full_diagnostics",
            AsyncMock(side_effect=[offline_report, online_report, online_report]),
        ),
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.fetch_proxies_map",
            AsyncMock(return_value={"🇺🇸 洛杉矶 · 05 · AnyTLS": {"type": "AnyTLS"}}),
        ),
        patch(
            "ai_net_guard.mihomo.MihomoClient.get_connections",
            AsyncMock(
                return_value=[
                    {
                        "host": "daily-cloudcode-pa.googleapis.com",
                        "process": "language_server",
                        "rule": "DOMAIN-SUFFIX",
                        "chains": ["🇺🇸 洛杉矶 · 05 · AnyTLS", "🎯 出海总控"],
                        "upload": 12000000,
                        "download": 140000,
                    }
                ]
            ),
        ),
        patch("ai_net_guard.mihomo.MihomoClient.close_all_connections", AsyncMock(return_value=True)) as mock_close,
        patch("ai_net_guard.mihomo.MihomoClient.test_and_select_best") as mock_select,
    ):
        monitor = NetworkMonitor(config=cfg)
        # Step 1: offline
        asyncio.run(monitor.check_once(trigger_auto_heal=True))
        assert monitor._was_domestic_offline is True
        mock_close.assert_not_awaited()

        # Step 2: back online -> auto-flushes stale sockets without switching node
        asyncio.run(monitor.check_once(trigger_auto_heal=True))
        assert monitor._was_domestic_offline is False
        mock_close.assert_awaited_once()
        mock_select.assert_not_called()

        # Step 3: FastAPI endpoints GET /api/antigravity/diagnose & POST /api/antigravity/flush-connections
        app = create_app(config=cfg, start_monitor=False)
        with TestClient(app) as tc:
            diag = tc.get("/api/antigravity/diagnose")
            assert diag.status_code == 200
            dj = diag.json()
            assert dj["diagnosis_layer"] == "layer1_proxy_stream"
            assert dj["current_protocol"] == "AnyTLS"
            assert dj["log_summary"]["error_breakdown"]["tls_bad_record_mac"] == 1
            assert len(dj["antigravity_connections"]) == 1

            fl = tc.post("/api/antigravity/flush-connections", json={"reason": "test-flush"})
            assert fl.status_code == 200
            assert fl.json()["result"]["ok"] is True
            assert fl.json()["result"]["current_node"] == "🇺🇸 洛杉矶 · 05 · AnyTLS"


def test_flush_grace_window_ignores_self_inflicted_eofs(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    wd = AntigravityWatchdog(
        log_path=log_file,
        eof_threshold=3,
        window_sec=420,
        cooldown_sec=300,
        seek_to_end=False,
    )

    # 1) After mark_healed(), EOFs within 20s must be consumed & ignored
    wd.mark_healed(ok=True, message="switched", selected_node="东京 AnyTLS", now_mono=100.0)
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(RETRY_EOF_LINE * 3 + TERMINAL_EOF_LINE)

    res_grace = wd.poll(now_mono=105.0)
    assert res_grace["new_eofs"] == 0
    assert res_grace["recent_eof_count"] == 0
    assert res_grace["saw_terminal_error"] is False
    assert res_grace["should_heal"] is False
    assert res_grace["status"]["in_flush_grace"] is True

    # 2) Even after cooldown expires, those already-consumed grace EOFs do NOT trigger a chained heal
    res_later = wd.poll(now_mono=450.0)
    assert res_later["recent_eof_count"] == 0
    assert res_later["should_heal"] is False
    assert res_later["status"]["in_flush_grace"] is False

    # 3) After suppress_after_flush(), EOFs inside 20s are ignored, and EOFs after 20s are counted
    wd.suppress_after_flush(grace_sec=20.0, now_mono=500.0)
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(RETRY_EOF_LINE * 3)
    assert wd.poll(now_mono=510.0)["recent_eof_count"] == 0

    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(RETRY_EOF_LINE * 3)
    res_after = wd.poll(now_mono=525.0)
    assert res_after["recent_eof_count"] == 3
    assert res_after["should_heal"] is True


def test_diagnose_antigravity_all_five_layers_including_layer4_media_bloat(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    log_file = tmp_path / "language_server.log"
    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇯🇵 东京 · 19 · AnyTLS",
        group_nodes=["🇯🇵 东京 · 19 · AnyTLS"],
    )
    proxies_map = {"🇯🇵 东京 · 19 · AnyTLS": {"type": "AnyTLS"}}

    def _run_diag(report: DiagnosticReport, log_text: str, conns: list[dict]) -> dict:
        log_file.write_text(log_text, encoding="utf-8")
        cfg = AppConfig(ag_log_path=str(log_file), ag_watchdog_enabled=False, mihomo_group="🎯 出海总控")
        mon = NetworkMonitor(config=cfg)
        mon.latest_report = report
        with (
            patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
            patch("ai_net_guard.mihomo.MihomoClient.fetch_proxies_map", AsyncMock(return_value=proxies_map)),
            patch("ai_net_guard.mihomo.MihomoClient.get_connections", AsyncMock(return_value=conns)),
        ):
            return asyncio.run(mon.diagnose_antigravity())

    # 1) OK
    d_ok = _run_diag(_healthy_report(), "INFO normal startup\n", [])
    assert d_ok["diagnosis_layer"] == "ok"
    assert d_ok["max_ag_upload_bytes"] == 0
    assert d_ok["max_ag_upload_mb"] == 0.0

    # 2) Layer 1: proxy stream errors
    d_l1 = _run_diag(_healthy_report(), RETRY_EOF_LINE, [])
    assert d_l1["diagnosis_layer"] == "layer1_proxy_stream"

    # 3) Layer 2: resumed conversations (zombie/compact)
    d_l2 = _run_diag(
        _healthy_report(),
        "I1226 01:00:00 server.go:99] Resuming 2 conversation(s) interrupted by server restart\n",
        [],
    )
    assert d_l2["diagnosis_layer"] == "layer2_compact_or_zombie"

    # 4) Layer 3: base net or proxy config (e.g., proxy not listening)
    l3_report = _healthy_report()
    l3_report.proxy_state = ProxyState(effective_proxy_url="", port_listening=False)
    d_l3 = _run_diag(l3_report, "", [])
    assert d_l3["diagnosis_layer"] == "layer3_base_net_or_proxy_cfg"

    # 5a) Layer 4 via >=50MB daily-cloudcode-pa upload
    heavy_conn = [
        {
            "host": "daily-cloudcode-pa.googleapis.com",
            "process": "language_server",
            "rule": "DOMAIN-SUFFIX",
            "chains": ["🇯🇵 东京 · 19 · AnyTLS"],
            "upload": 62 * 1024 * 1024,
            "download": 200000,
        }
    ]
    d_l4_upload = _run_diag(_healthy_report(), "", heavy_conn)
    assert d_l4_upload["diagnosis_layer"] == "layer4_media_bloat"
    assert d_l4_upload["max_ag_upload_bytes"] == 62 * 1024 * 1024
    assert d_l4_upload["max_ag_upload_mb"] == 62.0
    assert "新开干净对话" in d_l4_upload["recommended_action"]

    # 5b) Layer 4 via stream idle timeout in log
    idle_log = (
        "E1226 02:15:00.123456 999 errorreport.go:282] "
        "agent executor error: stream idle timeout (5m0s)\n"
    )
    d_l4_idle = _run_diag(_healthy_report(), idle_log, [])
    assert d_l4_idle["diagnosis_layer"] == "layer4_media_bloat"
    assert d_l4_idle["log_summary"]["stream_idle_timeout_count"] == 1
    assert d_l4_idle["log_summary"]["error_breakdown"]["stream_idle_timeout"] == 1
    assert "stream idle timeout" in d_l4_idle["recommended_action"]
    assert "单连接上传量过大" not in d_l4_idle["recommended_action"]


def test_remote_plugin_watch_idle_timeout_is_ignored(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    log_file = tmp_path / "language_server.log"
    noise_log = (
        "W0101 21:27:44.724718 696 remote_plugin_watch.go:316] "
        "Remote plugin watch: stream ended: stream idle timeout (1m30s): context deadline exceeded\n"
        "W0101 21:42:22.598485 696 remote_plugin_watch.go:316] "
        "Remote plugin watch: stream ended: unexpected EOF\n"
    )
    log_file.write_text(noise_log, encoding="utf-8")

    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇯🇵 东京 · 19 · AnyTLS",
        group_nodes=["🇯🇵 东京 · 19 · AnyTLS"],
    )
    cfg = AppConfig(ag_log_path=str(log_file), ag_watchdog_enabled=False, mihomo_group="🎯 出海总控")
    mon = NetworkMonitor(config=cfg)
    mon.latest_report = _healthy_report()
    with (
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.fetch_proxies_map",
            AsyncMock(return_value={"🇯🇵 东京 · 19 · AnyTLS": {"type": "AnyTLS"}}),
        ),
        patch("ai_net_guard.mihomo.MihomoClient.get_connections", AsyncMock(return_value=[])),
    ):
        diag = asyncio.run(mon.diagnose_antigravity())

    assert diag["diagnosis_layer"] == "ok"
    assert diag["log_summary"]["stream_idle_timeout_count"] == 0
    assert diag["log_summary"]["stream_retry_count"] == 0


def test_inspect_recent_log_age_window_filters_stale_errors(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    stale_oauth = (
        'E0101 20:10:00.000000 90 server.go:11845] Failed to get OAuth token: failed to compute token: '
        'Post "https://oauth2.googleapis.com/token": EOF\n'
    ) * 4
    recent_ok = (
        "I0101 22:50:00.000000 100 http_helpers.go:850] "
        "URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse\n"
    )
    log_file.write_text(stale_oauth + recent_ok, encoding="utf-8")

    wd = AntigravityWatchdog(log_path=log_file, seek_to_end=False)
    # Without max_age_sec (backward compatible), stale errors are still returned.
    assert wd.inspect_recent_log(max_lines=500)["oauth_error_count"] == 4
    # With 15-minute window relative to latest log activity, stale errors are filtered out.
    assert wd.inspect_recent_log(max_lines=500, max_age_sec=900)["oauth_error_count"] == 0

    recent_oauth = (
        'E0101 22:48:00.000000 90 server.go:11845] Failed to get OAuth token: failed to compute token: '
        'Post "https://oauth2.googleapis.com/token": EOF\n'
    ) * 4
    log_file.write_text(recent_oauth + recent_ok, encoding="utf-8")
    assert wd.inspect_recent_log(max_lines=500, max_age_sec=900)["oauth_error_count"] == 4


def test_flush_connections_clears_diag_red_state_and_suppresses_grace_eofs(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    log_file = tmp_path / "language_server.log"
    recent_oauth = (
        'E0101 22:48:00.000000 90 server.go:11845] Failed to get OAuth token: failed to compute token: '
        'Post "https://oauth2.googleapis.com/token": EOF\n'
    ) * 4
    log_file.write_text(recent_oauth, encoding="utf-8")

    fake_mihomo = MihomoStatus(
        connected=True,
        api_url="http://127.0.0.1:9097",
        active_group="🎯 出海总控",
        current_node="🇯🇵 东京 · 19 · AnyTLS",
        group_nodes=["🇯🇵 东京 · 19 · AnyTLS"],
    )
    cfg = AppConfig(ag_log_path=str(log_file), ag_watchdog_enabled=False, mihomo_group="🎯 出海总控")
    with (
        patch("ai_net_guard.mihomo.MihomoClient.get_status", AsyncMock(return_value=fake_mihomo)),
        patch(
            "ai_net_guard.mihomo.MihomoClient.fetch_proxies_map",
            AsyncMock(return_value={"🇯🇵 东京 · 19 · AnyTLS": {"type": "AnyTLS"}}),
        ),
        patch("ai_net_guard.mihomo.MihomoClient.get_connections", AsyncMock(return_value=[])),
        patch("ai_net_guard.mihomo.MihomoClient.close_all_connections", AsyncMock(return_value=True)),
    ):
        app = create_app(config=cfg, start_monitor=False)
        app.state.monitor.latest_report = _healthy_report()
        with TestClient(app) as tc:
            d_before = tc.get("/api/antigravity/diagnose").json()
            assert d_before["diagnosis_layer"] == "layer3_base_net_or_proxy_cfg"
            assert d_before["log_summary"]["oauth_error_count"] == 4

            fl = tc.post("/api/antigravity/flush-connections", json={"reason": "clear-red"})
            assert fl.status_code == 200
            assert fl.json()["result"]["ok"] is True

            # Append self-inflicted EOF during the 20s grace window
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(RETRY_EOF_LINE)

            d_during = tc.get("/api/antigravity/diagnose").json()
            assert d_during["diagnosis_layer"] == "ok"
            assert d_during["log_summary"]["oauth_error_count"] == 0
            assert d_during["log_summary"]["stream_retry_count"] == 0

            # After grace window expires, brand-new errors are detected again
            app.state.monitor.ag_watchdog._suppress_until_mono = 0.0
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(RETRY_EOF_LINE)

            d_after = tc.get("/api/antigravity/diagnose").json()
            assert d_after["diagnosis_layer"] == "layer1_proxy_stream"
            assert d_after["log_summary"]["stream_retry_count"] == 1


def test_frontend_flush_refreshes_antigravity_diagnose() -> None:
    html = (Path(__file__).resolve().parents[1] / "src" / "ai_net_guard" / "static" / "index.html").read_text(
        encoding="utf-8"
    )
    flush_block = html.split("async function flushConnections()", 1)[1].split("async function toggleGuardPower()", 1)[0]
    assert "runAntigravityDiagnose(false)" in flush_block
    recover_block = html.split("async function triggerAntigravityRecover()", 1)[1].split("    }\n\n", 1)[0]
    assert "runAntigravityDiagnose(false)" in recover_block
    mode_block = html.split("async function switchMihomoMode(mode)", 1)[1].split("async function switchNode(", 1)[0]
    assert "runAntigravityDiagnose(false)" in mode_block
