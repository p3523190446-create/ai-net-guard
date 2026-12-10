"""Tests for basic local/domestic network telemetry and dual-mode speedtest engine."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from ai_net_guard.config import AppConfig
from ai_net_guard.diagnostics import (
    ExitCheck,
    LocalNetworkInfo,
    ProbeResult,
    ProxyState,
    classify_network_label,
    evaluate_report,
    parse_ping_output,
)
from ai_net_guard.server import create_app
from ai_net_guard.speedtest import (
    SpeedtestManager,
    compute_speedtest_verdict,
    parse_network_quality_json,
)


def _healthy_probes() -> list[ProbeResult]:
    return [
        ProbeResult("deepseek_direct", "DeepSeek", "direct", "https://api.deepseek.com", True, "ok", 401, 200, "正常"),
        ProbeResult("google_204", "Google", "proxy", "https://www.google.com/generate_204", True, "ok", 204, 300, "正常"),
        ProbeResult("antigravity", "Antigravity", "proxy", "https://antigravity.google", True, "ok", 200, 350, "正常"),
        ProbeResult("gemini_api", "Gemini", "proxy", "https://generativelanguage.googleapis.com", True, "ok", 404, 310, "正常"),
    ]


def test_parse_ping_output_cases() -> None:
    normal = """PING 223.5.5.5 (223.5.5.5): 56 data bytes
4 packets transmitted, 4 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 21.340/24.812/29.105/3.214 ms
"""
    assert parse_ping_output(normal) == (21.3, 24.8, 29.1, 3.2, 0.0)

    partial = """4 packets transmitted, 2 packets received, 50.0% packet loss
round-trip min/avg/max/stddev = 18.0/32.5/47.0/14.5 ms
"""
    assert parse_ping_output(partial) == (18.0, 32.5, 47.0, 14.5, 50.0)

    lost = "4 packets transmitted, 0 packets received, 100.0% packet loss\n"
    assert parse_ping_output(lost) == (None, None, None, None, 100.0)


def test_classify_network_label() -> None:
    assert classify_network_label("en0", "172.20.10.2", "172.20.10.1") == "iPhone 热点"
    assert classify_network_label("en0", "192.168.1.50", "192.168.1.1") == "Wi-Fi 局域网"
    assert classify_network_label("en5", "10.0.0.12", "10.0.0.1") == "有线/USB 网络"
    assert classify_network_label("en0", "", "") == "未连接"


def test_evaluate_report_base_network_findings() -> None:
    state = ProxyState(
        effective_proxy_url="http://127.0.0.1:7897",
        port_listening=True,
        running_apps=["Clash Verge"],
        clash_verge_active=True,
    )
    exit_chk = ExitCheck(reachable=True, ip_1="1.1.1.1", ip_2="1.1.1.1", loc="JP", colo="NRT")

    # Healthy base network telemetry populates Stage 1 metric without warnings
    ln_ok = LocalNetworkInfo(
        interface="en0",
        lan_ip="172.20.10.2",
        gateway_ip="172.20.10.1",
        network_label="iPhone 热点",
        gateway_ms=3.2,
        gateway_loss_pct=0.0,
        domestic_ping_ms=42.5,
        domestic_jitter_ms=5.1,
        domestic_loss_pct=0.0,
    )
    rep_ok = evaluate_report(state, exit_chk, _healthy_probes(), local_network=ln_ok)
    assert rep_ok.overall_status == "healthy"
    assert rep_ok.pipeline[0]["status"] == "ok"
    assert "iPhone 热点" in rep_ok.pipeline[0]["metric"]
    assert "base_network" in rep_ok.cards

    # Severe domestic backbone packet loss marks Stage 1 fail and adds critical finding
    ln_loss = LocalNetworkInfo(
        interface="en0",
        lan_ip="192.168.1.5",
        gateway_ip="192.168.1.1",
        network_label="Wi-Fi 局域网",
        gateway_ms=4.0,
        gateway_loss_pct=0.0,
        domestic_ping_ms=110.0,
        domestic_jitter_ms=25.0,
        domestic_loss_pct=50.0,
    )
    rep_loss = evaluate_report(state, exit_chk, _healthy_probes(), local_network=ln_loss)
    assert rep_loss.overall_status == "broken"
    assert rep_loss.pipeline[0]["status"] == "fail"
    assert any("国内基础网络丢包严重" in f.title for f in rep_loss.findings)

    # High gateway loss + high domestic ping triggers warnings
    ln_gw = LocalNetworkInfo(
        interface="en0",
        lan_ip="172.20.10.2",
        gateway_ip="172.20.10.1",
        network_label="iPhone 热点",
        gateway_ms=15.0,
        gateway_loss_pct=33.3,
        domestic_ping_ms=185.0,
        domestic_jitter_ms=70.0,
        domestic_loss_pct=0.0,
    )
    rep_gw = evaluate_report(state, exit_chk, _healthy_probes(), local_network=ln_gw)
    assert rep_gw.overall_status == "degraded"
    assert rep_gw.pipeline[0]["status"] == "warn"
    assert any("本地网关/热点跳数丢包" in f.title for f in rep_gw.findings)
    assert any("国内基础网络延迟/抖动偏高" in f.title for f in rep_gw.findings)


def test_parse_network_quality_json() -> None:
    sample = json.dumps(
        {
            "base_rtt": 28.46,
            "dl_throughput": 125_000_000,
            "ul_throughput": 32_500_000,
            "dl_bytes_transferred": 104_857_600,
            "ul_bytes_transferred": 26_214_400,
            "responsiveness": 845.2,
            "dl_responsiveness": 910,
            "ul_responsiveness": 780,
            "interface_name": "en0",
        }
    )
    parsed = parse_network_quality_json(sample)
    assert parsed["ok"] is True
    assert parsed["dl_mbps"] == 125.0
    assert parsed["ul_mbps"] == 32.5
    assert parsed["used_mb"] == 125.0
    assert parsed["rpm"] == 845
    assert parsed["base_rtt_ms"] == 28.5
    assert parsed["interface_name"] == "en0"

    err_json = json.dumps({"error_code": -1009, "error_domain": "NSURLErrorDomain"})
    err_res = parse_network_quality_json(err_json)
    assert err_res["ok"] is False
    assert "NSURLErrorDomain" in err_res["error"]


def test_compute_speedtest_verdict() -> None:
    lvl, txt, _ = compute_speedtest_verdict(
        mode="lite", direct_dl_mbps=15.0, proxy_dl_mbps=0.5, proxy_ok=False, proxy_configured=True, tower_avg_ms=40.0, tower_loss_pct=0.0
    )
    assert lvl == "warn"
    assert "代理" in txt

    lvl2, txt2, _ = compute_speedtest_verdict(
        mode="lite", direct_dl_mbps=18.0, proxy_dl_mbps=9.0, proxy_ok=True, proxy_configured=True, tower_avg_ms=35.0, tower_loss_pct=0.0
    )
    assert lvl2 == "ok"
    assert "流畅" in txt2

    lvl3, _, _ = compute_speedtest_verdict(
        mode="lite", direct_dl_mbps=0.4, tower_loss_pct=10.0
    )
    assert lvl3 == "danger"

    lvl4, txt4, _ = compute_speedtest_verdict(
        mode="native", native_dl_mbps=120.0, rpm=900, tower_loss_pct=0.0, proxy_active_during_native=False
    )
    assert lvl4 == "ok"
    assert "120.0" in txt4


def test_speedtest_manager_migration_lite_native_and_conflict(tmp_path: Path) -> None:
    hist_path = tmp_path / "speedtests.json"
    # Legacy LidGuard record without "mode" field
    legacy = [
        {
            "ts": "2026-11-28 19:06:48",
            "tag": "自动",
            "direct_dl_mbps": 5.18,
            "upload_mbps": 2.73,
            "tower_avg_ms": 60.7,
            "tower_loss_pct": 0.0,
            "used_mb": 3.45,
        }
    ]
    hist_path.write_text(json.dumps(legacy), encoding="utf-8")

    mgr = SpeedtestManager(history_path=hist_path)
    st0 = mgr.status_dict()
    assert len(st0["history"]) == 1
    assert st0["history"][0]["mode"] == "lite"

    # Reject invalid mode
    ok_bad, _ = mgr.start(mode="bogus")
    assert ok_bad is False

    # Mock lite speedtest execution
    done = threading.Event()

    def fake_run_cmd(cmd: list[str], timeout: float = 10.0, input_bytes: bytes | None = None):
        cmd_str = " ".join(cmd)
        if "myip.ipip.net/json" in cmd_str:
            return 0, json.dumps({"data": {"ip": "223.104.1.2", "location": ["中国", "广东", "广州", "", "移动"]}}), ""
        if "/sbin/ping" in cmd_str and "172.20.10.1" in cmd_str:
            return 0, "6 packets transmitted, 6 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 2.0/3.1/4.0/0.5 ms\n", ""
        if "/sbin/ping" in cmd_str:
            return 0, "10 packets transmitted, 10 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 30.0/38.2/45.0/4.1 ms\n", ""
        if "mirrors.aliyun.com" in cmd_str:
            return 0, "206 0.210 2097152 2500000", ""
        if "speed.cloudflare.com/__down" in cmd_str:
            return 0, "200 0.450 1000000 1250000", ""
        if "generate_204" in cmd_str:
            return 0, "204 0.320", ""
        if "speed.cloudflare.com/__up" in cmd_str:
            return 0, "200 524288 625000", ""
        return 0, "", ""

    with (
        patch("ai_net_guard.speedtest._run_cmd", side_effect=fake_run_cmd),
        patch(
            "ai_net_guard.speedtest.collect_local_network_info",
            return_value=LocalNetworkInfo(interface="en0", lan_ip="172.20.10.2", gateway_ip="172.20.10.1", network_label="iPhone 热点"),
        ),
        patch(
            "ai_net_guard.speedtest.collect_local_proxy_state",
            return_value=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        ),
    ):
        ok, _ = mgr.start(mode="lite", tag="5G", on_complete=lambda _r: done.set())
        assert ok is True
        assert done.wait(timeout=5.0) is True

    st1 = mgr.status_dict()
    assert st1["running"] is False
    assert len(st1["history"]) == 2
    assert st1["latest"]["mode"] == "lite"
    assert st1["latest"]["tag"] == "5G"
    assert st1["latest"]["direct_dl_mbps"] == 20.0
    assert st1["latest"]["proxy_dl_mbps"] == 10.0
    assert st1["latest"]["google_ttfb_ms"] == 320
    assert st1["latest"]["upload_mbps"] == 5.0
    assert st1["latest"]["verdict_level"] == "ok"

    # Mock native networkQuality execution
    done2 = threading.Event()
    nq_json = json.dumps(
        {
            "base_rtt": 22.0,
            "dl_throughput": 150_000_000,
            "ul_throughput": 40_000_000,
            "dl_bytes_transferred": 52_428_800,
            "ul_bytes_transferred": 10_485_760,
            "responsiveness": 950,
            "dl_responsiveness": 1000,
            "ul_responsiveness": 900,
        }
    )

    def fake_run_native(cmd: list[str], timeout: float = 10.0, input_bytes: bytes | None = None):
        if "/usr/bin/networkQuality" in cmd[0]:
            return 0, nq_json, ""
        return fake_run_cmd(cmd, timeout=timeout, input_bytes=input_bytes)

    with (
        patch("ai_net_guard.speedtest._run_cmd", side_effect=fake_run_native),
        patch("ai_net_guard.speedtest.Path.is_file", return_value=True),
        patch(
            "ai_net_guard.speedtest.collect_local_network_info",
            return_value=LocalNetworkInfo(interface="en0", lan_ip="192.168.1.50", gateway_ip="192.168.1.1", network_label="Wi-Fi 局域网"),
        ),
        patch(
            "ai_net_guard.speedtest.collect_local_proxy_state",
            return_value=ProxyState(effective_proxy_url="", port_listening=False),
        ),
    ):
        ok2, _ = mgr.start(mode="native", tag="Wi-Fi", on_complete=lambda _r: done2.set())
        assert ok2 is True
        assert done2.wait(timeout=5.0) is True

    st2 = mgr.status_dict()
    assert len(st2["history"]) == 3
    assert st2["latest"]["mode"] == "native"
    assert st2["latest"]["native_dl_mbps"] == 150.0
    assert st2["latest"]["upload_mbps"] == 40.0
    assert st2["latest"]["rpm"] == 950
    assert st2["latest"]["proxy_active_during_native"] is False

    # Clear history
    mgr.clear_history()
    assert mgr.status_dict()["history"] == []

    # Concurrent start is rejected while running
    gate = threading.Event()
    started = threading.Event()

    def slow_cmd(cmd: list[str], timeout: float = 10.0, input_bytes: bytes | None = None):
        started.set()
        gate.wait(timeout=2.0)
        return 0, "", ""

    with (
        patch("ai_net_guard.speedtest._run_cmd", side_effect=slow_cmd),
        patch("ai_net_guard.speedtest.collect_local_network_info", return_value=LocalNetworkInfo()),
        patch("ai_net_guard.speedtest.collect_local_proxy_state", return_value=ProxyState()),
    ):
        ok_first, _ = mgr.start(mode="lite", tag="自动")
        assert ok_first is True
        started.wait(timeout=2.0)
        ok_second, msg_second = mgr.start(mode="lite", tag="自动")
        assert ok_second is False
        assert "正在进行中" in msg_second
        gate.set()


def test_speedtest_fastapi_endpoints(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    app = create_app(config=AppConfig(), start_monitor=False)
    with TestClient(app) as tc:
        home = tc.get("/")
        assert home.status_code == 200
        assert "tab-speedtest" in home.text
        assert "基础网络与测速" in home.text

        st_get = tc.get("/api/speedtest")
        assert st_get.status_code == 200
        assert st_get.json()["running"] is False

        bad_mode = tc.post("/api/speedtest", json={"mode": "invalid", "tag": "4G"})
        assert bad_mode.status_code == 400

        with patch.object(app.state.monitor.speedtest, "start", side_effect=[(True, "ok"), (False, "测速正在进行中，请稍候")]):
            ok_resp = tc.post("/api/speedtest", json={"mode": "lite", "tag": "4G"})
            assert ok_resp.status_code == 200
            assert ok_resp.json()["ok"] is True

            busy_resp = tc.post("/api/speedtest", json={"mode": "lite", "tag": "4G"})
            assert busy_resp.status_code == 409

        clr = tc.post("/api/speedtest/clear")
        assert clr.status_code == 200
        assert clr.json()["speedtest"]["history"] == []
