"""Tests for silent LAN ghost-online and captive-portal auto-guard."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from ai_net_guard import captive_guard
from ai_net_guard.captive_guard import (
    CaptiveProbeResult,
    extract_portal_redirect_url,
    is_candidate_captive_lan,
    is_mobile_hotspot_lan,
    is_private_lan_ipv4,
    parse_display_power_state,
    probe_non_apple_captive_portal,
)
from ai_net_guard.config import AppConfig
from ai_net_guard.diagnostics import (
    DiagnosticReport,
    DomesticIpInfo,
    ExitCheck,
    LocalNetworkInfo,
    ProbeResult,
    ProxyState,
)
from ai_net_guard.mihomo import MihomoStatus
from ai_net_guard.monitor import NetworkMonitor


def test_lan_and_hotspot_classification() -> None:
    assert is_private_lan_ipv4("10.10.20.30") is True
    assert is_private_lan_ipv4("172.16.5.8") is True
    assert is_private_lan_ipv4("192.168.1.50") is True
    assert is_private_lan_ipv4("127.0.0.1") is False
    assert is_private_lan_ipv4("169.254.1.2") is False
    assert is_private_lan_ipv4("198.18.0.2") is False
    assert is_private_lan_ipv4("8.8.8.8") is False

    assert is_mobile_hotspot_lan("172.20.10.2", "172.20.10.1") is True
    assert is_mobile_hotspot_lan("192.168.43.18", "192.168.43.1") is True
    assert is_mobile_hotspot_lan("10.10.20.30", "10.10.0.1") is False

    assert (
        is_candidate_captive_lan(
            LocalNetworkInfo(interface="en0", lan_ip="10.10.20.30", gateway_ip="10.10.0.1", gateway_ms=3.2)
        )
        is True
    )
    assert (
        is_candidate_captive_lan(
            LocalNetworkInfo(interface="en0", lan_ip="192.168.43.18", gateway_ip="192.168.43.1", gateway_ms=3.2)
        )
        is False
    )
    assert (
        is_candidate_captive_lan(
            LocalNetworkInfo(interface="en0", lan_ip="10.10.20.30", gateway_ip="10.10.0.1", gateway_ms=None)
        )
        is False
    )


def test_extract_portal_redirect_url() -> None:
    assert (
        extract_portal_redirect_url(
            302,
            {"Location": "http://portal.example.com/login"},
            "",
            "http://neverssl.com/",
        )
        == "http://portal.example.com/login"
    )
    assert (
        extract_portal_redirect_url(
            200,
            {},
            "<script>top.self.location.href='http://10.0.0.1/portal?x=1'</script>",
            "http://neverssl.com/",
        )
        == "http://10.0.0.1/portal?x=1"
    )
    assert (
        extract_portal_redirect_url(
            200,
            {},
            '<meta http-equiv="refresh" content="0;url=https://auth.example.org/go">',
            "http://neverssl.com/",
        )
        == "https://auth.example.org/go"
    )
    assert (
        extract_portal_redirect_url(
            200,
            {},
            "<script>location.href='javascript:alert(1)'</script>",
            "http://neverssl.com/",
        )
        == "http://neverssl.com/"
    )


def test_parse_display_power_state() -> None:
    awake_out = "IODisplayWrangler\n  CurrentPowerState = 4\n"
    asleep_out = "IODisplayWrangler\n  CurrentPowerState = 1\n"
    table_awake = "IODisplayWrangler\tUSEABLE\t4\t4\t0\n"
    table_asleep = "IODisplayWrangler\tUSEABLE\t2\t4\t0\n"
    assert parse_display_power_state(awake_out) is True
    assert parse_display_power_state(asleep_out) is False
    assert parse_display_power_state(table_awake) is True
    assert parse_display_power_state(table_asleep) is False
    assert parse_display_power_state("") is False


@pytest.mark.parametrize(
    ("side_effects", "expected_state", "expected_redirect"),
    [
        (
            [httpx.Response(200, text="Microsoft Connect Test")],
            "online",
            "",
        ),
        (
            [httpx.Response(302, headers={"Location": "http://10.0.0.1/login"})],
            "captive_redirect",
            "http://10.0.0.1/login",
        ),
        (
            [httpx.Response(200, text="<script>location.href='http://10.0.0.2/portal'</script>")],
            "captive_redirect",
            "http://10.0.0.2/portal",
        ),
        (
            [httpx.ConnectTimeout("timeout 1"), httpx.ConnectError("reset 2")],
            "blocked_or_zombie",
            "",
        ),
    ],
)
def test_probe_non_apple_captive_portal(
    side_effects: list[object],
    expected_state: str,
    expected_redirect: str,
) -> None:
    async def _run() -> CaptiveProbeResult:
        fake_client = AsyncMock()
        fake_client.get.side_effect = side_effects
        fake_cm = AsyncMock()
        fake_cm.__aenter__.return_value = fake_client
        fake_cm.__aexit__.return_value = None
        with patch.object(captive_guard.httpx, "AsyncClient", return_value=fake_cm):
            return await probe_non_apple_captive_portal(timeout=1.0)

    res = asyncio.run(_run())
    assert res.state == expected_state
    assert res.redirect_url == expected_redirect


def _make_offline_report(lan_ip: str = "10.10.20.30", gateway_ip: str = "10.10.0.1") -> DiagnosticReport:
    return DiagnosticReport(
        timestamp="2026-12-29 22:50:00",
        overall_status="broken",
        summary="国内直连不通",
        proxy_state=ProxyState(effective_proxy_url="http://127.0.0.1:7897", port_listening=True),
        exit_check=ExitCheck(),
        probes=[
            ProbeResult(
                key="deepseek_direct",
                label="DeepSeek",
                mode="direct",
                url="https://api.deepseek.com",
                ok=False,
                status="error",
                http_code=0,
                latency_ms=0,
                reason="timeout",
            )
        ],
        cards={},
        findings=[],
        local_network=LocalNetworkInfo(
            interface="en0",
            lan_ip=lan_ip,
            gateway_ip=gateway_ip,
            gateway_ms=3.5,
        ),
        domestic_ip=DomesticIpInfo(reachable=False, error="timeout"),
    )


def _make_monitor(tmp_path) -> NetworkMonitor:
    cfg = AppConfig(auto_heal=True, guard_paused=False, ag_log_path=str(tmp_path / "missing.log"))
    return NetworkMonitor(config=cfg)


def test_monitor_skips_ghost_guard_when_display_asleep(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    mon = _make_monitor(tmp_path)
    report = _make_offline_report()
    mihomo = MihomoStatus(connected=True)
    fake_client = MagicMock()
    fake_client.get_status = AsyncMock(return_value=mihomo)
    fake_client.close_all_connections = AsyncMock()

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=report)),
        patch.object(mon, "_mihomo_client", return_value=fake_client),
        patch("ai_net_guard.monitor.flush_macos_dns_cache", return_value=True),
        patch("ai_net_guard.monitor.is_macos_display_awake", return_value=False),
        patch("ai_net_guard.monitor.probe_non_apple_captive_portal", AsyncMock()) as mock_probe,
        patch("ai_net_guard.monitor.bounce_macos_wifi", AsyncMock()) as mock_bounce,
        patch("ai_net_guard.monitor.open_url_background") as mock_open,
    ):
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_probe.assert_not_awaited()
        mock_bounce.assert_not_awaited()
        mock_open.assert_not_called()


def test_monitor_skips_ghost_guard_on_mobile_hotspot(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    mon = _make_monitor(tmp_path)
    report = _make_offline_report(lan_ip="192.168.43.18", gateway_ip="192.168.43.1")
    mihomo = MihomoStatus(connected=True)
    fake_client = MagicMock()
    fake_client.get_status = AsyncMock(return_value=mihomo)
    fake_client.close_all_connections = AsyncMock()

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=report)),
        patch.object(mon, "_mihomo_client", return_value=fake_client),
        patch("ai_net_guard.monitor.flush_macos_dns_cache", return_value=True) as mock_flush,
        patch("ai_net_guard.monitor.is_macos_display_awake", return_value=True),
        patch("ai_net_guard.monitor.probe_non_apple_captive_portal", AsyncMock()) as mock_probe,
    ):
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_flush.assert_not_called()
        mock_probe.assert_not_awaited()


def test_monitor_opens_portal_once_with_cooldown(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    mon = _make_monitor(tmp_path)
    report = _make_offline_report()
    mihomo = MihomoStatus(connected=True)
    fake_client = MagicMock()
    fake_client.get_status = AsyncMock(return_value=mihomo)
    fake_client.close_all_connections = AsyncMock()
    portal_res = CaptiveProbeResult(
        state="captive_redirect",
        probe_url="http://neverssl.com/",
        redirect_url="http://10.0.0.1/login",
    )

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=report)),
        patch.object(mon, "_mihomo_client", return_value=fake_client),
        patch("ai_net_guard.monitor.flush_macos_dns_cache", return_value=True),
        patch("ai_net_guard.monitor.is_macos_display_awake", return_value=True),
        patch("ai_net_guard.monitor.probe_non_apple_captive_portal", AsyncMock(return_value=portal_res)),
        patch("ai_net_guard.monitor.open_url_background", return_value=True) as mock_open,
        patch("ai_net_guard.monitor.send_macos_notification"),
    ):
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_open.assert_not_called()
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_open.assert_called_once_with("http://10.0.0.1/login")
        # Third check within 600s cooldown must NOT reopen portal
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        assert mock_open.call_count == 1


def test_monitor_bounces_wifi_on_zombie_and_respects_cooldown(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))
    mon = _make_monitor(tmp_path)
    report = _make_offline_report()
    mihomo = MihomoStatus(connected=True)
    fake_client = MagicMock()
    fake_client.get_status = AsyncMock(return_value=mihomo)
    fake_client.close_all_connections = AsyncMock()
    zombie = CaptiveProbeResult(state="blocked_or_zombie", probe_url="http://neverssl.com/", detail="timeout")
    online = CaptiveProbeResult(state="online", probe_url="http://www.msftconnecttest.com/connecttest.txt")

    with (
        patch("ai_net_guard.monitor.run_full_diagnostics", AsyncMock(return_value=report)),
        patch.object(mon, "_mihomo_client", return_value=fake_client),
        patch("ai_net_guard.monitor.flush_macos_dns_cache", return_value=True),
        patch("ai_net_guard.monitor.is_macos_display_awake", return_value=True),
        patch("ai_net_guard.monitor.probe_non_apple_captive_portal", AsyncMock(side_effect=[zombie, online, zombie])),
        patch("ai_net_guard.monitor.bounce_macos_wifi", AsyncMock(return_value=(True, "ok"))) as mock_bounce,
    ):
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_bounce.assert_not_awaited()
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        mock_bounce.assert_awaited_once_with(interface="en0", off_seconds=10.0)
        assert any("已恢复外网连通" in e["message"] for e in mon.events)
        # Third check within 600s cooldown must NOT bounce again
        asyncio.run(mon.check_once(trigger_auto_heal=True))
        assert mock_bounce.await_count == 1
