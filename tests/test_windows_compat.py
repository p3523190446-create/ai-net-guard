"""Tests for Windows compatibility layer in AI NetGuard."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from unittest.mock import patch

from ai_net_guard import cli
from ai_net_guard.antigravity_watchdog import (
    AntigravityWatchdog,
    default_antigravity_log_path,
)
from ai_net_guard.config import AppConfig
from ai_net_guard.diagnostics import (
    LocalNetworkInfo,
    _decode_subprocess_bytes,
    classify_network_label,
    collect_local_proxy_state,
    detect_windows_proxy_processes,
    normalize_windows_proxy_server,
    parse_ping_output,
    parse_windows_ipconfig,
    parse_windows_route_default,
    probe_base_network_quality,
)
from ai_net_guard.monitor import send_macos_notification
from ai_net_guard.speedtest import SpeedtestManager, _curl_bin, _ping_cmd


def test_windows_default_ag_log_path(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", r"C:\Users\tester\AppData\Roaming")
    expected = Path(r"C:\Users\tester\AppData\Roaming") / "Antigravity" / "logs" / "language_server.log"
    assert default_antigravity_log_path() == expected
    assert AppConfig().ag_log_path == str(expected)


def test_windows_classify_network_label() -> None:
    assert classify_network_label("WLAN", "192.168.1.199", "192.168.1.1") == "Wi-Fi 局域网"
    assert classify_network_label("Wi-Fi", "10.0.0.5", "10.0.0.1") == "Wi-Fi 局域网"
    assert classify_network_label("以太网", "192.168.2.10", "192.168.2.1") == "有线/USB 网络"
    assert classify_network_label("Ethernet 2", "192.168.2.11", "192.168.2.1") == "有线/USB 网络"
    assert classify_network_label("WLAN", "172.20.10.3", "172.20.10.1") == "iPhone 热点"
    assert classify_network_label("WLAN", "", "") == "未连接"


def test_parse_windows_ping_output_en_and_zh() -> None:
    win_en = """
Pinging 223.5.5.5 with 32 bytes of data:
Reply from 223.5.5.5: bytes=32 time=22ms TTL=114
Reply from 223.5.5.5: bytes=32 time=26ms TTL=114

Ping statistics for 223.5.5.5:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 21ms, Maximum = 28ms, Average = 24ms
"""
    assert parse_ping_output(win_en) == (21.0, 24.0, 28.0, None, 0.0)

    win_zh = """
正在 Ping 223.5.5.5 具有 32 字节的数据:
来自 223.5.5.5 的回复: 字节=32 时间=18ms TTL=114

223.5.5.5 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 4，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 18ms，最长 = 25ms，平均 = 21ms
"""
    assert parse_ping_output(win_zh) == (18.0, 21.0, 25.0, None, 0.0)

    win_zh_lost = """
223.5.5.5 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 0，丢失 = 4 (100% 丢失)，
"""
    assert parse_ping_output(win_zh_lost) == (None, None, None, None, 100.0)


def test_parse_windows_route_and_ipconfig() -> None:
    route_out = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.199     45
          0.0.0.0          0.0.0.0         10.0.0.1         10.0.0.9    200
===========================================================================
"""
    gw, lan = parse_windows_route_default(route_out)
    assert (gw, lan) == ("192.168.1.1", "192.168.1.199")

    ipcfg_en = """
Ethernet adapter 以太网:

   Media State . . . . . . . . . . . : Media disconnected

Wireless LAN adapter WLAN:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 192.168.1.199(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 192.168.1.1
                                       223.5.5.5
"""
    iface, ip, cfg_gw, dns, fake = parse_windows_ipconfig(ipcfg_en, target_lan_ip=lan, target_gateway=gw)
    assert iface == "WLAN"
    assert ip == "192.168.1.199"
    assert cfg_gw == "192.168.1.1"
    assert dns == ["192.168.1.1", "223.5.5.5"]
    assert fake is False

    ipcfg_zh_fake = """
无线局域网适配器 WLAN:

   IPv4 地址 . . . . . . . . . . . . : 172.20.10.2(首选)
   默认网关. . . . . . . . . . . . . : 172.20.10.1
   DNS 服务器  . . . . . . . . . . . : 198.18.0.2
"""
    iface2, ip2, gw2, dns2, fake2 = parse_windows_ipconfig(ipcfg_zh_fake)
    assert iface2 == "WLAN"
    assert ip2 == "172.20.10.2"
    assert gw2 == "172.20.10.1"
    assert dns2 == ["198.18.0.2"]
    assert fake2 is True


def test_normalize_windows_proxy_server_and_processes() -> None:
    st1 = normalize_windows_proxy_server("127.0.0.1:7897")
    assert st1.http_enabled is True
    assert st1.http_host == "127.0.0.1"
    assert st1.http_port == 7897
    assert st1.effective_proxy_url == "http://127.0.0.1:7897"

    st2 = normalize_windows_proxy_server("http=127.0.0.1:7897;https=127.0.0.1:7897")
    assert st2.http_enabled is True
    assert st2.https_enabled is True
    assert st2.effective_proxy_url == "http://127.0.0.1:7897"

    st3 = normalize_windows_proxy_server("socks=127.0.0.1:10808")
    assert st3.socks_enabled is True
    assert st3.effective_proxy_url == "socks5://127.0.0.1:10808"

    tasklist_out = """
"clash-verge.exe","1200","Console","1","120,000 K"
"verge-mihomo.exe","1201","Console","1","45,000 K"
"""
    apps, sr, cv = detect_windows_proxy_processes(tasklist_out)
    assert apps == ["Clash Verge"]
    assert sr is False
    assert cv is True

    apps_title, _, cv_title = detect_windows_proxy_processes('"Clash Verge.exe","1202","Console","1","80,000 K"\n')
    assert apps_title == ["Clash Verge"]
    assert cv_title is True

    tasklist_v2 = """
"v2rayN.exe","27348","Console","3","244,648 K"
"xray.exe","52032","Console","3","50,756 K"
"""
    apps2, sr2, cv2 = detect_windows_proxy_processes(tasklist_v2)
    assert apps2 == ["v2rayN", "Xray"]
    assert sr2 is False
    assert cv2 is False


def test_collect_local_proxy_state_win32_env_fallback(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    with (
        patch("ai_net_guard.diagnostics._read_windows_registry_proxy", return_value=(False, "")),
        patch("ai_net_guard.diagnostics._read_windows_user_proxy_env", return_value="http://127.0.0.1:7897"),
        patch(
            "ai_net_guard.diagnostics._run_cmd",
            side_effect=[
                "Wireless LAN adapter WLAN:\n   IPv4 Address. . . : 192.168.1.199\n   DNS Servers . . . : 192.168.1.1\n",
                '"Clash Verge.exe","100","Console","1","80,000 K"\n',
            ],
        ),
        patch("ai_net_guard.diagnostics.check_tcp_port", return_value=True),
    ):
        state = collect_local_proxy_state("auto")

    assert state.effective_proxy_url == "http://127.0.0.1:7897"
    assert state.port_listening is True
    assert state.clash_verge_active is True
    assert state.dns_servers == ["192.168.1.1"]


def test_probe_base_network_quality_win32_uses_ping_n(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    seen_cmds: list[list[str]] = []

    def fake_ping(cmd: list[str], timeout: float):
        seen_cmds.append(cmd)
        return (10.0, 15.0, 20.0, None, 0.0)

    ln = LocalNetworkInfo(interface="WLAN", lan_ip="192.168.1.199", gateway_ip="192.168.1.1")
    with patch("ai_net_guard.diagnostics._run_ping_sync", side_effect=fake_ping):
        res = asyncio.run(probe_base_network_quality(ln))

    assert res.gateway_ms == 15.0
    assert res.domestic_ping_ms == 15.0
    assert res.domestic_jitter_ms is None
    assert any(cmd[:4] == ["ping", "-n", "4", "-w"] for cmd in seen_cmds)


def test_send_macos_notification_noop_on_win32(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    with patch("ai_net_guard.monitor.subprocess.Popen") as mock_popen:
        send_macos_notification("title", "body")
    mock_popen.assert_not_called()


def test_cli_stop_verifies_pid_identity_on_win32(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path))
    pid_file = tmp_path / "server.pid"

    # Unrelated PID must NOT be killed
    pid_file.write_text("99999", encoding="utf-8")
    with (
        patch("ai_net_guard.cli._win32_process_cmdline", return_value="C:\\Windows\\notepad.exe"),
        patch("ai_net_guard.cli.subprocess.run") as mock_run,
    ):
        rc = cli.cmd_stop(argparse.Namespace())
    assert rc == 0
    assert not pid_file.exists()
    mock_run.assert_not_called()

    # Matching ai_net_guard PID IS killed
    pid_file.write_text("88888", encoding="utf-8")
    with (
        patch("ai_net_guard.cli._win32_process_cmdline", return_value="pythonw.exe -m ai_net_guard.cli serve"),
        patch("ai_net_guard.cli.subprocess.run") as mock_run,
    ):
        rc = cli.cmd_stop(argparse.Namespace())
    assert rc == 0
    mock_run.assert_called_once()
    assert mock_run.call_args[0][0][:4] == ["taskkill", "/PID", "88888", "/T"]


def test_cli_open_uses_msedge_or_startfile_on_win32(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    args = argparse.Namespace(port=18888)
    with (
        patch("ai_net_guard.cli._is_dashboard_alive", return_value=True),
        patch("ai_net_guard.cli._focus_existing_dashboard_window", return_value=False),
        patch("ai_net_guard.cli._is_open_debounced", return_value=False),
        patch("ai_net_guard.cli._find_msedge_exe", return_value=r"C:\Edge\msedge.exe"),
        patch("ai_net_guard.cli.subprocess.Popen") as mock_popen,
    ):
        rc = cli.cmd_open(args)
    assert rc == 0
    mock_popen.assert_called_once()
    assert "--app=http://127.0.0.1:18888" in mock_popen.call_args[0][0]


def test_speedtest_win32_commands_and_native_guard(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    assert _ping_cmd(4, "223.5.5.5", 4) == ["ping", "-n", "4", "-w", "1000", "223.5.5.5"]
    with patch("ai_net_guard.speedtest.shutil.which", return_value=None):
        assert _curl_bin() == "curl.exe"
    assert os.devnull in ("nul", "/dev/null")

    mgr = SpeedtestManager(history_path=tmp_path / "st.json")
    with patch("ai_net_guard.speedtest.Path.is_file", return_value=False):
        ok, msg = mgr.start(mode="native")
    assert ok is False
    assert "macOS" in msg


def test_decode_subprocess_bytes_handles_cp936_gbk() -> None:
    sample = "无线局域网适配器 WLAN:\n   DNS 服务器 . . . : 192.168.1.1\n   丢失 = 0 (0% 丢失)，最短 = 2ms，最长 = 10ms，平均 = 5ms"
    gbk_bytes = sample.encode("cp936")
    decoded = _decode_subprocess_bytes(gbk_bytes)
    assert "无线局域网适配器 WLAN" in decoded
    assert parse_ping_output(decoded) == (2.0, 5.0, 10.0, None, 0.0)


def test_windows_route_and_ipconfig_exclude_meta_tunnel_and_virtual_adapters() -> None:
    route_out = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.228.0.1   10.228.114.249     35
          0.0.0.0          0.0.0.0       198.18.0.2       198.18.0.1      0
          0.0.0.0          0.0.0.0      100.121.0.1    100.121.82.57      5
          0.0.0.0          0.0.0.0      169.254.1.1    169.254.10.20      1
===========================================================================
"""
    gw, lan = parse_windows_route_default(route_out)
    assert (gw, lan) == ("10.228.0.1", "10.228.114.249")

    # Fallback when only virtual routes exist
    only_virtual = """
          0.0.0.0          0.0.0.0       198.18.0.2       198.18.0.1      0
"""
    assert parse_windows_route_default(only_virtual) == ("198.18.0.2", "198.18.0.1")

    ipcfg_with_meta = """
Unknown adapter Meta:

   Connection-specific DNS Suffix  . :
   IPv6 Address. . . . . . . . . . . : fdfe:dcba:9876::1
   IPv4 Address. . . . . . . . . . . : 198.18.0.1
   Subnet Mask . . . . . . . . . . . : 255.255.255.252
   Default Gateway . . . . . . . . . : fdfe:dcba:9876::2
                                       198.18.0.2
   DNS Servers . . . . . . . . . . . : 198.18.0.2

Unknown adapter Tailscale:

   IPv4 Address. . . . . . . . . . . : 100.121.82.57
   Default Gateway . . . . . . . . . : 100.121.0.1

Wireless LAN adapter WLAN:

   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.228.114.249
   Subnet Mask . . . . . . . . . . . : 255.255.0.0
   Default Gateway . . . . . . . . . : 10.228.0.1
   DNS Servers . . . . . . . . . . . : 10.228.0.1
"""
    iface, ip, cfg_gw, dns, fake = parse_windows_ipconfig(
        ipcfg_with_meta, target_lan_ip=lan, target_gateway=gw
    )
    assert iface == "WLAN"
    assert ip == "10.228.114.249"
    assert cfg_gw == "10.228.0.1"
    assert classify_network_label(iface, ip, cfg_gw) == "Wi-Fi 局域网"
    assert "198.18.0.2" in dns
    assert fake is True

    # Also verify without target_lan_ip / target_gateway (prefers physical NIC over Meta/Tailscale)
    iface_auto, ip_auto, gw_auto, dns_auto, fake_auto = parse_windows_ipconfig(ipcfg_with_meta)
    assert iface_auto == "WLAN"
    assert ip_auto == "10.228.114.249"
    assert gw_auto == "10.228.0.1"
    assert "198.18.0.2" in dns_auto
    assert fake_auto is True


def test_parse_windows_ipconfig_multiline_ipv6_first_gateway() -> None:
    ipcfg = """
Unknown adapter Meta:

   IPv4 Address. . . . . . . . . . . : 198.18.0.1
   Default Gateway . . . . . . . . . : fe80::1
                                       fdfe:dcba:9876::2
                                       198.18.0.2
   DNS Servers . . . . . . . . . . . : fe80::1%12
                                       198.18.0.2
"""
    iface, ip, gw, dns, fake = parse_windows_ipconfig(ipcfg)
    assert iface == "Meta"
    assert ip == "198.18.0.1"
    assert gw == "198.18.0.2"
    assert dns == ["198.18.0.2"]
    assert fake is True


def test_parse_ping_output_submillisecond_lt_1ms() -> None:
    win_en_lt1 = """
Pinging 10.228.0.1 with 32 bytes of data:
Reply from 10.228.0.1: bytes=32 time<1ms TTL=64

Ping statistics for 10.228.0.1:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = <1ms, Maximum = <1ms, Average = <1ms
"""
    assert parse_ping_output(win_en_lt1) == (0.5, 0.5, 0.5, None, 0.0)

    win_zh_lt1 = """
10.228.0.1 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 4，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = <1ms，最长 = 2ms，平均 = 1ms
"""
    assert parse_ping_output(win_zh_lt1) == (0.5, 1.0, 2.0, None, 0.0)


def test_antigravity_watchdog_matches_windows_winsock_and_tls_handshake_timeout(tmp_path: Path) -> None:
    log_file = tmp_path / "language_server.log"
    log_file.write_text("", encoding="utf-8")

    wd = AntigravityWatchdog(log_path=log_file, eof_threshold=2, seek_to_end=False)
    lines = [
        ('ERROR: logging before google.Init: I1213 00:55:08.256475    1133 machine_generate.go:596] '
        'Run: attempt 1 failed (stream reading error: read tcp 127.0.0.1:59888->127.0.0.1:7897: '
        'wsarecv: An existing connection was forcibly closed by the remote host.), retrying in 4s\n'),
        ('ERROR: logging before google.Init: I1213 00:55:58.545993    3998 machine_generate.go:596] '
        'Run: attempt 2 failed (request failed: Post "https://daily-cloudcode-pa.googleapis.com/'
        'v1internal:streamGenerateContent?alt=sse": net/http: TLS handshake timeout), retrying in 5.23s\n'),
    ]
    with log_file.open("a", encoding="utf-8") as fh:
        fh.writelines(lines)

    res = wd.poll(now_mono=100.0)
    assert res["new_eofs"] == 2
    assert res["recent_eof_count"] == 2
    assert res["should_heal"] is True

    summary = wd.inspect_recent_log(max_lines=100)
    assert summary["stream_retry_count"] == 2
    assert summary["error_breakdown"]["connection_reset_or_pipe"] == 1
    assert summary["error_breakdown"]["timeout"] == 1


def test_cli_open_focuses_existing_window_without_spawning(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    args = argparse.Namespace(port=18888)
    with (
        patch("ai_net_guard.cli._is_dashboard_alive", return_value=True),
        patch("ai_net_guard.cli._focus_existing_dashboard_window", return_value=True),
        patch("ai_net_guard.cli.subprocess.Popen") as mock_popen,
    ):
        rc = cli.cmd_open(args)
    assert rc == 0
    mock_popen.assert_not_called()


def test_cli_open_debounces_duplicate_launches(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path))
    args = argparse.Namespace(port=18888)
    with (
        patch("ai_net_guard.cli._is_dashboard_alive", return_value=True),
        patch("ai_net_guard.cli._focus_existing_dashboard_window", return_value=False),
        patch("ai_net_guard.cli._find_msedge_exe", return_value=r"C:\Edge\msedge.exe"),
        patch("ai_net_guard.cli.subprocess.Popen") as mock_popen,
    ):
        assert cli.cmd_open(args) == 0
        assert cli.cmd_open(args) == 0
    mock_popen.assert_called_once()


def test_cli_and_feishu_bot_do_not_eagerly_import_heavy_modules() -> None:
    import subprocess

    cli_check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, ai_net_guard.cli; "
                "bad = [m for m in ('lark_oapi', 'fastapi', 'uvicorn', 'httpx') if m in sys.modules]; "
                "assert not bad, f'eagerly imported: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert cli_check.returncode == 0, cli_check.stderr

    bot_check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, ai_net_guard.feishu_bot; "
                "assert 'lark_oapi' not in sys.modules, 'lark_oapi eagerly imported'"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert bot_check.returncode == 0, bot_check.stderr


def test_resolve_agy_bin_finds_localappdata_agy_exe(tmp_path: Path, monkeypatch) -> None:
    from ai_net_guard import agy_bridge

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    agy_exe = tmp_path / "local" / "agy" / "bin" / "agy.exe"
    agy_exe.parent.mkdir(parents=True)
    agy_exe.write_bytes(b"")

    with patch("ai_net_guard.agy_bridge.shutil.which", return_value=None):
        found = agy_bridge.resolve_agy_bin()
    assert found == str(agy_exe)


def test_collect_search_dirs_reads_env_search_dirs(tmp_path: Path, monkeypatch) -> None:
    from ai_net_guard import agy_bridge

    extra_a = tmp_path / "projects_a"
    extra_b = tmp_path / "projects_b"
    extra_a.mkdir()
    extra_b.mkdir()
    monkeypatch.setenv("AI_NET_GUARD_SEARCH_DIRS", f"{extra_a}{os.pathsep}{extra_b}")

    _cwd, dirs = agy_bridge.collect_search_dirs()
    assert extra_a.resolve() in dirs
    assert extra_b.resolve() in dirs
