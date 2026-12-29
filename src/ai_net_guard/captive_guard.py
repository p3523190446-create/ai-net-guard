"""Silent LAN ghost-online & captive-portal auto-guard helpers.

Detects when a Wi-Fi / LAN interface has an active local IP and reachable
gateway, yet public internet traffic is blocked or hijacked by a captive portal
even when OS-level probes hit a local CDN mirror and falsely report "online".
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass

import httpx

from .diagnostics import LocalNetworkInfo, _subprocess_kwargs

NON_APPLE_CAPTIVE_PROBES: tuple[tuple[str, str], ...] = (
    ("http://www.msftconnecttest.com/connecttest.txt", "Microsoft Connect Test"),
    ("http://neverssl.com/", "NeverSSL"),
)

_JS_LOCATION_RE = re.compile(r"""location\.href\s*=\s*['"](https?://[^'"]+)['"]""", re.IGNORECASE)
_META_REFRESH_RE = re.compile(r"""url\s*=\s*['"]?(https?://[^"'>\s]+)""", re.IGNORECASE)
_POWERSTATE_RE = re.compile(r"CurrentPowerState\s*=\s*(\d+)", re.IGNORECASE)


@dataclass
class CaptiveProbeResult:
    state: str  # "online" | "captive_redirect" | "blocked_or_zombie"
    probe_url: str = ""
    redirect_url: str = ""
    detail: str = ""


def is_private_lan_ipv4(ip: str) -> bool:
    """Return True only for RFC1918 private LAN IPv4 addresses."""
    raw = (ip or "").strip()
    if not raw or raw.startswith(("127.", "169.254.", "198.18.", "198.19.")):
        return False
    try:
        addr = ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError:
        return False
    return (
        addr in ipaddress.IPv4Network("10.0.0.0/8")
        or addr in ipaddress.IPv4Network("172.16.0.0/12")
        or addr in ipaddress.IPv4Network("192.168.0.0/16")
    )


def is_mobile_hotspot_lan(lan_ip: str, gateway_ip: str) -> bool:
    """Return True for typical phone tethering subnets so we never bounce hotspots."""
    ip = (lan_ip or "").strip()
    gw = (gateway_ip or "").strip()
    return ip.startswith(("172.20.10.", "192.168.43.")) or gw in {"172.20.10.1", "192.168.43.1"}


def is_candidate_captive_lan(local_net: LocalNetworkInfo) -> bool:
    """Return True when the device is actively associated with a non-hotspot LAN."""
    if not (local_net.interface or "").strip():
        return False
    if not (local_net.gateway_ip or "").strip():
        return False
    if not is_private_lan_ipv4(local_net.lan_ip):
        return False
    if is_mobile_hotspot_lan(local_net.lan_ip, local_net.gateway_ip):
        return False
    return local_net.gateway_ms is not None


def extract_portal_redirect_url(
    status_code: int,
    headers: Mapping[str, str],
    body: str,
    fallback_url: str,
) -> str:
    """Extract an HTTP(S) portal URL from redirect headers or HTML/JS bodies."""
    if 300 <= status_code < 400:
        location = ""
        for k, v in headers.items():
            if k.lower() == "location":
                location = (v or "").strip()
                break
        if location.startswith(("http://", "https://")):
            return location

    text = body or ""
    for pattern in (_JS_LOCATION_RE, _META_REFRESH_RE):
        m = pattern.search(text)
        if m:
            candidate = m.group(1).strip()
            if candidate.startswith(("http://", "https://")):
                return candidate

    return fallback_url


async def probe_non_apple_captive_portal(timeout: float = 4.0) -> CaptiveProbeResult:
    """Probe non-Apple plaintext HTTP endpoints directly (bypassing system proxy)."""
    last_error = "all probes failed"
    try:
        async with httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=timeout,
        ) as client:
            for url, marker in NON_APPLE_CAPTIVE_PROBES:
                try:
                    resp = await client.get(url)
                except (httpx.HTTPError, OSError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    continue

                if resp.status_code == 200 and marker in resp.text:
                    return CaptiveProbeResult(
                        state="online",
                        probe_url=url,
                        detail="公网明文 HTTP 连通",
                    )

                if 300 <= resp.status_code < 400 or resp.status_code == 200:
                    redirect_url = extract_portal_redirect_url(
                        resp.status_code,
                        resp.headers,
                        resp.text,
                        fallback_url=url,
                    )
                    return CaptiveProbeResult(
                        state="captive_redirect",
                        probe_url=url,
                        redirect_url=redirect_url,
                        detail=f"检测到认证门户拦截 (HTTP {resp.status_code})",
                    )

                last_error = f"HTTP {resp.status_code}"
    except (httpx.HTTPError, OSError) as exc:
        last_error = f"{type(exc).__name__}: {exc}"

    return CaptiveProbeResult(
        state="blocked_or_zombie",
        probe_url=NON_APPLE_CAPTIVE_PROBES[-1][0],
        detail=last_error,
    )


def parse_display_power_state(output: str) -> bool:
    """Return True when IODisplayWrangler power state indicates display is awake (>= 4)."""
    text = output or ""
    m = _POWERSTATE_RE.search(text)
    if m:
        return int(m.group(1)) >= 4

    for line in text.splitlines():
        if "IODisplayWrangler" in line:
            # Typical format: IODisplayWrangler  USEABLE  4  4 ...
            parts = line.split()
            for token in parts[1:]:
                if token.isdigit():
                    return int(token) >= 4
    return False


def is_macos_display_awake() -> bool:
    """Fail-safe display-awake check so we never bounce Wi-Fi during sleep / DarkWake."""
    if sys.platform != "darwin":
        return False
    try:
        res = subprocess.run(
            ["pmset", "-g", "powerstate", "IODisplayWrangler"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            **_subprocess_kwargs(),
        )
        if res.returncode != 0:
            return False
        return parse_display_power_state(res.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return False


def flush_macos_dns_cache() -> bool:
    """Flush macOS DNS cache silently without sudo."""
    if sys.platform != "darwin":
        return False
    try:
        res = subprocess.run(
            ["dscacheutil", "-flushcache"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
            **_subprocess_kwargs(),
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def open_url_background(url: str) -> bool:
    """Open an HTTP(S) URL in the background without stealing window focus."""
    target = (url or "").strip()
    if not target.startswith(("http://", "https://")):
        return False
    if sys.platform != "darwin":
        return False
    try:
        res = subprocess.run(
            ["open", "-g", target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4.0,
            check=False,
            **_subprocess_kwargs(),
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


async def bounce_macos_wifi(interface: str = "en0", off_seconds: float = 10.0) -> tuple[bool, str]:
    """Turn Wi-Fi off long enough to drop a stale gateway session, then reconnect."""
    if sys.platform != "darwin":
        return False, "非 macOS 环境"
    iface = (interface or "en0").strip()
    try:
        off_res = await asyncio.to_thread(
            subprocess.run,
            ["networksetup", "-setairportpower", iface, "off"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
            **_subprocess_kwargs(),
        )
        if off_res.returncode != 0:
            detail = (off_res.stderr or off_res.stdout or "关闭 Wi-Fi 失败").strip()
            return False, detail
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)

    await asyncio.sleep(max(0.0, float(off_seconds)))

    try:
        on_res = await asyncio.to_thread(
            subprocess.run,
            ["networksetup", "-setairportpower", iface, "on"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
            **_subprocess_kwargs(),
        )
        if on_res.returncode != 0:
            detail = (on_res.stderr or on_res.stdout or "开启 Wi-Fi 失败").strip()
            return False, detail
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)

    await asyncio.sleep(4.0)
    return True, "Wi-Fi 已静默重连"
