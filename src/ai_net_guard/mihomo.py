"""Clash / Mihomo External Controller REST API client and auto-healing logic."""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

DEFAULT_MANAGED_PARENTS: tuple[str, ...] = ("🤖 AI", "✨ Gemini", "🎬 影音")

INFO_NODE_RE = re.compile(
    r"剩余|流量|过期|到期|官网|网址|群|通知|维护|重置|套餐|距离|客服|返利|购买|试用|\bDIRECT\b|\bREJECT\b|\bPASS(?:-RULE)?\b",
    re.IGNORECASE,
)
RESTRICTED_NODE_RE = re.compile(r"香港|港|HK|Hong\s*Kong|中国|CN|澳门|MO|Macau|俄|RU|Russia", re.IGNORECASE)
PREFERRED_NODE_RE = re.compile(
    r"日本|东京|大阪|JP|Japan|新加坡|狮城|SG|Singapore|台湾|台北|TW|Taiwan|美国|US|America|洛杉矶|圣何塞|硅谷|韩国|KR",
    re.IGNORECASE,
)

HY2_RE = re.compile(r"hy2|hysteria", re.IGNORECASE)
IPV6_RE = re.compile(r"ipv6", re.IGNORECASE)
HOME_RE = re.compile(r"家宽")
BACKUP_RE = re.compile(r"优选|备用")
ANYTLS_TCP_RE = re.compile(r"anytls|\btcp\b", re.IGNORECASE)
FAMILY_STRIP_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:anytls|vless|tcp|hy2|hysteria2|ipv6|cd|bgp)(?![A-Za-z0-9])|备用|优选",
    re.IGNORECASE,
)
SELECTABLE_GROUP_TYPES = {"Selector", "Fallback", "URLTest", "Direct", "Reject", "RejectDrop", "Compatible", "Pass", "PassRule"}

NODE_COUNTRY_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"日本|东京|大阪|\bJP\b|Japan", re.IGNORECASE), "🇯🇵"),
    (re.compile(r"新加坡|狮城|\bSG\b|Singapore", re.IGNORECASE), "🇸🇬"),
    (re.compile(r"台湾|台北|\bTW\b|Taiwan", re.IGNORECASE), "🇹🇼"),
    (re.compile(r"美国|洛杉矶|硅谷|西雅图|纽约|\bUS\b|America|USA", re.IGNORECASE), "🇺🇸"),
    (re.compile(r"韩国|首尔|\bKR\b|Korea", re.IGNORECASE), "🇰🇷"),
    (re.compile(r"香港|港|\bHK\b|Hong\s*Kong", re.IGNORECASE), "🇭🇰"),
    (re.compile(r"英国|伦敦|\bUK\b|\bGB\b|Britain", re.IGNORECASE), "🇬🇧"),
    (re.compile(r"德国|法兰克福|\bDE\b|Germany", re.IGNORECASE), "🇩🇪"),
    (re.compile(r"法国|巴黎|\bFR\b|France", re.IGNORECASE), "🇫🇷"),
    (re.compile(r"加拿大|\bCA\b|Canada", re.IGNORECASE), "🇨🇦"),
    (re.compile(r"澳大利亚|澳洲|悉尼|\bAU\b|Australia", re.IGNORECASE), "🇦🇺"),
    (re.compile(r"印度|\bIN\b|India", re.IGNORECASE), "🇮🇳"),
    (re.compile(r"俄|莫斯科|\bRU\b|Russia", re.IGNORECASE), "🇷🇺"),
    (re.compile(r"中国|\bCN\b|China", re.IGNORECASE), "🇨🇳"),
]


def classify_node(name: str) -> tuple[str, str]:
    """Return (flag_emoji, tag) where tag is info|restricted|recommended|normal."""
    flag = "🌐"
    for pattern, emoji in NODE_COUNTRY_PATTERNS:
        if pattern.search(name):
            flag = emoji
            break

    if INFO_NODE_RE.search(name):
        tag = "info"
    elif RESTRICTED_NODE_RE.search(name):
        tag = "restricted"
    elif PREFERRED_NODE_RE.search(name):
        tag = "recommended"
    else:
        tag = "normal"
    return flag, tag


@dataclass
class MihomoStatus:
    connected: bool
    api_url: str = ""
    version: str = ""
    active_group: str = ""
    current_node: str = ""
    all_groups: list[str] | None = None
    group_nodes: list[str] | None = None
    node_items: list[dict[str, Any]] | None = None
    error: str = ""
    mode: str = "rule"
    global_node: str = ""


def is_anytls_node(name: str, proxies_map: dict[str, Any] | None = None) -> bool:
    """Return True if *name* uses the AnyTLS protocol (by Mihomo metadata or node label)."""
    meta = proxies_map.get(name) if isinstance(proxies_map, dict) else None
    ptype = str(meta.get("type") or "").lower() if isinstance(meta, dict) else ""
    return ptype == "anytls" or "anytls" in name.lower()


def node_exit_family(name: str) -> str:
    """Normalize sibling protocol/role variants of the same exit into one family key."""
    raw = (name or "").strip()
    if "优选" in raw and not re.search(r"东京|大阪|新加坡|狮城|台湾|台北|洛杉矶|圣何塞|硅谷|西雅图|纽约|首尔|伦敦|法兰克福|巴黎", raw):
        collapsed = re.sub(r"[\s·|_-]*0*\d{1,2}\s*$", "", raw)
        collapsed = re.sub(r"\s+", " ", collapsed).strip()
        if collapsed:
            return collapsed
    cleaned = FAMILY_STRIP_RE.sub(" ", raw)
    cleaned = cleaned.replace("·", " ").replace("|", " ")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or raw


def _hotspot_sort_key(name: str, proxies_map: dict[str, Any] | None = None) -> tuple[int, int, int, int, str]:
    """Order AI candidates for China Mobile hotspot survival: IPv6 > AnyTLS > TCP > others > Hy2."""
    meta = proxies_map.get(name) if isinstance(proxies_map, dict) else None
    ptype = str(meta.get("type") or "").lower() if isinstance(meta, dict) else ""

    is_home = bool(HOME_RE.search(name))
    is_backup = bool(BACKUP_RE.search(name))
    is_hy2 = ptype == "hysteria2" or bool(HY2_RE.search(name))
    is_ipv6 = bool(IPV6_RE.search(name))
    is_pref = bool(PREFERRED_NODE_RE.search(name))
    is_anytls = is_anytls_node(name, proxies_map=proxies_map)
    is_tcp_like = (ptype in {"anytls", "vless"} and not is_hy2) or bool(ANYTLS_TCP_RE.search(name))

    if is_ipv6 and not is_home:
        tier = 0
    elif is_pref and is_tcp_like and not is_hy2:
        tier = 1 if not is_home else 2
    elif is_pref and not is_hy2:
        tier = 2
    elif (is_tcp_like or (is_ipv6 and is_home)) and not is_hy2:
        tier = 3
    else:
        tier = 4

    proto_rank = 0 if is_anytls else (1 if is_tcp_like else 2)
    sub = 1 if is_home else (2 if is_backup else 0)
    region_idx = len(NODE_COUNTRY_PATTERNS)
    for idx, (pat, _) in enumerate(NODE_COUNTRY_PATTERNS):
        if pat.search(name):
            region_idx = idx
            break
    # Put Singapore before Japan inside same sub-tier if not explicitly different
    if region_idx == 1:
        region_rank = 0  # SG
    elif region_idx == 0:
        region_rank = 1  # JP
    else:
        region_rank = region_idx
    return (tier, sub, proto_rank, region_rank, name)


def filter_clean_ai_nodes(names: list[str], proxies_map: dict[str, Any] | None = None) -> list[str]:
    """Exclude provider notice lines and AI-restricted regions; prioritize hotspot-resilient nodes."""
    usable = [n for n in names if isinstance(n, str) and n.strip() and not INFO_NODE_RE.search(n)]
    non_restricted = [n for n in usable if not RESTRICTED_NODE_RE.search(n)]
    pool = non_restricted if non_restricted else usable
    return sorted(pool, key=lambda n: _hotspot_sort_key(n, proxies_map=proxies_map))


def is_leaf_proxy(name: str, proxies: dict[str, Any]) -> bool:
    """Return True if *name* is an actual proxy endpoint rather than a group/builtin."""
    meta = proxies.get(name)
    if not isinstance(meta, dict):
        return False
    if meta.get("all"):
        return False
    return str(meta.get("type") or "") not in SELECTABLE_GROUP_TYPES


def resolve_leaf_node(proxies: dict[str, Any], name: str) -> str:
    """Follow nested group `.now` selections until reaching the underlying leaf proxy."""
    current = name
    visited: set[str] = set()
    while current and current not in visited:
        visited.add(current)
        meta = proxies.get(current)
        if not isinstance(meta, dict) or not meta.get("all"):
            break
        nxt = str(meta.get("now") or "")
        if not nxt or nxt in visited:
            break
        current = nxt
    return current


def _chain_contains(proxies: dict[str, Any], start: str, target: str) -> bool:
    """Return True if following `.now` from *start* visits *target*."""
    current = start
    visited: set[str] = set()
    while current and current not in visited:
        if current == target:
            return True
        visited.add(current)
        meta = proxies.get(current)
        if not isinstance(meta, dict):
            break
        current = str(meta.get("now") or "")
    return False


def is_meta_group(name: str, proxies: dict[str, Any]) -> bool:
    """Return True if *name* is a nested routing/meta group rather than an exit node/region."""
    meta = proxies.get(name)
    if not isinstance(meta, dict):
        return False
    ptype = str(meta.get("type") or "")
    if ptype in {"Selector", "Fallback"}:
        return True
    if ptype == "URLTest":
        return not any(pat.search(name) for pat, _ in NODE_COUNTRY_PATTERNS)
    return False


def _count_non_meta_nodes(proxies: dict[str, Any], group_name: str) -> int:
    meta = proxies.get(group_name)
    if not isinstance(meta, dict):
        return 0
    nodes = [n for n in (meta.get("all") or []) if isinstance(n, str) and n.strip() and not INFO_NODE_RE.search(n)]
    return sum(1 for n in nodes if not is_meta_group(n, proxies))


def resolve_effective_selector_group(proxies: dict[str, Any], start_group: str) -> str:
    """Penetrate nested meta Selector groups down to the leaf Selector holding actual exit nodes."""
    current = start_group
    visited: set[str] = set()
    while current and current not in visited:
        visited.add(current)
        meta = proxies.get(current)
        if not isinstance(meta, dict):
            break
        if _count_non_meta_nodes(proxies, current) >= 2:
            return current

        now_target = str(meta.get("now") or "")
        now_meta = proxies.get(now_target) if now_target else None
        if isinstance(now_meta, dict) and now_meta.get("type") == "Selector" and now_target not in visited:
            current = now_target
            continue

        child_selectors = [
            n
            for n in (meta.get("all") or [])
            if isinstance(n, str)
            and n not in visited
            and isinstance(proxies.get(n), dict)
            and proxies[n].get("type") == "Selector"
        ]
        if not child_selectors:
            break
        child_selectors.sort(key=lambda g: _count_non_meta_nodes(proxies, g), reverse=True)
        current = child_selectors[0]
    return current


class MihomoClient:
    """Async REST client for Mihomo / Clash Meta External Controller."""

    def __init__(
        self,
        api_url: str = "http://127.0.0.1:9097",
        secret: str = "",
        managed_parents: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.secret = secret
        self.managed_parents: tuple[str, ...] = self._resolve_managed_parents(managed_parents)

    @staticmethod
    def _resolve_managed_parents(
        configured: list[str] | tuple[str, ...] | None = None,
    ) -> tuple[str, ...]:
        env_raw = os.environ.get("AI_NET_GUARD_MANAGED_GROUPS", "")
        env_groups = [x.strip() for x in env_raw.split(",") if x.strip()] if env_raw else []
        merged: list[str] = []
        for source in (DEFAULT_MANAGED_PARENTS, configured or (), env_groups):
            for item in source:
                if isinstance(item, str):
                    clean = item.strip()
                    if clean and clean not in merged:
                        merged.append(clean)
        return tuple(merged)

    def _headers(self) -> dict[str, str]:
        if self.secret:
            return {"Authorization": f"Bearer {self.secret}"}
        return {}

    async def probe_endpoint(self, url: str) -> str | None:
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=2.0) as client:
                resp = await client.get(f"{url.rstrip('/')}/version", headers=self._headers())
                if resp.status_code == 200:
                    data = resp.json()
                    return str(data.get("version") or "unknown")
        except (httpx.HTTPError, OSError, ValueError):
            return None
        return None

    async def resolve_api_url(self) -> str | None:
        candidates = [self.api_url, "http://127.0.0.1:9097", "http://127.0.0.1:9090"]
        seen: set[str] = set()
        for url in candidates:
            clean = url.rstrip("/")
            if not clean or clean in seen:
                continue
            seen.add(clean)
            if await self.probe_endpoint(clean) is not None:
                self.api_url = clean
                return clean
        return None

    async def fetch_proxies_map(self) -> dict[str, Any]:
        """Fetch raw Mihomo /proxies mapping; returns empty dict on failure."""
        base = self.api_url.rstrip("/")
        if not base:
            return {}
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=2.0) as client:
                resp = await client.get(f"{base}/proxies", headers=self._headers())
                if resp.status_code == 200:
                    data = resp.json().get("proxies")
                    return data if isinstance(data, dict) else {}
        except (httpx.HTTPError, OSError, ValueError):
            return {}
        return {}

    async def get_mode(self) -> str:
        """Read Mihomo runtime routing mode ('rule', 'global', 'direct'); '' if unavailable."""
        base = self.api_url.rstrip("/")
        if not base:
            return ""
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=2.0) as client:
                resp = await client.get(f"{base}/configs", headers=self._headers())
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        mode = str(data.get("mode") or "").strip().lower()
                        if mode in {"rule", "global", "direct"}:
                            return mode
        except (httpx.HTTPError, OSError, ValueError):
            return ""
        return ""

    async def set_mode(self, mode: str = "rule", close_connections: bool = True) -> tuple[bool, str]:
        """Switch Mihomo runtime routing mode via PATCH /configs."""
        target = (mode or "rule").strip().lower()
        if target not in {"rule", "global", "direct"}:
            return False, f"不支持的运行模式: {mode}"
        resolved = await self.resolve_api_url()
        if not resolved:
            return False, "Mihomo 控制接口未连接"
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=4.0) as client:
                resp = await client.patch(
                    f"{resolved}/configs",
                    json={"mode": target},
                    headers=self._headers(),
                )
                if resp.status_code in (200, 204):
                    if close_connections:
                        await self.close_all_connections()
                    return True, f"已将 Clash 运行模式切换为 {target.upper()}"
                return False, f"切换模式失败 HTTP {resp.status_code}: {resp.text}"
        except (httpx.HTTPError, OSError) as exc:
            return False, f"切换模式请求异常: {exc}"

    async def get_status(self, preferred_group: str = "🤖 AI-稳定池") -> MihomoStatus:
        resolved = await self.resolve_api_url()
        if not resolved:
            return MihomoStatus(
                connected=False,
                api_url=self.api_url,
                error="未检测到 Clash/Mihomo 控制端口 (9097/9090)；若仍在使用小火箭，请切换到 Clash Verge Rev 开启高级自愈。",
            )

        version = await self.probe_endpoint(resolved) or ""
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=4.0) as client:
                resp = await client.get(f"{resolved}/proxies", headers=self._headers())
                resp.raise_for_status()
                proxies: dict[str, Any] = resp.json().get("proxies", {})
        except (httpx.HTTPError, OSError, ValueError) as exc:
            return MihomoStatus(connected=False, api_url=resolved, error=f"读取代理组失败: {exc}")

        global_meta = proxies.get("GLOBAL")
        global_node = str(global_meta.get("now") or "") if isinstance(global_meta, dict) else ""
        detected_mode = await self.get_mode()
        mode = detected_mode or "rule"

        selectable_types = {"Selector", "Fallback", "URLTest"}
        groups = [
            name
            for name, meta in proxies.items()
            if isinstance(meta, dict) and meta.get("type") in selectable_types and name != "GLOBAL"
        ]

        active_group = ""
        if preferred_group in proxies:
            active_group = preferred_group
        else:
            for hint in ("AI", "稳定", "Proxy", "节点", "选择", "海外"):
                match = next((g for g in groups if hint.lower() in g.lower()), "")
                if match:
                    active_group = match
                    break
            if not active_group and groups:
                active_group = groups[0]

        if active_group:
            active_group = resolve_effective_selector_group(proxies, active_group)

        group_meta = proxies.get(active_group, {}) if active_group else {}
        raw_nodes = list(group_meta.get("all") or [])
        current_node = str(group_meta.get("now") or "")
        node_items = []
        for n in raw_nodes:
            flag, tag = classify_node(n)
            node_items.append({"name": n, "flag": flag, "tag": tag, "is_current": n == current_node})

        return MihomoStatus(
            connected=True,
            api_url=resolved,
            version=version,
            active_group=active_group,
            current_node=current_node,
            all_groups=groups,
            group_nodes=raw_nodes,
            node_items=node_items,
            mode=mode,
            global_node=global_node,
        )

    async def test_node_delay(
        self,
        node_name: str,
        test_url: str = "https://www.google.com/generate_204",
        timeout_ms: int = 4000,
    ) -> int | None:
        encoded = quote(node_name, safe="")
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=timeout_ms / 1000.0 + 1.5) as client:
                resp = await client.get(
                    f"{self.api_url}/proxies/{encoded}/delay",
                    params={"timeout": str(timeout_ms), "url": test_url},
                    headers=self._headers(),
                )
                if resp.status_code == 200:
                    delay = int(resp.json().get("delay") or 0)
                    return delay if delay > 0 else None
        except (httpx.HTTPError, OSError, ValueError):
            return None
        return None

    async def test_group_delays(self, group_name: str = "🤖 AI-稳定池", limit: int = 24) -> dict[str, int | None]:
        status = await self.get_status(preferred_group=group_name)
        if not status.connected:
            return {}
        nodes = [n for n in (status.group_nodes or []) if not INFO_NODE_RE.search(n)][:limit]
        if not nodes:
            return {}
        delays = await asyncio.gather(*(self.test_node_delay(n) for n in nodes))
        return dict(zip(nodes, delays))

    async def get_connections(self, limit: int = 25) -> list[dict[str, Any]]:
        resolved = await self.resolve_api_url()
        if not resolved:
            return []
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
                resp = await client.get(f"{resolved}/connections", headers=self._headers())
                if resp.status_code != 200:
                    return []
                conns = resp.json().get("connections") or []
        except (httpx.HTTPError, OSError, ValueError):
            return []

        items: list[dict[str, Any]] = []
        for c in conns[:limit]:
            meta = c.get("metadata") or {}
            host = meta.get("host") or meta.get("destinationIP") or ""
            items.append(
                {
                    "host": host,
                    "process": meta.get("process") or meta.get("processPath") or "未知进程",
                    "rule": c.get("rule") or "",
                    "chains": list(c.get("chains") or []),
                    "upload": int(c.get("upload") or 0),
                    "download": int(c.get("download") or 0),
                }
            )
        return items

    async def get_all_leaf_proxies(self) -> list[dict[str, Any]]:
        """Return all leaf proxy nodes across the subscription with live metadata."""
        proxies = await self.fetch_proxies_map()
        items: list[dict[str, Any]] = []
        for name, meta in proxies.items():
            if not isinstance(meta, dict):
                continue
            if not is_leaf_proxy(name, proxies):
                continue
            if INFO_NODE_RE.search(name):
                continue
            history = meta.get("history") or []
            delay: int | None = None
            if isinstance(history, list) and history:
                last_delay = history[-1].get("delay") if isinstance(history[-1], dict) else None
                if isinstance(last_delay, (int, float)) and last_delay > 0:
                    delay = int(last_delay)
            flag, tag = classify_node(name)
            items.append(
                {
                    "name": name,
                    "type": str(meta.get("type") or ""),
                    "alive": bool(meta.get("alive", False)),
                    "delay": delay,
                    "flag": flag,
                    "tag": tag,
                    "family": node_exit_family(name),
                }
            )
        items.sort(key=lambda x: _hotspot_sort_key(x["name"], proxies_map=proxies))
        return items

    async def reload_config(
        self,
        config_path: str | None = None,
        payload: str | None = None,
    ) -> tuple[bool, str]:
        """Hot-reload Mihomo runtime YAML via payload (preferred for SAFE_PATHS) or path fallback."""
        resolved = await self.resolve_api_url()
        if not resolved:
            return False, "Mihomo 控制接口未连接"
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=10.0) as client:
                if payload and payload.strip():
                    resp = await client.put(
                        f"{resolved}/configs",
                        params={"force": "true"},
                        json={"payload": payload},
                        headers=self._headers(),
                    )
                    if resp.status_code in (200, 204):
                        return True, "已通过 payload 热重载配置"
                    return False, f"热重载失败 HTTP {resp.status_code}: {resp.text}"

                if not config_path:
                    return False, "缺少 config_path 或 payload"

                resp = await client.put(
                    f"{resolved}/configs",
                    params={"force": "true"},
                    json={"path": config_path},
                    headers=self._headers(),
                )
                if resp.status_code in (200, 204):
                    return True, f"已热重载配置：{config_path}"
                if resp.status_code == 400 and "SAFE_PATHS" in resp.text:
                    p = Path(config_path)
                    if p.is_file():
                        file_payload = p.read_text(encoding="utf-8")
                        resp2 = await client.put(
                            f"{resolved}/configs",
                            params={"force": "true"},
                            json={"payload": file_payload},
                            headers=self._headers(),
                        )
                        if resp2.status_code in (200, 204):
                            return True, f"已通过 payload 回退热重载：{config_path}"
                        return False, f"payload 回退热重载失败 HTTP {resp2.status_code}: {resp2.text}"
                return False, f"热重载失败 HTTP {resp.status_code}: {resp.text}"
        except (httpx.HTTPError, OSError) as exc:
            return False, f"热重载请求异常: {exc}"

    async def close_all_connections(self) -> bool:
        """Close all active Mihomo connections (best-effort) so stale sockets are dropped."""
        resolved = await self.resolve_api_url()
        if not resolved:
            resolved = self.api_url.rstrip("/")
        if not resolved:
            return False
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
                resp = await client.delete(f"{resolved}/connections", headers=self._headers())
                return resp.status_code in (200, 204)
        except (httpx.HTTPError, OSError):
            return False

    async def switch_node(
        self,
        group_name: str,
        node_name: str,
        close_connections: bool = False,
        sync_parents: bool = False,
    ) -> tuple[bool, str]:
        resolved = await self.resolve_api_url()
        if not resolved:
            return False, "Mihomo 控制接口未连接"
        encoded_group = quote(group_name, safe="")
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=4.0) as client:
                resp = await client.put(
                    f"{resolved}/proxies/{encoded_group}",
                    json={"name": node_name},
                    headers=self._headers(),
                )
                if resp.status_code in (200, 204):
                    if sync_parents:
                        proxies_map = await self.fetch_proxies_map()
                        for parent in self.managed_parents:
                            p_meta = proxies_map.get(parent)
                            if (
                                isinstance(p_meta, dict)
                                and group_name in (p_meta.get("all") or [])
                                and not _chain_contains(proxies_map, parent, group_name)
                            ):
                                await self.switch_node(parent, group_name)
                    if close_connections:
                        await self.close_all_connections()
                    return True, f"已将 [{group_name}] 切换至节点: {node_name}"
                return False, f"切换失败 HTTP {resp.status_code}: {resp.text}"
        except (httpx.HTTPError, OSError) as exc:
            return False, f"切换请求异常: {exc}"

    async def test_and_select_best(
        self,
        preferred_group: str = "🤖 AI-稳定池",
        max_candidates: int = 24,
        allowed_nodes: set[str] | None = None,
        excluded_nodes: set[str] | None = None,
        excluded_families: set[str] | None = None,
        strict_whitelist: bool = False,
        close_connections: bool = True,
    ) -> tuple[bool, str, str | None]:
        """Probe candidate AI nodes concurrently and switch to the lowest-latency healthy one."""
        status = await self.get_status(preferred_group=preferred_group)
        if not status.connected or not status.active_group:
            return False, status.error or "未找到可切换的代理组", None

        raw_nodes = status.group_nodes or []
        proxies_map = await self.fetch_proxies_map()
        candidates = filter_clean_ai_nodes(raw_nodes, proxies_map=proxies_map or None)
        if proxies_map:
            leaf_only = [n for n in candidates if is_leaf_proxy(n, proxies_map)]
            if leaf_only:
                candidates = leaf_only
            else:
                non_meta = [n for n in candidates if not is_meta_group(n, proxies_map)]
                if non_meta:
                    candidates = non_meta

        if excluded_nodes:
            candidates = [n for n in candidates if n not in excluded_nodes]

        if allowed_nodes is not None:
            whitelisted = [n for n in candidates if n in allowed_nodes]
            if whitelisted:
                candidates = whitelisted
            elif strict_whitelist:
                return (
                    False,
                    f"代理组 [{status.active_group}] 中白名单内无可用候选节点（已拦截切出白名单）",
                    None,
                )

        excluded_current = {status.current_node}
        if proxies_map and status.current_node:
            resolved_leaf = resolve_leaf_node(proxies_map, status.current_node)
            if resolved_leaf:
                excluded_current.add(resolved_leaf)

        blocked_families = {node_exit_family(n) for n in excluded_current if n}
        if excluded_families:
            blocked_families.update(excluded_families)

        if len(candidates) > 1:
            non_family_candidates = [
                n for n in candidates
                if n not in excluded_current and node_exit_family(n) not in blocked_families
            ]
            if non_family_candidates:
                candidates = non_family_candidates
            else:
                filtered_candidates = [n for n in candidates if n not in excluded_current]
                if filtered_candidates:
                    candidates = filtered_candidates

        candidates = candidates[:max_candidates]
        if not candidates:
            return False, f"代理组 [{status.active_group}] 中没有可用的非受限候选节点", None

        healthy: list[tuple[str, int]] = []
        for probe_url in (
            "https://daily-cloudcode-pa.googleapis.com",
            "https://antigravity.google",
            "https://www.google.com/generate_204",
        ):
            delays = await asyncio.gather(
                *(self.test_node_delay(node, test_url=probe_url) for node in candidates)
            )
            healthy = [(node, delay) for node, delay in zip(candidates, delays) if delay is not None and delay > 0]
            if healthy:
                break
        if not healthy:
            return False, f"测试了 {len(candidates)} 个候选节点，全部超时无响应", None

        healthy.sort(
            key=lambda item: (
                item[1] + (0 if (is_anytls_node(item[0], proxies_map=proxies_map) or IPV6_RE.search(item[0])) else 120),
                item[1],
                item[0],
            )
        )
        best_node, best_delay = healthy[0]
        ok, msg = await self.switch_node(status.active_group, best_node)
        if ok:
            if proxies_map:
                for parent in self.managed_parents:
                    p_meta = proxies_map.get(parent)
                    if (
                        isinstance(p_meta, dict)
                        and status.active_group in (p_meta.get("all") or [])
                        and not _chain_contains(proxies_map, parent, status.active_group)
                    ):
                        await self.switch_node(parent, status.active_group)
            if close_connections:
                await self.close_all_connections()
            return True, f"{msg}（测速 {best_delay} ms）", best_node
        return False, msg, None
