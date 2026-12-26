"""Cross-platform Clash Verge Rev manager: import, edit, compile, backup, rollback, and 3-device export."""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import yaml

from . import __version__
from .config import (
    DEFAULT_MANAGED_PARENTS,
    AppConfig,
    get_effective_managed_parents,
    get_state_dir,
    load_allowed_nodes,
    save_allowed_nodes,
)
from .mihomo import (
    HOME_RE,
    HY2_RE,
    INFO_NODE_RE,
    IPV6_RE,
    RESTRICTED_NODE_RE,
    MihomoClient,
    _hotspot_sort_key,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]

POOL_START_MARKER = "// <<AI_NET_GUARD_POOL_START>>"
POOL_END_MARKER = "// <<AI_NET_GUARD_POOL_END>>"
MANAGED_PARENTS_START = "// <<AI_NET_GUARD_MANAGED_PARENTS_START>>"
MANAGED_PARENTS_END = "// <<AI_NET_GUARD_MANAGED_PARENTS_END>>"
CUSTOM_DIRECT_START = "// <<AI_NET_GUARD_CUSTOM_DIRECT_START>>"
CUSTOM_DIRECT_END = "// <<AI_NET_GUARD_CUSTOM_DIRECT_END>>"
CUSTOM_PROXY_START = "// <<AI_NET_GUARD_CUSTOM_PROXY_START>>"
CUSTOM_PROXY_END = "// <<AI_NET_GUARD_CUSTOM_PROXY_END>>"

MAIN_GROUP = "🎯 出海总控"
STABLE_GROUP = "🤖 AI-稳定池"
EMERGENCY_GROUP = "🛟 全量应急（人工直选）"
BLOCKED_GROUP = "🚫 不可用"
MANAGED_PARENTS = DEFAULT_MANAGED_PARENTS

UNIFIED_DIRECT_RULES: list[str] = [
    "DOMAIN-SUFFIX,deepseek.com,DIRECT",
    "DOMAIN-SUFFIX,deepseek.ai,DIRECT",
    "DOMAIN-SUFFIX,moonshot.cn,DIRECT",
    "DOMAIN-SUFFIX,kimi.ai,DIRECT",
    "DOMAIN-SUFFIX,doubao.com,DIRECT",
    "DOMAIN-SUFFIX,volces.com,DIRECT",
    "DOMAIN-SUFFIX,qwen.ai,DIRECT",
    "DOMAIN-SUFFIX,dashscope.aliyuncs.com,DIRECT",
    "DOMAIN-SUFFIX,aliyuncs.com,DIRECT",
    "DOMAIN-SUFFIX,bigmodel.cn,DIRECT",
    "DOMAIN-SUFFIX,qishui.com,DIRECT",
    "DOMAIN-SUFFIX,douyin.com,DIRECT",
    "DOMAIN-SUFFIX,douyinvod.com,DIRECT",
    "DOMAIN-SUFFIX,douyinpic.com,DIRECT",
    "DOMAIN-SUFFIX,douyinstatic.com,DIRECT",
    "DOMAIN-SUFFIX,snssdk.com,DIRECT",
    "DOMAIN-SUFFIX,ctobsnssdk.com,DIRECT",
    "DOMAIN-SUFFIX,zijieapi.com,DIRECT",
    "DOMAIN-SUFFIX,pstatp.com,DIRECT",
    "DOMAIN-SUFFIX,ibytedtos.com,DIRECT",
    "DOMAIN-SUFFIX,byteimg.com,DIRECT",
    "DOMAIN-SUFFIX,bytegoofy.com,DIRECT",
    "DOMAIN-SUFFIX,bytescm.com,DIRECT",
    "DOMAIN-SUFFIX,bytednsdoc.com,DIRECT",
    "DOMAIN-SUFFIX,zjcdn.com,DIRECT",
    "DOMAIN-SUFFIX,amemv.com,DIRECT",
    "DOMAIN-SUFFIX,bytecdn.cn,DIRECT",
    "DOMAIN-SUFFIX,bytedance.com,DIRECT",
    "DOMAIN-SUFFIX,feishu.cn,DIRECT",
    "DOMAIN-SUFFIX,xiaohongshu.com,DIRECT",
    "DOMAIN-SUFFIX,xhscdn.com,DIRECT",
    "DOMAIN-SUFFIX,bilibili.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
    "DOMAIN-SUFFIX,hdslb.com,DIRECT",
    "DOMAIN-SUFFIX,zhihu.com,DIRECT",
    "DOMAIN-SUFFIX,zhimg.com,DIRECT",
    "DOMAIN-SUFFIX,taobao.com,DIRECT",
    "DOMAIN-SUFFIX,tmall.com,DIRECT",
    "DOMAIN-SUFFIX,alicdn.com,DIRECT",
    "DOMAIN-SUFFIX,alipay.com,DIRECT",
    "DOMAIN-SUFFIX,jd.com,DIRECT",
    "DOMAIN-SUFFIX,360buyimg.com,DIRECT",
    "DOMAIN-SUFFIX,weibo.com,DIRECT",
    "DOMAIN-SUFFIX,sinaimg.cn,DIRECT",
    "DOMAIN-SUFFIX,163.com,DIRECT",
    "DOMAIN-SUFFIX,126.net,DIRECT",
    "DOMAIN-SUFFIX,netease.com,DIRECT",
    "DOMAIN-SUFFIX,baidu.com,DIRECT",
    "DOMAIN-SUFFIX,bdstatic.com,DIRECT",
    "DOMAIN-SUFFIX,bcebos.com,DIRECT",
    "DOMAIN-SUFFIX,meituan.com,DIRECT",
    "DOMAIN-SUFFIX,dianping.com,DIRECT",
    "DOMAIN-SUFFIX,pinduoduo.com,DIRECT",
    "DOMAIN-SUFFIX,yangkeduo.com,DIRECT",
    "DOMAIN-SUFFIX,csdn.net,DIRECT",
    "DOMAIN-SUFFIX,gitee.com,DIRECT",
    "DOMAIN-SUFFIX,wps.cn,DIRECT",
    "DOMAIN-SUFFIX,mihoyo.com,DIRECT",
    "DOMAIN-SUFFIX,tencent.com,DIRECT",
    "DOMAIN-SUFFIX,gtimg.com,DIRECT",
    "DOMAIN-SUFFIX,qpic.cn,DIRECT",
    "DOMAIN-SUFFIX,myapp.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,weixin.qq.com,DIRECT",
    "DOMAIN-SUFFIX,wechat.com,DIRECT",
    "DOMAIN-SUFFIX,edu.cn,DIRECT",
    "GEOIP,LAN,DIRECT,no-resolve",
]

UNIFIED_PROXY_RULES: list[str] = [
    "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
    f"DOMAIN-SUFFIX,antigravity.google,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,generativelanguage.googleapis.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,aicode.googleapis.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,googleapis.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,google.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,google.com.hk,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,gstatic.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,gemini.google.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,gemini.app.google,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,gemini.gstatic.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,clients6.google.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,notebooklm.google.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,aistudio.google.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,openai.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,chatgpt.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,oaistatic.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,oaiusercontent.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,anthropic.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,claude.ai,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,cursor.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,cursor.sh,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,github.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,githubusercontent.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,notion.so,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,notion.site,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,youtube.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,googlevideo.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,x.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,twitter.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,telegram.org,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,t.me,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,cloudflare.com,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,npmjs.org,{MAIN_GROUP}",
    f"DOMAIN-SUFFIX,pypi.org,{MAIN_GROUP}",
]

CN_TAIL_RULES: list[str] = ["GEOSITE,cn,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT"]

DEFAULT_FAKE_IP_FILTER: list[str] = [
    "*.lan",
    "*.local",
    "*.localhost",
    "*.test",
    "localhost.ptlogin2.qq.com",
    "+.stun.*.*",
    "+.stun.*.*.*",
    "+.stun.*.*.*.*",
    "lens.l.google.com",
    "*.srv.nintendo.net",
    "+.stun.playstation.net",
    "xbox.*.*.microsoft.com",
    "*.*.xboxlive.com",
    "+.msftncsi.com",
    "+.msftconnecttest.com",
]

DOMAIN_CLEAN_RE = re.compile(r"^(?:DOMAIN(?:-SUFFIX|-KEYWORD)?,)?([A-Za-z0-9*._-]+)$")


def extract_url_hostname(url: str) -> str:
    """Extract a clean non-IP, non-localhost domain hostname from a subscription URL."""
    clean = (url or "").strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in {"localhost", "local"} or "." not in host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except ValueError:
        pass
    if not DOMAIN_CLEAN_RE.match(host):
        return ""
    return host


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_script_normalized(path: Path) -> str:
    """Hash a Clash override JS file while normalizing the local-only managedParents block."""
    if not path.is_file():
        return ""
    text = path.read_text(encoding="utf-8")
    if MANAGED_PARENTS_START in text and MANAGED_PARENTS_END in text:
        text = _replace_marker_block(text, MANAGED_PARENTS_START, MANAGED_PARENTS_END, "")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _mask_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return "***"
    parts = parsed.path.split("/")
    if len(parts) > 2 and len(parts[-1]) > 8:
        masked_tail = parts[-1][:4] + "***" + parts[-1][-3:]
        parts[-1] = masked_tail
        path = "/".join(parts)
    elif len(parsed.path) > 12:
        path = parsed.path[:8] + "***"
    else:
        path = parsed.path
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def _parse_subscription_userinfo(header_value: str) -> dict[str, int]:
    out: dict[str, int] = {}
    if not header_value:
        return out
    for part in header_value.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k in {"upload", "download", "total", "expire"} and v.isdigit():
            out[k] = int(v)
    return out


def normalize_domain_list(domains: list[str] | None) -> list[str]:
    """Normalize and deduplicate custom domain entries."""
    if not domains:
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in domains:
        if not isinstance(raw, str):
            continue
        item = raw.strip().lstrip(".").lower()
        # Strip accidental rule prefix/suffix like DOMAIN-SUFFIX,foo.com,DIRECT
        if item.startswith(("domain-suffix,", "domain,", "domain-keyword,")):
            parts = [p.strip() for p in item.split(",")]
            if len(parts) >= 2:
                item = parts[1].lstrip(".")
        if item.startswith(("http://", "https://")):
            item = (urlparse(item).hostname or "").lower()
        item = item.split("/")[0].split(":")[0].strip()
        if not item or " " in item or "," in item or not DOMAIN_CLEAN_RE.match(item):
            continue
        if item not in seen:
            seen.add(item)
            cleaned.append(item)
    return cleaned


def parse_whitelist_import(raw_text: str) -> list[str]:
    """Parse whitelist import from JSON array, audit.json (clean_nodes), or newline text."""
    text = (raw_text or "").strip()
    if not text:
        return []

    items: list[str] = []
    if text.startswith(("[", "{")):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                items = [str(x).strip() for x in parsed if isinstance(x, str) and x.strip()]
            elif isinstance(parsed, dict):
                if isinstance(parsed.get("clean_nodes"), list):
                    items = [str(x).strip() for x in parsed["clean_nodes"] if isinstance(x, str) and x.strip()]
                elif isinstance(parsed.get("allowed_nodes"), list):
                    items = [str(x).strip() for x in parsed["allowed_nodes"] if isinstance(x, str) and x.strip()]
                elif isinstance(parsed.get("nodes"), list):
                    items = [str(x).strip() for x in parsed["nodes"] if isinstance(x, str) and x.strip()]
                else:
                    raise ValueError("JSON 对象缺少 clean_nodes / allowed_nodes / nodes 字段")  # noqa: TRY004
            else:
                raise ValueError("不支持的 JSON 结构")  # noqa: TRY004
        except ValueError as exc:
            raise ValueError(f"JSON 解析失败：{exc}") from exc
    else:
        for line in text.splitlines():
            clean = line.strip()
            if not clean or clean.startswith("#"):
                continue
            clean = clean.lstrip("-").strip().strip('"').strip("'").rstrip(",").strip()
            if clean:
                items.append(clean)

    seen: set[str] = set()
    out: list[str] = []
    for name in items:
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _format_rule_lines(domains: list[str], target: str, indent: str = "    ") -> str:
    return "\n".join(f'{indent}"DOMAIN-SUFFIX,{d},{target}",' for d in domains)


def _replace_marker_block(content: str, start_marker: str, end_marker: str, body: str) -> str:
    pattern = re.compile(
        rf"([ \t]*{re.escape(start_marker)}\r?\n).*?([ \t]*{re.escape(end_marker)})",
        re.DOTALL,
    )
    if not pattern.search(content):
        raise ValueError(f"脚本缺少标记块：{start_marker} .. {end_marker}")
    replacement_body = (body.rstrip("\n") + "\n") if body.strip() else ""
    return pattern.sub(lambda m: f"{m.group(1)}{replacement_body}{m.group(2)}", content, count=1)


def _read_yaml_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _is_usable_proxy(proxy: dict[str, Any]) -> bool:
    name = str(proxy.get("name") or "").strip()
    if not name or INFO_NODE_RE.search(name):
        return False
    ptype = str(proxy.get("type") or "").lower()
    return ptype != "reject"


def _is_ipv6_proxy(proxy: dict[str, Any]) -> bool:
    name = str(proxy.get("name") or "")
    server = str(proxy.get("server") or "")
    return bool(IPV6_RE.search(name)) or (":" in server)


def _build_tiered_nodes(proxies: list[dict[str, Any]]) -> list[str]:
    usable = [p for p in proxies if isinstance(p, dict) and _is_usable_proxy(p)]
    clean = [p for p in usable if not RESTRICTED_NODE_RE.search(str(p.get("name") or ""))]
    source = clean if clean else usable
    proxies_map = {str(p.get("name")): {"type": str(p.get("type") or "")} for p in source}
    names = [str(p.get("name")) for p in source]
    names = [
        n
        for n in names
        if not (
            (str(proxies_map[n]["type"]).lower() == "hysteria2" or HY2_RE.search(n))
            and not _is_ipv6_proxy(next(p for p in source if p.get("name") == n))
        )
    ] or names
    ordered = sorted(names, key=lambda n: _hotspot_sort_key(n, proxies_map=proxies_map))
    seen: set[str] = set()
    out: list[str] = []
    for n in ordered:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


class ClashVergeManager:
    """Manage Clash Verge Rev profiles, scripts, runtime YAML compilation, backups, and exports."""

    def __init__(
        self,
        config: AppConfig,
        override_script_path: Path | None = None,
        clash_dir: Path | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.override_script_path = override_script_path or (PROJECT_ROOT / "clash-ai-override.js")
        self._explicit_clash_dir = clash_dir
        self._explicit_state_dir = state_dir

    def resolve_clash_dir(self) -> Path:
        if self._explicit_clash_dir is not None:
            return self._explicit_clash_dir
        if self.config.clash_verge_dir and self.config.clash_verge_dir.strip():
            return Path(self.config.clash_verge_dir).expanduser()
        if os.name == "nt":
            appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
            return Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev"
        return Path.home() / "Library" / "Application Support" / "io.github.clash-verge-rev.clash-verge-rev"

    def _state_dir(self) -> Path:
        return self._explicit_state_dir if self._explicit_state_dir is not None else get_state_dir()

    def backups_dir(self) -> Path:
        return self._state_dir() / "backups"

    def exports_dir(self) -> Path:
        return self._state_dir() / "exports"

    def _profiles_yaml_path(self) -> Path:
        return self.resolve_clash_dir() / "profiles.yaml"

    def _runtime_yaml_path(self) -> Path:
        return self.resolve_clash_dir() / "clash-verge.yaml"

    def _clash_script_path(self) -> Path:
        return self.resolve_clash_dir() / "profiles" / "Script.js"

    def _config_yaml_path(self) -> Path:
        return self.resolve_clash_dir() / "config.yaml"

    def _merge_yaml_path(self) -> Path:
        return self.resolve_clash_dir() / "profiles" / "Merge.yaml"

    def _managed_parents(self) -> tuple[str, ...]:
        return get_effective_managed_parents(getattr(self.config, "managed_parent_groups", None))

    def _subscription_direct_hosts(self, extra_urls: list[str] | None = None) -> list[str]:
        """Collect hostnames from configured remote subscription URLs so updates stay DIRECT."""
        hosts: list[str] = []
        pdata = _read_yaml_dict(self._profiles_yaml_path())
        urls: list[str] = []
        for it in pdata.get("items") or []:
            if isinstance(it, dict) and it.get("type") == "remote" and it.get("url"):
                urls.append(str(it["url"]))
        if extra_urls:
            urls.extend(extra_urls)
        for u in urls:
            host = extract_url_hostname(u)
            if host and host not in hosts:
                hosts.append(host)
        return hosts

    def _active_profile_entry(self) -> tuple[dict[str, Any], dict[str, Any] | None, Path | None]:
        pdata = _read_yaml_dict(self._profiles_yaml_path())
        current_uid = str(pdata.get("current") or "").strip()
        items = pdata.get("items") or []
        if not isinstance(items, list):
            return pdata, None, None
        chosen = None
        for it in items:
            if isinstance(it, dict) and str(it.get("uid") or "") == current_uid:
                chosen = it
                break
        if chosen is None:
            for it in items:
                if isinstance(it, dict) and it.get("type") in {"remote", "local"}:
                    chosen = it
                    break
        if chosen is None:
            return pdata, None, None
        fname = str(chosen.get("file") or "").strip()
        fpath = (self.resolve_clash_dir() / "profiles" / fname) if fname else None
        return pdata, chosen, fpath

    def create_backup(self, tag: str = "auto") -> dict[str, Any]:
        safe_tag = re.sub(r"[^A-Za-z0-9_-]+", "-", tag).strip("-") or "auto"
        ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:19]
        backup_id = f"{ts}-{safe_tag}"
        dest = self.backups_dir() / backup_id
        dest.mkdir(parents=True, exist_ok=True)

        targets = [
            ("clash-ai-override.js", self.override_script_path),
            ("Script.js", self._clash_script_path()),
            ("clash-verge.yaml", self._runtime_yaml_path()),
            ("profiles.yaml", self._profiles_yaml_path()),
        ]
        if self.config.allowed_nodes_file:
            targets.append(("good_names.json", Path(self.config.allowed_nodes_file).expanduser()))

        copied: list[str] = []
        for dest_name, src in targets:
            if src.is_file():
                shutil.copy2(src, dest / dest_name)
                copied.append(dest_name)

        meta = {
            "id": backup_id,
            "tag": safe_tag,
            "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "files": copied,
        }
        _atomic_write_text(dest / "meta.json", json.dumps(meta, ensure_ascii=False, indent=2) + "\n")

        # Keep latest 20 backups
        all_dirs = sorted(
            [d for d in self.backups_dir().iterdir() if d.is_dir()],
            key=lambda p: p.name,
            reverse=True,
        )
        for old in all_dirs[20:]:
            shutil.rmtree(old, ignore_errors=True)
        return meta

    def list_backups(self) -> list[dict[str, Any]]:
        bdir = self.backups_dir()
        if not bdir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for d in sorted([p for p in bdir.iterdir() if p.is_dir()], key=lambda p: p.name, reverse=True):
            meta_file = d / "meta.json"
            if meta_file.is_file():
                try:
                    items.append(json.loads(meta_file.read_text(encoding="utf-8")))
                    continue
                except (OSError, ValueError):
                    pass
            items.append({"id": d.name, "tag": "legacy", "created_at": d.name, "files": [p.name for p in d.iterdir() if p.is_file()]})
        return items

    async def rollback_backup(self, backup_id: str, reload_mihomo: bool = True) -> dict[str, Any]:
        safe_id = Path(backup_id).name
        src_dir = self.backups_dir() / safe_id
        if not src_dir.is_dir():
            return {"ok": False, "message": f"未找到备份：{safe_id}"}

        restored: list[str] = []
        mapping = [
            ("clash-ai-override.js", self.override_script_path),
            ("Script.js", self._clash_script_path()),
            ("clash-verge.yaml", self._runtime_yaml_path()),
            ("profiles.yaml", self._profiles_yaml_path()),
        ]
        if self.config.allowed_nodes_file:
            mapping.append(("good_names.json", Path(self.config.allowed_nodes_file).expanduser()))

        for fname, dst in mapping:
            src = src_dir / fname
            if src.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                restored.append(fname)

        reload_ok, reload_msg = True, "跳过重载"
        runtime_path = self._runtime_yaml_path()
        if reload_mihomo and runtime_path.is_file():
            client = MihomoClient(api_url=self.config.mihomo_api, secret=self.config.mihomo_secret)
            runtime_payload = runtime_path.read_text(encoding="utf-8")
            reload_ok, reload_msg = await client.reload_config(
                config_path=str(runtime_path),
                payload=runtime_payload,
            )
            if reload_ok:
                await client.close_all_connections()

        return {
            "ok": bool(restored) and reload_ok,
            "restored": restored,
            "reload_ok": reload_ok,
            "reload_message": reload_msg,
            "message": f"已回滚备份 {safe_id}（恢复 {', '.join(restored)}）· {reload_msg}",
        }

    def get_profiles_overview(self) -> dict[str, Any]:
        pdata, _active, active_path = self._active_profile_entry()
        items_out: list[dict[str, Any]] = []
        for it in pdata.get("items") or []:
            if not isinstance(it, dict) or it.get("type") not in {"remote", "local"}:
                continue
            extra = it.get("extra") if isinstance(it.get("extra"), dict) else {}
            upload = int(extra.get("upload") or 0)
            download = int(extra.get("download") or 0)
            total = int(extra.get("total") or 0)
            used = upload + download
            expire_ts = int(extra.get("expire") or 0)
            updated_ts = int(it.get("updated") or 0)
            items_out.append(
                {
                    "uid": str(it.get("uid") or ""),
                    "type": str(it.get("type") or ""),
                    "name": str(it.get("name") or it.get("uid") or "未命名"),
                    "file": str(it.get("file") or ""),
                    "url_preview": _mask_url(str(it.get("url") or "")),
                    "is_current": str(it.get("uid") or "") == str(pdata.get("current") or ""),
                    "used_bytes": used,
                    "total_bytes": total,
                    "remaining_bytes": max(0, total - used) if total > 0 else 0,
                    "used_pct": round(min(100.0, (used / total) * 100.0), 1) if total > 0 else 0.0,
                    "expire_date": datetime.datetime.fromtimestamp(expire_ts).strftime("%Y-%m-%d") if expire_ts > 0 else "",
                    "updated_at": datetime.datetime.fromtimestamp(updated_ts).strftime("%Y-%m-%d %H:%M:%S") if updated_ts > 0 else "",
                }
            )

        active_out = next((x for x in items_out if x["is_current"]), items_out[0] if items_out else None)
        repo_hash = _sha256_file(self.override_script_path)
        clash_hash = _sha256_file(self._clash_script_path())
        repo_norm = _sha256_script_normalized(self.override_script_path)
        clash_norm = _sha256_script_normalized(self._clash_script_path())
        return {
            "clash_dir": str(self.resolve_clash_dir()),
            "clash_dir_exists": self.resolve_clash_dir().is_dir(),
            "active_profile": active_out,
            "active_profile_path": str(active_path) if active_path else "",
            "profiles": items_out,
            "override_script_path": str(self.override_script_path),
            "clash_script_path": str(self._clash_script_path()),
            "runtime_yaml_path": str(self._runtime_yaml_path()),
            "scripts_in_sync": bool(repo_norm and clash_norm and repo_norm == clash_norm),
            "repo_script_sha": repo_hash[:12],
            "clash_script_sha": clash_hash[:12],
            "backups": self.list_backups()[:10],
        }

    def build_runtime_clash_yaml(
        self,
        profile_yaml_path: Path | None = None,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Compile a complete Mihomo runtime YAML matching clash-ai-override.js 1:1."""
        if profile_yaml_path is None:
            _, _, profile_yaml_path = self._active_profile_entry()
        if profile_yaml_path is None or not profile_yaml_path.is_file():
            raise ValueError("未找到可用的 Clash Verge 订阅 YAML 文件")

        raw_sub = _read_yaml_dict(profile_yaml_path)
        proxies = raw_sub.get("proxies") or []
        if not isinstance(proxies, list) or not proxies:
            raise ValueError("订阅 YAML 中缺少有效的 proxies 列表")

        base_cfg = _read_yaml_dict(self._config_yaml_path())
        merge_cfg = _read_yaml_dict(self._merge_yaml_path())

        runtime: dict[str, Any] = {}
        # 1. Preserve Clash Verge chassis keys from config.yaml
        for key in (
            "mode",
            "mixed-port",
            "port",
            "socks-port",
            "redir-port",
            "allow-lan",
            "log-level",
            "ipv6",
            "external-controller",
            "external-controller-unix",
            "external-controller-cors",
            "secret",
            "unified-delay",
            "bind-address",
            "tun",
        ):
            if key in base_cfg:
                runtime[key] = base_cfg[key]

        runtime["mode"] = "rule"
        runtime.setdefault("mixed-port", 7897)
        runtime.setdefault("allow-lan", False)
        runtime.setdefault("log-level", "info")
        runtime.setdefault("bind-address", "127.0.0.1")
        runtime.setdefault("external-controller", "127.0.0.1:9097")
        if self.config.mihomo_secret and "secret" not in runtime:
            runtime["secret"] = self.config.mihomo_secret

        runtime["ipv6"] = True
        runtime["tcp-concurrent"] = True
        runtime["unified-delay"] = True
        runtime["keep-alive-idle"] = 15
        runtime["keep-alive-interval"] = 15

        # Preserve profile/sniffer from Merge.yaml or defaults
        profile_block = merge_cfg.get("profile") if isinstance(merge_cfg.get("profile"), dict) else {}
        runtime["profile"] = {"store-selected": True, **profile_block}

        sniffer_block = merge_cfg.get("sniffer") if isinstance(merge_cfg.get("sniffer"), dict) else None
        if sniffer_block:
            runtime["sniffer"] = sniffer_block

        # 2. Clean domestic-friendly DNS (matching clash-ai-override.js)
        existing_dns = raw_sub.get("dns") if isinstance(raw_sub.get("dns"), dict) else {}
        fake_ip_filter = list(existing_dns.get("fake-ip-filter") or DEFAULT_FAKE_IP_FILTER)
        runtime["dns"] = {
            "enable": True,
            "ipv6": True,
            "enhanced-mode": "redir-host",
            "use-hosts": True,
            "respect-rules": False,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29", "system"],
            "direct-nameserver": ["system", "223.5.5.5", "119.29.29.29"],
            "nameserver": ["system", "223.5.5.5", "119.29.29.29"],
            "nameserver-policy": {},
            "fake-ip-filter": fake_ip_filter,
        }

        # 3. Preserve rule/proxy providers and helper blocks from subscription YAML
        for extra_key in ("rule-providers", "proxy-providers", "hosts", "sub-rules", "geox-url", "geodata-mode"):
            if raw_sub.get(extra_key):
                runtime[extra_key] = raw_sub[extra_key]

        # 4. Build proxy groups
        runtime["proxies"] = proxies
        usable_proxies = [p for p in proxies if isinstance(p, dict) and _is_usable_proxy(p)]
        usable_names = [str(p["name"]) for p in usable_proxies]
        usable_set = set(usable_names)
        tiered_nodes = _build_tiered_nodes(proxies)

        desired_pool = list(pool_nodes) if pool_nodes is not None else load_allowed_nodes(self.config.allowed_nodes_file)
        ok_set = set(desired_pool)
        ok_nodes = [n for n in desired_pool if n in usable_set]
        pool_out = ok_nodes if ok_nodes else (tiered_nodes or ["DIRECT"])
        bad_nodes = [n for n in usable_names if n not in ok_set]

        emergency_nodes: list[str] = []
        seen_em: set[str] = set()
        for n in [*tiered_nodes, *usable_names]:
            if n not in seen_em:
                seen_em.add(n)
                emergency_nodes.append(n)
        if not emergency_nodes:
            emergency_nodes = ["DIRECT"]

        main_group = {"name": MAIN_GROUP, "type": "select", "proxies": pool_out}
        stable_group = {"name": STABLE_GROUP, "type": "select", "proxies": pool_out}
        emergency_group = {"name": EMERGENCY_GROUP, "type": "select", "proxies": emergency_nodes}
        blocked_group = {"name": BLOCKED_GROUP, "type": "select", "proxies": bad_nodes or ["REJECT"]}

        managed_parents = set(self._managed_parents())
        custom_names = {MAIN_GROUP, STABLE_GROUP, EMERGENCY_GROUP, BLOCKED_GROUP}
        existing_groups = raw_sub.get("proxy-groups") or []
        filtered_groups: list[dict[str, Any]] = []
        if isinstance(existing_groups, list):
            for g in existing_groups:
                if not isinstance(g, dict) or not g.get("name") or g["name"] in custom_names:
                    continue
                nxt = dict(g)
                if isinstance(nxt.get("url"), str) and nxt["url"].startswith("http://"):
                    nxt["url"] = "https://www.gstatic.com/generate_204"
                if nxt["name"] in managed_parents and isinstance(nxt.get("proxies"), list):
                    rest = [x for x in nxt["proxies"] if x not in {MAIN_GROUP, EMERGENCY_GROUP}]
                    nxt["proxies"] = [MAIN_GROUP, EMERGENCY_GROUP, *rest]
                filtered_groups.append(nxt)

        runtime["proxy-groups"] = [main_group, stable_group, emergency_group, *filtered_groups, blocked_group]

        # 4. Build unified rules
        custom_direct = normalize_domain_list(
            self.config.custom_direct_domains if custom_direct_domains is None else custom_direct_domains
        )
        custom_proxy = normalize_domain_list(
            self.config.custom_proxy_domains if custom_proxy_domains is None else custom_proxy_domains
        )
        custom_direct_set = set(custom_direct)
        sub_direct_rules = [
            f"DOMAIN,{h},DIRECT"
            for h in self._subscription_direct_hosts()
            if h not in custom_direct_set
        ]
        direct_rules = [
            *UNIFIED_DIRECT_RULES,
            *sub_direct_rules,
            *[f"DOMAIN-SUFFIX,{d},DIRECT" for d in custom_direct],
        ]
        proxy_rules = [*UNIFIED_PROXY_RULES, *[f"DOMAIN-SUFFIX,{d},{MAIN_GROUP}" for d in custom_proxy]]
        top_set = {*direct_rules, *proxy_rules, *CN_TAIL_RULES}

        existing_rules = raw_sub.get("rules") or []
        kept_rules: list[str] = []
        if isinstance(existing_rules, list):
            for r in existing_rules:
                if not isinstance(r, str):
                    continue
                if r in top_set:
                    continue
                if re.match(r"^MATCH\s*,", r, re.IGNORECASE):
                    continue
                if re.match(r"^GEOIP\s*,\s*CN\s*,", r, re.IGNORECASE):
                    continue
                kept_rules.append(r)

        runtime["rules"] = [
            *direct_rules,
            *proxy_rules,
            *kept_rules,
            *CN_TAIL_RULES,
            "GEOIP,CN,DIRECT",
            f"MATCH,{MAIN_GROUP}",
        ]

        # 5. Strict validation before returning
        if not runtime.get("proxies"):
            raise ValueError("编译校验失败：proxies 为空")
        group_names = {g.get("name") for g in runtime["proxy-groups"] if isinstance(g, dict)}
        if MAIN_GROUP not in group_names:
            raise ValueError(f"编译校验失败：缺少主策略组 {MAIN_GROUP}")
        if not runtime.get("rules"):
            raise ValueError("编译校验失败：rules 为空")
        if not runtime.get("mixed-port") or not runtime.get("external-controller"):
            raise ValueError("编译校验失败：缺少 mixed-port 或 external-controller")

        header = f"# Generated by AI NetGuard v{__version__} (unified 3-device ruleset)\n\n"
        yaml_text = header + yaml.safe_dump(runtime, allow_unicode=True, sort_keys=False)
        stats = {
            "total_proxies": len(proxies),
            "usable_proxies": len(usable_names),
            "pool_count": len(pool_out),
            "emergency_count": len(emergency_nodes),
            "blocked_count": len(bad_nodes),
            "rules_count": len(runtime["rules"]),
            "custom_direct_count": len(custom_direct),
            "custom_proxy_count": len(custom_proxy),
        }
        return yaml_text, stats

    def update_override_scripts(
        self,
        pool_nodes: list[str],
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
    ) -> list[str]:
        """Update marker blocks inside repo clash-ai-override.js and Clash Verge Script.js."""
        if not self.override_script_path.is_file():
            raise ValueError(f"未找到脚本模板：{self.override_script_path}")

        content = self.override_script_path.read_text(encoding="utf-8")
        pool_body_lines = ["  const GEMINI_OK = ["]
        for n in pool_nodes:
            escaped = json.dumps(n, ensure_ascii=False)
            pool_body_lines.append(f"    {escaped},")
        pool_body_lines.append("  ];")
        content = _replace_marker_block(content, POOL_START_MARKER, POOL_END_MARKER, "\n".join(pool_body_lines))

        direct_list = normalize_domain_list(custom_direct_domains)
        proxy_list = normalize_domain_list(custom_proxy_domains)
        content = _replace_marker_block(
            content,
            CUSTOM_DIRECT_START,
            CUSTOM_DIRECT_END,
            _format_rule_lines(direct_list, "DIRECT"),
        )
        content = _replace_marker_block(
            content,
            CUSTOM_PROXY_START,
            CUSTOM_PROXY_END,
            _format_rule_lines(proxy_list, MAIN_GROUP),
        )

        # Keep tracked repo clash-ai-override.js strictly generic for managedParents;
        # inject user-configured local managed_parent_groups ONLY into Clash Verge profiles/Script.js.
        repo_content = content
        if MANAGED_PARENTS_START in repo_content and MANAGED_PARENTS_END in repo_content:
            default_parents_js = json.dumps(list(DEFAULT_MANAGED_PARENTS), ensure_ascii=False)
            repo_content = _replace_marker_block(
                repo_content,
                MANAGED_PARENTS_START,
                MANAGED_PARENTS_END,
                f"  const managedParents = new Set({default_parents_js});",
            )

        updated: list[str] = []
        _atomic_write_text(self.override_script_path, repo_content)
        updated.append(str(self.override_script_path))

        clash_script = self._clash_script_path()
        if clash_script.parent.is_dir():
            clash_content = repo_content
            if MANAGED_PARENTS_START in clash_content and MANAGED_PARENTS_END in clash_content:
                local_parents_js = json.dumps(list(self._managed_parents()), ensure_ascii=False)
                clash_content = _replace_marker_block(
                    clash_content,
                    MANAGED_PARENTS_START,
                    MANAGED_PARENTS_END,
                    f"  const managedParents = new Set({local_parents_js});",
                )
            _atomic_write_text(clash_script, clash_content)
            updated.append(str(clash_script))
        return updated

    def save_raw_override_script(self, js_text: str, sync_to_clash: bool = True) -> dict[str, Any]:
        """Validate and persist a raw Script.js override."""
        if not js_text or "function main(" not in js_text:
            raise ValueError("脚本校验失败：必须包含 `function main(` 入口函数")
        backup = self.create_backup("script-edit")
        _atomic_write_text(self.override_script_path, js_text)
        written = [str(self.override_script_path)]
        if sync_to_clash and self._clash_script_path().parent.is_dir():
            _atomic_write_text(self._clash_script_path(), js_text)
            written.append(str(self._clash_script_path()))
        return {"ok": True, "backup_id": backup["id"], "written": written}

    async def apply_runtime_yaml(
        self,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
        reload_mihomo: bool = True,
    ) -> dict[str, Any]:
        """Compile clash-verge.yaml, write safely (restoring on reload failure), and reload Mihomo."""
        config_yaml_path = self._config_yaml_path()
        if config_yaml_path.is_file():
            try:
                base_cfg = _read_yaml_dict(config_yaml_path)
                if "mode" in base_cfg and str(base_cfg.get("mode") or "").strip().lower() != "rule":
                    base_cfg["mode"] = "rule"
                    _atomic_write_text(
                        config_yaml_path,
                        yaml.safe_dump(base_cfg, allow_unicode=True, sort_keys=False),
                    )
            except (OSError, yaml.YAMLError):
                pass
        runtime_path = self._runtime_yaml_path()
        yaml_text, stats = self.build_runtime_clash_yaml(
            pool_nodes=pool_nodes,
            custom_direct_domains=custom_direct_domains,
            custom_proxy_domains=custom_proxy_domains,
        )
        old_bytes = runtime_path.read_bytes() if runtime_path.is_file() else None
        _atomic_write_text(runtime_path, yaml_text)

        reload_ok, reload_msg = True, "跳过热重载"
        if reload_mihomo:
            client = MihomoClient(api_url=self.config.mihomo_api, secret=self.config.mihomo_secret)
            reload_ok, reload_msg = await client.reload_config(
                config_path=str(runtime_path),
                payload=yaml_text,
            )
            if not reload_ok:
                # Roll back runtime yaml immediately if Mihomo rejected it
                if old_bytes is not None:
                    runtime_path.write_bytes(old_bytes)
                return {
                    "ok": False,
                    "stats": stats,
                    "reload_ok": False,
                    "reload_message": reload_msg,
                    "message": f"Mihomo 拒绝重载，已自动还原原配置：{reload_msg}",
                }
            await client.close_all_connections()

        return {
            "ok": True,
            "stats": stats,
            "runtime_yaml_path": str(runtime_path),
            "reload_ok": reload_ok,
            "reload_message": reload_msg,
            "message": f"已编译写入并热重载（可用池 {stats['pool_count']} / 应急 {stats['emergency_count']} / 规则 {stats['rules_count']}）",
        }

    async def save_pool_and_apply(
        self,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
        reload_mihomo: bool = True,
    ) -> dict[str, Any]:
        """Backup, save whitelist + scripts, compile runtime YAML, reload Mihomo, and refresh exports."""
        backup = self.create_backup("pool-apply")

        nodes = pool_nodes if pool_nodes is not None else load_allowed_nodes(self.config.allowed_nodes_file)
        cleaned_nodes: list[str] = []
        seen: set[str] = set()
        for n in nodes:
            s = str(n).strip()
            if s and s not in seen:
                seen.add(s)
                cleaned_nodes.append(s)
        if not cleaned_nodes:
            raise ValueError("白名单节点池不能为空")

        direct_list = normalize_domain_list(
            self.config.custom_direct_domains if custom_direct_domains is None else custom_direct_domains
        )
        proxy_list = normalize_domain_list(
            self.config.custom_proxy_domains if custom_proxy_domains is None else custom_proxy_domains
        )

        wl_path = save_allowed_nodes(self.config.allowed_nodes_file, cleaned_nodes)
        scripts_updated = self.update_override_scripts(
            cleaned_nodes,
            custom_direct_domains=direct_list,
            custom_proxy_domains=proxy_list,
        )
        apply_res = await self.apply_runtime_yaml(
            pool_nodes=cleaned_nodes,
            custom_direct_domains=direct_list,
            custom_proxy_domains=proxy_list,
            reload_mihomo=reload_mihomo,
        )

        if apply_res.get("ok"):
            self.export_all_to_local_dir(
                pool_nodes=cleaned_nodes,
                custom_direct_domains=direct_list,
                custom_proxy_domains=proxy_list,
            )

        return {
            **apply_res,
            "backup_id": backup["id"],
            "whitelist_path": str(wl_path),
            "whitelist_count": len(cleaned_nodes),
            "scripts_updated": scripts_updated,
            "custom_direct_domains": direct_list,
            "custom_proxy_domains": proxy_list,
        }

    async def _fetch_subscription_text(self, url: str) -> tuple[str, dict[str, int]]:
        headers = {"User-Agent": "clash-verge/v2.5.10"}
        proxy_candidates: list[str | None] = [None]
        if self.config.proxy_url and self.config.proxy_url not in ("auto", "direct"):
            proxy_candidates.append(self.config.proxy_url)
        else:
            proxy_candidates.append("http://127.0.0.1:7897")

        last_err: Exception | None = None
        for proxy in proxy_candidates:
            try:
                async with httpx.AsyncClient(
                    proxy=proxy,
                    trust_env=False,
                    timeout=20.0,
                    follow_redirects=True,
                ) as client:
                    resp = await client.get(url, headers=headers)
                    resp.raise_for_status()
                    info = _parse_subscription_userinfo(resp.headers.get("subscription-userinfo", ""))
                    return resp.text, info
            except (httpx.HTTPError, OSError) as exc:
                last_err = exc
        raise ValueError(f"拉取订阅失败：{last_err}")

    def _validate_subscription_yaml(self, yaml_text: str) -> list[dict[str, Any]]:
        try:
            data = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            raise ValueError(f"YAML 语法错误：{exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("订阅内容必须是 YAML 字典对象")  # noqa: TRY004
        proxies = data.get("proxies")
        if not isinstance(proxies, list) or not proxies:
            raise ValueError("订阅中未找到有效的 proxies 节点列表（请确认是否为 Clash 格式订阅）")
        return proxies

    async def import_subscription_url(
        self,
        url: str,
        name: str | None = None,
        activate: bool = True,
        reload_mihomo: bool = True,
    ) -> dict[str, Any]:
        clean_url = (url or "").strip()
        if not clean_url.startswith(("http://", "https://")):
            raise ValueError("订阅链接必须以 http:// 或 https:// 开头")

        yaml_text, info = await self._fetch_subscription_text(clean_url)
        proxies = self._validate_subscription_yaml(yaml_text)

        backup = self.create_backup("sub-url-import")
        pdata, _active, _ = self._active_profile_entry()
        if not isinstance(pdata.get("items"), list):
            pdata["items"] = []

        # Reuse existing profile if URL matches
        existing = next(
            (it for it in pdata["items"] if isinstance(it, dict) and str(it.get("url") or "").strip() == clean_url),
            None,
        )
        now_ts = int(time.time())
        if existing is not None:
            uid = str(existing["uid"])
            fname = str(existing.get("file") or f"{uid}.yaml")
            if name and name.strip():
                existing["name"] = name.strip()
            if info:
                existing["extra"] = info
            existing["updated"] = now_ts
        else:
            uid = f"sub_{secrets.token_hex(6)}"
            fname = f"{uid}.yaml"
            entry: dict[str, Any] = {
                "uid": uid,
                "type": "remote",
                "name": (name or "").strip() or f"导入订阅 {datetime.datetime.now().strftime('%m-%d %H:%M')}",
                "file": fname,
                "url": clean_url,
                "updated": now_ts,
                "option": {
                    "user_agent": "clash-verge/v2.5.10",
                    "with_proxy": False,
                    "update_interval": 1440,
                    "allow_auto_update": True,
                },
            }
            if info:
                entry["extra"] = info
            pdata["items"].append(entry)

        profile_path = self.resolve_clash_dir() / "profiles" / fname
        _atomic_write_text(profile_path, yaml_text)
        if activate or not pdata.get("current"):
            pdata["current"] = uid
        _atomic_write_text(self._profiles_yaml_path(), yaml.safe_dump(pdata, allow_unicode=True, sort_keys=False))

        # Subscription host is dynamically extracted from profiles.yaml into runtime direct rules
        # without persisting it into custom_direct_domains (prevents leaking provider domains into public exports/config).
        sub_host = extract_url_hostname(clean_url)

        apply_res: dict[str, Any] = {"ok": True, "reload_ok": True, "message": "已导入订阅文件"}
        if activate:
            apply_res = await self.apply_runtime_yaml(reload_mihomo=reload_mihomo)
            if apply_res.get("ok"):
                self.export_all_to_local_dir()

        return {
            **apply_res,
            "uid": uid,
            "file": fname,
            "proxy_count": len(proxies),
            "subscription_direct_host": sub_host,
            "userinfo": info,
            "backup_id": backup["id"],
            "message": f"已导入订阅（共 {len(proxies)} 个节点）· {apply_res.get('message', '')}",
        }

    async def import_subscription_yaml(
        self,
        yaml_content: str,
        name: str = "手动导入配置",
        activate: bool = True,
        reload_mihomo: bool = True,
    ) -> dict[str, Any]:
        proxies = self._validate_subscription_yaml(yaml_content)
        backup = self.create_backup("sub-yaml-import")
        pdata, _, _ = self._active_profile_entry()
        if not isinstance(pdata.get("items"), list):
            pdata["items"] = []

        uid = f"local_{secrets.token_hex(6)}"
        fname = f"{uid}.yaml"
        entry = {
            "uid": uid,
            "type": "local",
            "name": (name or "").strip() or "手动导入配置",
            "file": fname,
            "updated": int(time.time()),
        }
        pdata["items"].append(entry)

        profile_path = self.resolve_clash_dir() / "profiles" / fname
        _atomic_write_text(profile_path, yaml_content)
        if activate or not pdata.get("current"):
            pdata["current"] = uid
        _atomic_write_text(self._profiles_yaml_path(), yaml.safe_dump(pdata, allow_unicode=True, sort_keys=False))

        apply_res: dict[str, Any] = {"ok": True, "reload_ok": True, "message": "已保存本地 YAML 配置"}
        if activate:
            apply_res = await self.apply_runtime_yaml(reload_mihomo=reload_mihomo)
            if apply_res.get("ok"):
                self.export_all_to_local_dir()

        return {
            **apply_res,
            "uid": uid,
            "file": fname,
            "proxy_count": len(proxies),
            "backup_id": backup["id"],
            "message": f"已导入本地配置（共 {len(proxies)} 个节点）· {apply_res.get('message', '')}",
        }

    async def refresh_active_subscription(self, reload_mihomo: bool = True) -> dict[str, Any]:
        _, active, _ = self._active_profile_entry()
        if not active or active.get("type") != "remote" or not active.get("url"):
            raise ValueError("当前激活的配置不是远程订阅，无法自动刷新")
        return await self.import_subscription_url(
            url=str(active["url"]),
            name=str(active.get("name") or ""),
            activate=True,
            reload_mihomo=reload_mihomo,
        )

    def export_clash_mi_yaml(
        self,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
    ) -> str:
        """Export a ready-to-import clean Clash Mi YAML for iPhone."""
        _, _, profile_yaml_path = self._active_profile_entry()
        if profile_yaml_path is None or not profile_yaml_path.is_file():
            raise ValueError("未找到可用的本地订阅 YAML 文件，无法生成 Clash Mi 配置")

        raw_sub = _read_yaml_dict(profile_yaml_path)
        proxies = raw_sub.get("proxies") or []
        desired_pool = list(pool_nodes) if pool_nodes is not None else load_allowed_nodes(self.config.allowed_nodes_file)
        desired_set = set(desired_pool)
        usable = [p for p in proxies if isinstance(p, dict) and _is_usable_proxy(p)]

        clean_proxies = [
            p
            for p in usable
            if str(p.get("name")) in desired_set
        ]
        # Order matching desired_pool
        order_idx = {n: i for i, n in enumerate(desired_pool)}
        clean_proxies.sort(key=lambda p: order_idx.get(str(p.get("name")), 9999))
        if not clean_proxies:
            clean_proxies = [
                p
                for p in usable
                if not RESTRICTED_NODE_RE.search(str(p.get("name") or ""))
                and not HOME_RE.search(str(p.get("name") or ""))
                and not (str(p.get("type") or "").lower() == "hysteria2" and not _is_ipv6_proxy(p))
            ]

        clean_names = [str(p["name"]) for p in clean_proxies]
        direct_list = normalize_domain_list(
            self.config.custom_direct_domains if custom_direct_domains is None else custom_direct_domains
        )
        proxy_list = normalize_domain_list(
            self.config.custom_proxy_domains if custom_proxy_domains is None else custom_proxy_domains
        )

        doc: dict[str, Any] = {
            "mixed-port": 7890,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "ipv6": True,
            "tcp-concurrent": True,
            "unified-delay": True,
            "keep-alive-idle": 15,
            "keep-alive-interval": 15,
            "external-controller": "127.0.0.1:9090",
            "secret": "",
            "profile": {"store-selected": True, "store-fake-ip": True},
            "sniffer": {
                "enable": True,
                "parse-pure-ip": True,
                "override-destination": True,
                "sniff": {"TLS": {"ports": [443, 8443]}, "HTTP": {"ports": [80]}},
                "skip-domain": ["+.push.apple.com"],
            },
            "dns": {
                "enable": True,
                "ipv6": True,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "respect-rules": True,
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
                "nameserver": ["223.5.5.5", "119.29.29.29", "system"],
                "fallback": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
                "fake-ip-filter": DEFAULT_FAKE_IP_FILTER + ["+.push.apple.com"],
            },
            "proxies": clean_proxies,
            "proxy-groups": [
                {"name": MAIN_GROUP, "type": "select", "proxies": clean_names},
                {"name": STABLE_GROUP, "type": "select", "proxies": clean_names},
                *[
                    {"name": parent, "type": "select", "proxies": [MAIN_GROUP, *clean_names]}
                    for parent in self._managed_parents()
                ],
            ],
            "rules": [
                *UNIFIED_DIRECT_RULES,
                *[f"DOMAIN,{h},DIRECT" for h in self._subscription_direct_hosts() if h not in set(direct_list)],
                *[f"DOMAIN-SUFFIX,{d},DIRECT" for d in direct_list],
                *UNIFIED_PROXY_RULES,
                *[f"DOMAIN-SUFFIX,{d},{MAIN_GROUP}" for d in proxy_list],
                "DOMAIN-SUFFIX,cn,DIRECT",
                "GEOIP,CN,DIRECT",
                f"MATCH,{MAIN_GROUP}",
            ],
        }
        header = (
            "# NetGuard 三端统一配置（iPhone Clash Mi / Clash Meta / mihomo）\n"
            f"# 生成时间：{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · 干净节点：{len(clean_names)} 个\n"
            "# 特性：无家宽、无失效优选、含 UDP 443 QUIC 阻断、开启 external-controller 127.0.0.1:9090\n\n"
        )
        return header + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)

    def export_shadowrocket_conf(
        self,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
        include_subscription_url: bool = True,
    ) -> str:
        """Export unified Shadowrocket .conf (use include_subscription_url=False for public repos)."""
        _, active, _ = self._active_profile_entry()
        sub_url = "<YOUR_SUBSCRIPTION_URL>"
        if include_subscription_url and active and active.get("type") == "remote" and active.get("url"):
            sub_url = str(active["url"]).strip()

        direct_list = normalize_domain_list(
            self.config.custom_direct_domains if custom_direct_domains is None else custom_direct_domains
        )
        proxy_list = normalize_domain_list(
            self.config.custom_proxy_domains if custom_proxy_domains is None else custom_proxy_domains
        )

        # Build Shadowrocket rules aligned 1:1 with Clash rules
        rule_lines = [
            "# 阻断 UDP 443 QUIC（三端统一，防止 Google / Gemini / YouTube 送中或断流）",
            "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP",
            "",
            "# 国内 AI 与常用服务直连",
        ]
        for r in UNIFIED_DIRECT_RULES:
            if r.startswith("GEOIP,LAN"):
                continue
            rule_lines.append(r)
        if include_subscription_url:
            direct_set = set(direct_list)
            for h in self._subscription_direct_hosts():
                if h not in direct_set:
                    rule_lines.append(f"DOMAIN,{h},DIRECT")
        for d in direct_list:
            rule_lines.append(f"DOMAIN-SUFFIX,{d},DIRECT")

        rule_lines.append("")
        rule_lines.append(f"# 海外 AI / Google / 开发生态统一走 {MAIN_GROUP}")
        for r in UNIFIED_PROXY_RULES:
            if r.startswith("AND,"):
                continue
            rule_lines.append(r)
        for d in proxy_list:
            rule_lines.append(f"DOMAIN-SUFFIX,{d},{MAIN_GROUP}")

        rule_lines.extend(
            [
                "",
                "DOMAIN-SUFFIX,cn,DIRECT",
                "GEOIP,CN,DIRECT",
                f"FINAL,{MAIN_GROUP}",
            ]
        )

        blocked_regex = r"(香港|HK|Hong\s*Kong|中国|CN|澳门|MO|俄|RU|家宽|优选|备用|剩余|流量|过期|到期|官网|升级套餐)"
        anytls_regex = rf"(?i)^(?!.*{blocked_regex}).*AnyTLS.*$"
        tcp_regex = rf"(?i)^(?!.*{blocked_regex}).*(TCP|VLESS).*$"

        lines = [
            "# Shadowrocket 三端统一配置（AI NetGuard 通用版 · 零自动切换）",
            "# 已剔除：香港/CN/MO/RU 受限区、家宽、优选、备用及公告提示节点",
            "[General]",
            "bypass-system = true",
            "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, e.crashlytics.com, captive.apple.com",
            "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/24, 240.0.0.0/24",
            "dns-server = 223.5.5.5, 119.29.29.29",
            "fallback-dns-server = system",
            "ipv6 = true",
            "prefer-ipv6 = false",
            "private-ip-answer = true",
            "dns-direct-fallback-proxy = true",
            "udp-policy-not-supported-behaviour = REJECT",
            "",
            "[Proxy Group]",
            f"{MAIN_GROUP} = select, ✅ AI主力-AnyTLS, 🔁 AI备选-TCP, ⚠️ 其余待测, 🚫 禁用于AI, PROXY",
            f"✅ AI主力-AnyTLS = select, policy-path={sub_url}, policy-regex-filter={anytls_regex}, update-interval=86400",
            f"🔁 AI备选-TCP = select, policy-path={sub_url}, policy-regex-filter={tcp_regex}, update-interval=86400",
            f"⚠️ 其余待测 = select, policy-path={sub_url}, policy-regex-filter=^(?!.*{blocked_regex}).*$, update-interval=86400",
            f"🚫 禁用于AI = select, policy-path={sub_url}, policy-regex-filter={blocked_regex}, update-interval=86400",
            "订阅更新 = select, DIRECT, " + MAIN_GROUP,
            "GLOBAL = select, " + MAIN_GROUP + ", ✅ AI主力-AnyTLS, 🔁 AI备选-TCP, PROXY",
            "",
            "[Rule]",
            *rule_lines,
            "",
        ]
        return "\n".join(lines)

    def export_all_to_local_dir(
        self,
        pool_nodes: list[str] | None = None,
        custom_direct_domains: list[str] | None = None,
        custom_proxy_domains: list[str] | None = None,
    ) -> dict[str, str]:
        """Write all 3-device export files locally under ~/.local/state/ai-net-guard/exports/."""
        edir = self.exports_dir()
        edir.mkdir(parents=True, exist_ok=True)
        written: dict[str, str] = {}

        nodes = pool_nodes if pool_nodes is not None else load_allowed_nodes(self.config.allowed_nodes_file)
        wl_out = edir / "good_names.json"
        _atomic_write_text(wl_out, json.dumps(nodes, ensure_ascii=False, indent=2) + "\n")
        written["whitelist"] = str(wl_out)

        if self.override_script_path.is_file():
            js_out = edir / "clash-ai-override.js"
            _atomic_write_text(js_out, self.override_script_path.read_text(encoding="utf-8"))
            written["clash_script"] = str(js_out)

        try:
            clash_mi_yaml = self.export_clash_mi_yaml(
                pool_nodes=nodes,
                custom_direct_domains=custom_direct_domains,
                custom_proxy_domains=custom_proxy_domains,
            )
            cm_out = edir / "NetGuard-ClashMi-Clean.yaml"
            _atomic_write_text(cm_out, clash_mi_yaml)
            written["clash_mi"] = str(cm_out)
        except ValueError:
            pass

        sr_conf = self.export_shadowrocket_conf(
            pool_nodes=nodes,
            custom_direct_domains=custom_direct_domains,
            custom_proxy_domains=custom_proxy_domains,
            include_subscription_url=True,
        )
        sr_out = edir / "NetGuard-Shadowrocket-Clean.conf"
        _atomic_write_text(sr_out, sr_conf)
        written["shadowrocket"] = str(sr_out)
        return written
