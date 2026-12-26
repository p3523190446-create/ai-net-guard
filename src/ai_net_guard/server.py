"""FastAPI dashboard server for AI NetGuard."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel

from . import __version__
from .clash_manager import (
    ClashVergeManager,
    normalize_domain_list,
    parse_whitelist_import,
)
from .config import AppConfig, load_allowed_nodes, load_config, save_allowed_nodes
from .feishu_bot import handle_feishu_command
from .monitor import NetworkMonitor

STATIC_DIR = Path(__file__).resolve().parent / "static"
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def get_override_script_path() -> Path:
    local_candidate = PROJECT_ROOT / "clash-ai-override.js"
    if local_candidate.exists():
        return local_candidate
    return Path.home() / "Workspace" / "apps" / "ai-net-guard" / "clash-ai-override.js"


class ConfigUpdateRequest(BaseModel):
    proxy_url: str | None = None
    mihomo_api: str | None = None
    mihomo_secret: str | None = None
    mihomo_group: str | None = None
    auto_heal: bool | None = None
    guard_paused: bool | None = None
    manual_lock: bool | None = None
    check_interval_sec: int | None = None
    fail_threshold: int | None = None
    heal_cooldown_sec: int | None = None
    max_heals_per_hour: int | None = None
    max_heals_per_day: int | None = None
    custom_direct_domains: list[str] | None = None
    custom_proxy_domains: list[str] | None = None
    clash_verge_dir: str | None = None
    ag_watchdog_enabled: bool | None = None
    ag_eof_threshold: int | None = None
    ag_eof_window_sec: int | None = None
    ag_heal_cooldown_sec: int | None = None
    ag_silent_heal: bool | None = None
    ag_cn_threshold: int | None = None
    ag_cn_heal_enabled: bool | None = None
    allowed_nodes_file: str | None = None
    strict_whitelist: bool | None = None
    managed_parent_groups: list[str] | None = None


class OutingStartRequest(BaseModel):
    mode: str = "safe_screen_off"
    duration_minutes: int = 240


class FeishuConfigRequest(BaseModel):
    enabled: bool | None = None
    app_id: str | None = None
    app_secret: str | None = None
    allowed_open_ids: list[str] | None = None
    notify_chat_id: str | None = None
    notify_on_alert: bool | None = None
    machine_name: str | None = None
    agent_enabled: bool | None = None
    agent_model: str | None = None
    agent_deep_model: str | None = None
    agent_timeout_sec: int | None = None
    allow_exec_mode: bool | None = None
    agy_bin: str | None = None


class FeishuTestCommandRequest(BaseModel):
    text: str = "状态"
    sender_open_id: str = "local_test"


class AntigravityRecoverRequest(BaseModel):
    reason: str = "Antigravity 请求自动切换恢复"


class FlushConnectionsRequest(BaseModel):
    reason: str = "手动清理残留半开连接"


class SwitchNodeRequest(BaseModel):
    group: str
    node: str


class SwitchModeRequest(BaseModel):
    mode: str = "rule"


class SwitchAnyNodeRequest(BaseModel):
    node: str
    group: str | None = None


class QuarantineClearRequest(BaseModel):
    include_cn: bool = False


class ImportSubscriptionRequest(BaseModel):
    url: str | None = None
    yaml_content: str | None = None
    name: str | None = None
    activate: bool = True
    reload_mihomo: bool = True


class PoolUpdateRequest(BaseModel):
    allowed_nodes: list[str] | None = None
    custom_direct_domains: list[str] | None = None
    custom_proxy_domains: list[str] | None = None
    reload_mihomo: bool = True


class WhitelistImportRequest(BaseModel):
    raw_text: str
    sync_to_clash: bool = True
    reload_mihomo: bool = True


class OverrideUpdateRequest(BaseModel):
    script: str
    sync_to_clash: bool = True


class RollbackRequest(BaseModel):
    backup_id: str
    reload_mihomo: bool = True


class GuardPauseRequest(BaseModel):
    stop_clash: bool = True


class GuardResumeRequest(BaseModel):
    start_clash: bool = True


class ProbeOneRequest(BaseModel):
    key: str


class CustomSiteRequest(BaseModel):
    name: str
    url: str
    mode: str = "proxy"


class TestDelaysRequest(BaseModel):
    group: str | None = None


class SpeedtestStartRequest(BaseModel):
    mode: str = "lite"
    tag: str = "自动"


def create_app(config: AppConfig | None = None, start_monitor: bool = True) -> FastAPI:
    monitor = NetworkMonitor(config=config or load_config())
    clash_mgr = ClashVergeManager(
        config=monitor.config,
        override_script_path=get_override_script_path(),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_monitor:
            monitor.start_background()
        yield
        await monitor.stop_background()

    app = FastAPI(title="AI NetGuard", version=__version__, lifespan=lifespan)
    app.state.monitor = monitor
    app.state.clash_manager = clash_mgr

    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    async def index() -> str:
        html_path = STATIC_DIR / "index.html"
        return html_path.read_text(encoding="utf-8")

    @app.get("/api/status")
    async def api_status() -> dict[str, Any]:
        if monitor.latest_report is None:
            await monitor.check_once(trigger_auto_heal=False)
        data = monitor.snapshot()
        data["override_path"] = str(get_override_script_path())
        return data

    @app.post("/api/check")
    async def api_check() -> dict[str, Any]:
        await monitor.check_once(trigger_auto_heal=False)
        data = monitor.snapshot()
        data["override_path"] = str(get_override_script_path())
        return data

    @app.post("/api/probe-one")
    async def api_probe_one(req: ProbeOneRequest) -> dict[str, Any]:
        res = await monitor.probe_one(req.key)
        return {"result": res, "snapshot": monitor.snapshot()}

    @app.post("/api/sites")
    async def api_add_site(req: CustomSiteRequest) -> dict[str, Any]:
        monitor.add_custom_site(req.name, req.url, req.mode)
        await monitor.check_once(trigger_auto_heal=False)
        return monitor.snapshot()

    @app.delete("/api/sites/{idx}")
    async def api_delete_site(idx: int) -> dict[str, Any]:
        monitor.remove_custom_site(idx)
        await monitor.check_once(trigger_auto_heal=False)
        return monitor.snapshot()

    @app.post("/api/heal")
    async def api_heal() -> dict[str, Any]:
        result = await monitor.heal_now()
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/mihomo/switch")
    async def api_switch(req: SwitchNodeRequest) -> dict[str, Any]:
        result = await monitor.switch_node(req.group, req.node)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/mihomo/mode")
    async def api_mihomo_mode(req: SwitchModeRequest) -> dict[str, Any]:
        result = await monitor.set_mihomo_mode(req.mode)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/mihomo/test-delays")
    async def api_test_delays(req: TestDelaysRequest) -> dict[str, Any]:
        return await monitor.test_group_delays(group=req.group)

    @app.get("/api/mihomo/connections")
    async def api_connections() -> dict[str, Any]:
        return await monitor.get_connections()

    @app.post("/api/config")
    async def api_config(req: ConfigUpdateRequest) -> dict[str, Any]:
        monitor.update_config(req.model_dump(exclude_none=True))
        return monitor.snapshot()

    @app.get("/api/antigravity")
    async def api_antigravity() -> dict[str, Any]:
        monitor.ag_watchdog.poll()
        return monitor.ag_watchdog.status_dict()

    @app.post("/api/antigravity/recover")
    async def api_antigravity_recover(
        req: Annotated[AntigravityRecoverRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        reason = req.reason if req else "Antigravity 请求自动切换恢复"
        result = await monitor.trigger_antigravity_recover(reason=reason)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.get("/api/antigravity/diagnose")
    async def api_antigravity_diagnose() -> dict[str, Any]:
        return await monitor.diagnose_antigravity()

    @app.get("/api/antigravity/quota")
    async def api_antigravity_quota(refresh: bool = Query(default=False)) -> dict[str, Any]:
        return await asyncio.to_thread(monitor.get_antigravity_quota, refresh)

    @app.post("/api/antigravity/flush-connections")
    async def api_antigravity_flush_connections(
        req: Annotated[FlushConnectionsRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        reason = req.reason if req else "手动清理残留半开连接"
        result = await monitor.flush_connections(reason=reason)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.get("/api/geo-whitelist")
    async def api_geo_whitelist() -> dict[str, Any]:
        allowed_nodes = load_allowed_nodes(monitor.config.allowed_nodes_file)
        return {
            "allowed_nodes_file": monitor.config.allowed_nodes_file,
            "strict_whitelist": monitor.config.strict_whitelist,
            "whitelist_count": len(allowed_nodes),
            "allowed_nodes": allowed_nodes,
            "cn_blocked_nodes": sorted(monitor.cn_blocked_nodes),
        }

    @app.delete("/api/geo-whitelist/blocked")
    async def api_clear_geo_blocked() -> dict[str, Any]:
        cleared = monitor.clear_cn_blocked_nodes()
        return {
            "ok": True,
            "cleared": cleared,
            "cn_blocked_nodes": sorted(monitor.cn_blocked_nodes),
            "snapshot": monitor.snapshot(),
        }

    @app.get("/api/speedtest")
    async def api_speedtest_status() -> dict[str, Any]:
        return monitor.speedtest.status_dict()

    @app.post("/api/speedtest")
    async def api_speedtest_start(
        req: Annotated[SpeedtestStartRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        mode = req.mode if req else "lite"
        tag = req.tag if req else "自动"
        ok, msg = monitor.start_speedtest(mode=mode, tag=tag)
        if not ok:
            code = 409 if "正在进行中" in msg else 400
            raise HTTPException(
                status_code=code,
                detail={"ok": False, "error": msg, "speedtest": monitor.speedtest.status_dict()},
            )
        return {
            "ok": True,
            "error": None,
            "speedtest": monitor.speedtest.status_dict(),
            "snapshot": monitor.snapshot(),
        }

    @app.post("/api/speedtest/clear")
    async def api_speedtest_clear() -> dict[str, Any]:
        monitor.clear_speedtest_history()
        return {
            "ok": True,
            "speedtest": monitor.speedtest.status_dict(),
            "snapshot": monitor.snapshot(),
        }

    @app.get("/api/override", response_class=PlainTextResponse)
    async def api_override() -> str:
        path = clash_mgr.override_script_path
        if path.exists():
            return path.read_text(encoding="utf-8")
        return "// clash-ai-override.js not found"

    @app.post("/api/override")
    async def api_override_save(req: OverrideUpdateRequest) -> dict[str, Any]:
        try:
            res = clash_mgr.save_raw_override_script(req.script, sync_to_clash=req.sync_to_clash)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        monitor._add_event("ok", f"已保存并同步 Script.js（备份 {res['backup_id']}）")
        return {**res, "profiles": clash_mgr.get_profiles_overview()}

    @app.post("/api/anti-ban/reset")
    async def api_anti_ban_reset() -> dict[str, Any]:
        result = monitor.reset_anti_ban()
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/guard/pause")
    async def api_guard_pause(
        req: Annotated[GuardPauseRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        stop_clash = bool(req.stop_clash) if req else True
        result = await monitor.pause_guard(stop_clash=stop_clash)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/guard/resume")
    async def api_guard_resume(
        req: Annotated[GuardResumeRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        start_clash = bool(req.start_clash) if req else True
        result = await monitor.resume_guard(start_clash=start_clash)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/quarantine/clear")
    async def api_quarantine_clear(
        req: Annotated[QuarantineClearRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        include_cn = bool(req.include_cn) if req else False
        result = monitor.clear_quarantine(include_cn=include_cn)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.get("/api/clash/profiles")
    async def api_clash_profiles() -> dict[str, Any]:
        return clash_mgr.get_profiles_overview()

    @app.post("/api/clash/refresh-subscription")
    async def api_clash_refresh_subscription() -> dict[str, Any]:
        try:
            result = await clash_mgr.refresh_active_subscription(reload_mihomo=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        monitor._add_event("ok" if result.get("ok") else "warn", result.get("message", "已刷新订阅"))
        await monitor.check_once(trigger_auto_heal=False)
        return {"result": result, "profiles": clash_mgr.get_profiles_overview(), "snapshot": monitor.snapshot()}

    @app.post("/api/clash/import-subscription")
    async def api_clash_import_subscription(req: ImportSubscriptionRequest) -> dict[str, Any]:
        try:
            if req.url and req.url.strip():
                result = await clash_mgr.import_subscription_url(
                    url=req.url,
                    name=req.name,
                    activate=req.activate,
                    reload_mihomo=req.reload_mihomo,
                )
            elif req.yaml_content and req.yaml_content.strip():
                result = await clash_mgr.import_subscription_yaml(
                    yaml_content=req.yaml_content,
                    name=req.name or "手动导入配置",
                    activate=req.activate,
                    reload_mihomo=req.reload_mihomo,
                )
            else:
                raise HTTPException(status_code=400, detail="请提供订阅 URL 或 YAML 内容")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        monitor._add_event("ok" if result.get("ok") else "warn", result.get("message", "已导入订阅"))
        if req.activate and req.reload_mihomo:
            await monitor.check_once(trigger_auto_heal=False)
        return {"result": result, "profiles": clash_mgr.get_profiles_overview(), "snapshot": monitor.snapshot()}

    @app.get("/api/clash/all-proxies")
    async def api_clash_all_proxies() -> dict[str, Any]:
        client = monitor._mihomo_client()
        leaves, status = await asyncio.gather(
            client.get_all_leaf_proxies(),
            client.get_status(preferred_group=monitor.config.mihomo_group),
        )
        proxies_map = await client.fetch_proxies_map()
        allowed_set = set(load_allowed_nodes(monitor.config.allowed_nodes_file))
        cn_set = set(monitor.cn_blocked_nodes)
        current_node = status.current_node if status else ""
        enriched = []
        for item in leaves:
            name = item["name"]
            in_groups = [
                g
                for g, meta in proxies_map.items()
                if g != "GLOBAL"
                and isinstance(meta, dict)
                and meta.get("type") == "Selector"
                and name in (meta.get("all") or [])
            ]
            enriched.append(
                {
                    **item,
                    "in_whitelist": name in allowed_set,
                    "is_cn_blocked": name in cn_set,
                    "is_current": name == current_node,
                    "in_groups": in_groups,
                }
            )
        return {
            "ok": bool(enriched),
            "current_group": status.active_group if status else "",
            "current_node": current_node,
            "total": len(enriched),
            "alive_count": sum(1 for x in enriched if x["alive"]),
            "whitelist_count": len(allowed_set),
            "proxies": enriched,
        }

    @app.post("/api/mihomo/switch-any")
    async def api_mihomo_switch_any(req: SwitchAnyNodeRequest) -> dict[str, Any]:
        result = await monitor.switch_any_node(req.node, group=req.group)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.post("/api/mihomo/reload")
    async def api_mihomo_reload() -> dict[str, Any]:
        result = await clash_mgr.apply_runtime_yaml(reload_mihomo=True)
        monitor._add_event("ok" if result.get("ok") else "warn", result.get("message", "已重载 Clash 配置"))
        if result.get("ok"):
            monitor.ag_watchdog.suppress_after_flush(grace_sec=20.0)
            await monitor.check_once(trigger_auto_heal=False)
        return {"result": result, "snapshot": monitor.snapshot()}

    @app.get("/api/clash/pool")
    async def api_clash_pool_get() -> dict[str, Any]:
        allowed = load_allowed_nodes(monitor.config.allowed_nodes_file)
        return {
            "allowed_nodes_file": monitor.config.allowed_nodes_file,
            "strict_whitelist": bool(monitor.config.strict_whitelist),
            "allowed_nodes": allowed,
            "whitelist_count": len(allowed),
            "custom_direct_domains": list(monitor.config.custom_direct_domains),
            "custom_proxy_domains": list(monitor.config.custom_proxy_domains),
        }

    @app.post("/api/clash/pool")
    async def api_clash_pool_save(req: PoolUpdateRequest) -> dict[str, Any]:
        direct = (
            normalize_domain_list(req.custom_direct_domains)
            if req.custom_direct_domains is not None
            else list(monitor.config.custom_direct_domains)
        )
        proxy = (
            normalize_domain_list(req.custom_proxy_domains)
            if req.custom_proxy_domains is not None
            else list(monitor.config.custom_proxy_domains)
        )
        if req.custom_direct_domains is not None or req.custom_proxy_domains is not None:
            monitor.update_config({"custom_direct_domains": direct, "custom_proxy_domains": proxy})
        try:
            result = await clash_mgr.save_pool_and_apply(
                pool_nodes=req.allowed_nodes,
                custom_direct_domains=direct,
                custom_proxy_domains=proxy,
                reload_mihomo=req.reload_mihomo,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        monitor._add_event("ok" if result.get("ok") else "warn", result.get("message", "已更新节点池与规则"))
        if result.get("ok") and req.reload_mihomo:
            monitor.ag_watchdog.suppress_after_flush(grace_sec=20.0)
            await monitor.check_once(trigger_auto_heal=False)
        return {"result": result, "profiles": clash_mgr.get_profiles_overview(), "snapshot": monitor.snapshot()}

    @app.post("/api/geo-whitelist/import")
    async def api_geo_whitelist_import(req: WhitelistImportRequest) -> dict[str, Any]:
        try:
            nodes = parse_whitelist_import(req.raw_text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not nodes:
            raise HTTPException(status_code=400, detail="未解析到任何有效节点名称")
        if req.sync_to_clash:
            try:
                result = await clash_mgr.save_pool_and_apply(
                    pool_nodes=nodes,
                    reload_mihomo=req.reload_mihomo,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if result.get("ok") and req.reload_mihomo:
                await monitor.check_once(trigger_auto_heal=False)
            monitor._add_event("ok" if result.get("ok") else "warn", f"已导入白名单（{len(nodes)} 节点）· {result.get('message', '')}")
            return {"ok": bool(result.get("ok")), "count": len(nodes), "nodes": nodes, "result": result, "snapshot": monitor.snapshot()}
        wl_path = save_allowed_nodes(monitor.config.allowed_nodes_file, nodes)
        monitor._add_event("ok", f"已导入白名单（{len(nodes)} 节点）至 {wl_path}")
        return {"ok": True, "count": len(nodes), "nodes": nodes, "whitelist_path": str(wl_path), "snapshot": monitor.snapshot()}

    @app.get("/api/clash/backups")
    async def api_clash_backups() -> dict[str, Any]:
        return {"backups": clash_mgr.list_backups()}

    @app.post("/api/clash/rollback")
    async def api_clash_rollback(req: RollbackRequest) -> dict[str, Any]:
        result = await clash_mgr.rollback_backup(req.backup_id, reload_mihomo=req.reload_mihomo)
        monitor._add_event("ok" if result.get("ok") else "warn", result.get("message", "已回滚配置"))
        if result.get("ok") and req.reload_mihomo:
            await monitor.check_once(trigger_auto_heal=False)
        return {"result": result, "profiles": clash_mgr.get_profiles_overview(), "snapshot": monitor.snapshot()}

    @app.get("/api/export/{kind}")
    async def api_export(kind: str, download: int = Query(default=0)) -> Response:
        filename = ""
        content = ""
        media_type = "text/plain; charset=utf-8"
        try:
            if kind == "clash-script":
                filename = "clash-ai-override.js"
                media_type = "application/javascript; charset=utf-8"
                content = clash_mgr.override_script_path.read_text(encoding="utf-8")
            elif kind == "clash-mi":
                filename = "NetGuard-ClashMi-Clean.yaml"
                media_type = "application/x-yaml; charset=utf-8"
                content = clash_mgr.export_clash_mi_yaml()
            elif kind == "shadowrocket":
                filename = "NetGuard-Shadowrocket-Clean.conf"
                content = clash_mgr.export_shadowrocket_conf(include_subscription_url=True)
            elif kind == "whitelist":
                filename = "good_names.json"
                media_type = "application/json; charset=utf-8"
                content = json.dumps(load_allowed_nodes(monitor.config.allowed_nodes_file), ensure_ascii=False, indent=2) + "\n"
            else:
                raise HTTPException(status_code=404, detail=f"未知导出类型：{kind}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        headers = {}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return Response(content=content, media_type=media_type, headers=headers)

    @app.get("/api/outing")
    async def api_outing_status() -> dict[str, Any]:
        return await monitor.get_outing_status()

    @app.post("/api/outing/start")
    async def api_outing_start(
        req: Annotated[OutingStartRequest | None, Body()] = None,
    ) -> dict[str, Any]:
        mode = req.mode if req else "safe_screen_off"
        mins = req.duration_minutes if req else 240
        monitor.outing.start(mode=mode, duration_minutes=mins)
        monitor._add_event("ok", f"已开启外出托管模式 ({mode}, {mins} 分钟)")
        return await monitor.get_outing_status()

    @app.post("/api/outing/stop")
    async def api_outing_stop() -> dict[str, Any]:
        monitor.outing.stop()
        monitor._add_event("info", "已关闭外出托管模式")
        return await monitor.get_outing_status()

    @app.post("/api/outing/display-off")
    async def api_outing_display_off() -> dict[str, Any]:
        ok, msg = monitor.outing.display_sleep_now()
        monitor._add_event("info" if ok else "warn", msg)
        st = await monitor.get_outing_status()
        st["display_action"] = {"ok": ok, "message": msg}
        return st

    @app.get("/api/feishu/status")
    def api_feishu_status() -> dict[str, Any]:
        return monitor.feishu.status_dict()

    @app.post("/api/feishu/config")
    def api_feishu_config(req: FeishuConfigRequest) -> dict[str, Any]:
        return monitor.feishu.update_config(
            enabled=req.enabled,
            app_id=req.app_id,
            app_secret=req.app_secret,
            allowed_open_ids=req.allowed_open_ids,
            notify_chat_id=req.notify_chat_id,
            notify_on_alert=req.notify_on_alert,
            machine_name=req.machine_name,
            agent_enabled=req.agent_enabled,
            agent_model=req.agent_model,
            agent_deep_model=req.agent_deep_model,
            agent_timeout_sec=req.agent_timeout_sec,
            allow_exec_mode=req.allow_exec_mode,
            agy_bin=req.agy_bin,
        )

    @app.post("/api/feishu/bind-last-sender")
    def api_feishu_bind_last_sender() -> dict[str, Any]:
        return monitor.feishu.bind_last_sender()

    @app.post("/api/feishu/test-command")
    async def api_feishu_test_command(req: FeishuTestCommandRequest) -> dict[str, Any]:
        return await handle_feishu_command(
            text=req.text,
            sender_open_id=req.sender_open_id,
            monitor=monitor,
            enforce_whitelist=False,
            execute_agent_inline=True,
        )

    return app
