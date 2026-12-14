"""FastAPI dashboard server for AI NetGuard."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from .config import AppConfig, load_allowed_nodes, load_config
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
    check_interval_sec: int | None = None
    fail_threshold: int | None = None
    heal_cooldown_sec: int | None = None
    max_heals_per_hour: int | None = None
    max_heals_per_day: int | None = None
    ag_watchdog_enabled: bool | None = None
    ag_eof_threshold: int | None = None
    ag_eof_window_sec: int | None = None
    ag_heal_cooldown_sec: int | None = None
    ag_silent_heal: bool | None = None
    ag_cn_threshold: int | None = None
    ag_cn_heal_enabled: bool | None = None
    allowed_nodes_file: str | None = None
    strict_whitelist: bool | None = None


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

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_monitor:
            monitor.start_background()
        yield
        await monitor.stop_background()

    app = FastAPI(title="AI NetGuard", version="0.2.0", lifespan=lifespan)
    app.state.monitor = monitor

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
        path = get_override_script_path()
        if path.exists():
            return path.read_text(encoding="utf-8")
        return "// clash-ai-override.js not found"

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
        )

    @app.post("/api/feishu/test-command")
    async def api_feishu_test_command(req: FeishuTestCommandRequest) -> dict[str, Any]:
        return await handle_feishu_command(
            text=req.text,
            sender_open_id=req.sender_open_id,
            monitor=monitor,
            enforce_whitelist=False,
        )

    return app
