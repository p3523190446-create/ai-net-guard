"""Domestic Feishu (Lark) WebSocket bot bridge & mobile command router for Mac monitoring."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import get_config_dir

try:
    import lark_oapi as lark
    from lark_oapi.api.im.v1 import (
        CreateMessageRequest,
        CreateMessageRequestBody,
        ReplyMessageRequest,
        ReplyMessageRequestBody,
    )
    from lark_oapi.core.exception import (
        AccessDeniedException,
        AccessTokenException,
        ClientAssertionException,
        EventException,
        InvalidArgsException,
        NoAuthorizationException,
        ObtainAccessTokenException,
        UnmarshalException,
    )

    LARK_SDK_EXCEPTIONS: tuple[type[Exception], ...] = (
        AccessDeniedException,
        AccessTokenException,
        ClientAssertionException,
        EventException,
        InvalidArgsException,
        NoAuthorizationException,
        ObtainAccessTokenException,
        UnmarshalException,
    )
    LARK_SDK_AVAILABLE = True
except ImportError:  # pragma: no cover
    lark = None  # type: ignore[assignment]
    LARK_SDK_EXCEPTIONS = ()
    LARK_SDK_AVAILABLE = False


def get_feishu_config_path() -> Path:
    return get_config_dir() / "feishu.json"


@dataclass
class FeishuConfig:
    enabled: bool = False
    app_id: str = ""
    app_secret: str = ""
    allowed_open_ids: list[str] = field(default_factory=list)
    notify_chat_id: str = ""
    notify_on_alert: bool = True


def load_feishu_config() -> FeishuConfig:
    path = get_feishu_config_path()
    defaults = FeishuConfig()
    if not path.is_file():
        return defaults
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        data = asdict(defaults)
        for key in data:
            if key in raw and raw[key] is not None:
                data[key] = raw[key]
        return FeishuConfig(**data)
    except (OSError, ValueError, TypeError):
        return defaults


def save_feishu_config(cfg: FeishuConfig) -> FeishuConfig:
    path = get_feishu_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n"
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
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return cfg


def _mask_id(val: str) -> str:
    clean = (val or "").strip()
    if len(clean) <= 8:
        return "***" if clean else ""
    return f"{clean[:6]}...{clean[-4:]}"


async def handle_feishu_command(
    text: str,
    sender_open_id: str,
    monitor: Any,
    allowed_open_ids: list[str] | None = None,
    enforce_whitelist: bool = True,
) -> dict[str, Any]:
    """Execute a safe read/control command on Mac and return a mobile-friendly summary."""
    wl = [x.strip() for x in (allowed_open_ids or []) if x and x.strip()]
    if enforce_whitelist and wl and sender_open_id not in wl:
        return {
            "ok": False,
            "authorized": False,
            "reply": f"已拒绝未授权发送者 ({_mask_id(sender_open_id)})，请先在 18888 外出控制台登记你的 Open ID。",
        }

    cmd = (text or "").strip().lower()
    if not cmd or any(k in cmd for k in ("帮助", "help", "菜单", "指令")):
        return {
            "ok": True,
            "authorized": True,
            "reply": (
                "Mac AI 远控指令清单：\n"
                "• 状态 / 查日志：检查五步网络、出口节点、电源电量与日志报错\n"
                "• 外出开启 / 外出关闭 / 熄屏：控制安全熄屏防休眠模式 (-is)\n"
                "• 清连接：清理 Clash 残留半开连接（不换节点）\n"
                "• 切节点：测速并切换到最优 AI 节点"
            ),
        }

    if "外出关闭" in cmd or "关闭外出" in cmd or "停止托管" in cmd:
        st = monitor.outing.stop()
        return {
            "ok": True,
            "authorized": True,
            "reply": f"已关闭 Mac 外出防休眠托管。\n当前电源：{'插电' if st['power'].get('ac_connected') else '电池'} {st['power'].get('battery_pct') or '--'}%",
        }

    if "熄屏" in cmd and "开启" not in cmd:
        ok, msg = monitor.outing.display_sleep_now()
        return {"ok": ok, "authorized": True, "reply": msg}

    if "外出" in cmd or "防休眠" in cmd or "托管" in cmd:
        st = monitor.outing.start(mode="safe_screen_off", duration_minutes=240)
        p = st["power"]
        return {
            "ok": True,
            "authorized": True,
            "reply": (
                f"已开启「安全熄屏托管」（4 小时，允许熄屏/锁屏省电防偷窥，CPU 与网络持续运行）。\n"
                f"电源：{'AC 插电' if p.get('ac_connected') else '未插电电池'} · 电量 {p.get('battery_pct') or '--'}%\n"
                f"到期时间：{st.get('expires_at') or '不限时'}"
            ),
        }

    if "清连接" in cmd or "清理" in cmd:
        res = await monitor.flush_connections(reason="飞书远程清理残留连接")
        return {"ok": bool(res.get("ok")), "authorized": True, "reply": res.get("message") or "清理完成"}

    if "切节点" in cmd or "换线" in cmd:
        res = await monitor.trigger_antigravity_recover(reason="飞书远程请求切换最优节点")
        return {"ok": bool(res.get("ok")), "authorized": True, "reply": res.get("message") or "切换完成"}

    # Default: status + log + outing power check ("状态" / "检查日志" / "日志" / "诊断")
    diag = await monitor.diagnose_antigravity()
    out = await monitor.get_outing_status()
    pwr = out["power"]
    ls = diag.get("log_summary") or {}
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reply = (
        f"【Mac 状态巡检 {now_str}】\n"
        f"网络：{diag.get('overall_status')}（{diag.get('summary')}）\n"
        f"节点：{diag.get('current_node') or '--'} ({diag.get('exit_country') or '--'} {diag.get('exit_ip') or '--'})\n"
        f"日志统计(尾500行)：重试 {ls.get('stream_retry_count', 0)} 次 · 终态错误 {ls.get('terminal_error_count', 0)} 次\n"
        f"电源托管：{'开启(' + out['mode'] + ')' if out['active'] else '未开启'} · "
        f"{'AC插电' if pwr.get('ac_connected') else '电池'} {pwr.get('battery_pct') or '--'}% · "
        f"{'已锁屏' if pwr.get('screen_locked') else '未锁屏'}"
    )
    return {"ok": True, "authorized": True, "reply": reply}


class FeishuBotService:
    """Manage domestic Feishu WebSocket long-connection worker and outbound alerts."""

    def __init__(self, monitor: Any) -> None:
        self.monitor = monitor
        self.config: FeishuConfig = load_feishu_config()
        self._thread: threading.Thread | None = None
        self._ws_client: Any = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._main_loop: asyncio.AbstractEventLoop | None = None
        self.running: bool = False
        self.connected: bool = False
        self.last_error: str = ""
        self.last_message_at: str = ""
        self.last_sender_open_id: str = ""
        self._last_alert_mono: dict[str, float] = {}

    def status_dict(self) -> dict[str, Any]:
        return {
            "sdk_installed": LARK_SDK_AVAILABLE,
            "enabled": self.config.enabled,
            "app_id_preview": _mask_id(self.config.app_id),
            "has_secret": bool(self.config.app_secret.strip()),
            "allowed_open_ids": list(self.config.allowed_open_ids),
            "notify_chat_id": self.config.notify_chat_id,
            "notify_on_alert": self.config.notify_on_alert,
            "running": self.running,
            "connected": self.connected,
            "last_error": self.last_error,
            "last_message_at": self.last_message_at,
            "last_sender_open_id": self.last_sender_open_id,
            "setup_ready": bool(LARK_SDK_AVAILABLE and self.config.app_id.strip() and self.config.app_secret.strip()),
        }

    def update_config(
        self,
        enabled: bool | None = None,
        app_id: str | None = None,
        app_secret: str | None = None,
        allowed_open_ids: list[str] | None = None,
        notify_chat_id: str | None = None,
        notify_on_alert: bool | None = None,
    ) -> dict[str, Any]:
        if enabled is not None:
            self.config.enabled = bool(enabled)
        if app_id is not None and app_id.strip():
            self.config.app_id = app_id.strip()
        if app_secret is not None and app_secret.strip():
            self.config.app_secret = app_secret.strip()
        if allowed_open_ids is not None:
            self.config.allowed_open_ids = [x.strip() for x in allowed_open_ids if x and x.strip()]
        if notify_chat_id is not None:
            self.config.notify_chat_id = notify_chat_id.strip()
        if notify_on_alert is not None:
            self.config.notify_on_alert = bool(notify_on_alert)
        save_feishu_config(self.config)
        self.restart_if_needed()
        return self.status_dict()

    def start(self, main_loop: asyncio.AbstractEventLoop | None = None) -> None:
        if main_loop is not None:
            self._main_loop = main_loop
        if not LARK_SDK_AVAILABLE or not self.config.enabled:
            return
        if not self.config.app_id.strip() or not self.config.app_secret.strip():
            self.last_error = "请先填写飞书自建应用 App ID 与 App Secret"
            return
        if self._thread is not None and self._thread.is_alive():
            return

        self.last_error = ""
        self.running = True
        self._thread = threading.Thread(target=self._run_worker, name="feishu-ws-bot", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.running = False
        self.connected = False
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread = None

    def restart_if_needed(self) -> None:
        self.stop()
        if self.config.enabled:
            self.start(main_loop=self._main_loop)

    def _run_worker(self) -> None:  # pragma: no cover
        if not LARK_SDK_AVAILABLE:
            return
        import lark_oapi.ws.client as lark_ws_client

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        lark_ws_client.loop = loop
        self._loop = loop

        def _on_message(data: Any) -> None:
            try:
                event = getattr(data, "event", None)
                msg = getattr(event, "message", None)
                sender = getattr(event, "sender", None)
                sender_id_obj = getattr(sender, "sender_id", None)
                open_id = str(getattr(sender_id_obj, "open_id", "") or "")
                message_id = str(getattr(msg, "message_id", "") or "")
                raw_content = str(getattr(msg, "content", "") or "{}")
                try:
                    parsed = json.loads(raw_content)
                    text = str(parsed.get("text") or "").strip()
                except ValueError:
                    text = raw_content.strip()

                self.last_sender_open_id = open_id
                self.last_message_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                if self._main_loop is None:
                    return
                fut = asyncio.run_coroutine_threadsafe(
                    handle_feishu_command(
                        text=text,
                        sender_open_id=open_id,
                        monitor=self.monitor,
                        allowed_open_ids=self.config.allowed_open_ids,
                        enforce_whitelist=True,
                    ),
                    self._main_loop,
                )
                result = fut.result(timeout=20.0)
                reply_text = str(result.get("reply") or "处理完成")
                if message_id:
                    self._reply_message(message_id, reply_text)
            except (OSError, RuntimeError, ValueError, TimeoutError, TypeError, AttributeError, *LARK_SDK_EXCEPTIONS) as exc:
                self.last_error = f"消息处理异常: {exc}"

        handler = lark.EventDispatcherHandler.builder("", "").register_p2_im_message_receive_v1(_on_message).build()
        client = lark.ws.Client(
            self.config.app_id.strip(),
            self.config.app_secret.strip(),
            event_handler=handler,
            log_level=lark.LogLevel.WARNING,
            auto_reconnect=True,
        )
        self._ws_client = client
        try:
            self.connected = True
            client.start()
        except (OSError, RuntimeError, ValueError, TimeoutError, *LARK_SDK_EXCEPTIONS) as exc:
            self.last_error = f"WebSocket 连接异常: {exc}"
        finally:
            self.connected = False
            self.running = False

    def _build_api_client(self) -> Any:
        if not LARK_SDK_AVAILABLE:
            return None
        return lark.Client.builder().app_id(self.config.app_id.strip()).app_secret(self.config.app_secret.strip()).build()

    def _reply_message(self, message_id: str, text: str) -> bool:  # pragma: no cover
        client = self._build_api_client()
        if client is None:
            return False
        req = (
            ReplyMessageRequest.builder()
            .message_id(message_id)
            .request_body(
                ReplyMessageRequestBody.builder()
                .msg_type("text")
                .content(json.dumps({"text": text}, ensure_ascii=False))
                .build()
            )
            .build()
        )
        resp = client.im.v1.message.reply(req)
        return bool(resp.success())

    def send_alert(self, key: str, text: str, cooldown_sec: int = 600) -> bool:
        """Send proactive outbound Feishu alert with per-key cooldown."""
        if not (LARK_SDK_AVAILABLE and self.config.enabled and self.config.notify_on_alert):
            return False
        if not self.config.app_id.strip() or not self.config.app_secret.strip():
            return False
        target = self.config.notify_chat_id.strip() or (self.config.allowed_open_ids[0] if self.config.allowed_open_ids else "")
        if not target:
            return False
        now = time.monotonic()
        if now - self._last_alert_mono.get(key, 0.0) < cooldown_sec:
            return False
        self._last_alert_mono[key] = now

        receive_type = "chat_id" if target.startswith("oc_") else "open_id"
        try:
            client = self._build_api_client()
            if client is None:
                return False
            req = (
                CreateMessageRequest.builder()
                .receive_id_type(receive_type)
                .request_body(
                    CreateMessageRequestBody.builder()
                    .receive_id(target)
                    .msg_type("text")
                    .content(json.dumps({"text": text}, ensure_ascii=False))
                    .build()
                )
                .build()
            )
            resp = client.im.v1.message.create(req)
            return bool(resp.success())
        except (OSError, RuntimeError, ValueError, TimeoutError, *LARK_SDK_EXCEPTIONS) as exc:
            self.last_error = f"主动推送失败: {exc}"
            return False
