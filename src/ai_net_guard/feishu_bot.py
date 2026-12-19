"""Domestic Feishu (Lark) WebSocket bot bridge & Antigravity headless agent router."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .agy_bridge import (
    AgyRunResult,
    default_machine_name,
    resolve_agy_bin,
    run_agy_task,
    validate_outbound_file,
)
from .config import get_config_dir

try:
    import lark_oapi as lark
    from lark_oapi.api.im.v1 import (
        CreateFileRequest,
        CreateFileRequestBody,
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

MENTION_PLACEHOLDER_RE = re.compile(r"@_user_\d+\s*")
QUICK_STATUS_CMDS = frozenset({"状态", "查状态", "查日志", "网络状态", "巡检", "诊断", "status"})
NEW_CHAT_CMDS = frozenset({"新对话", "/new", "重置对话", "清空对话"})
CANCEL_CMDS = frozenset({"取消", "/cancel", "停止任务", "终止任务"})
TASK_STATUS_CMDS = frozenset({"任务状态", "/task", "进度"})
HELP_CMDS = frozenset({"帮助", "help", "/help", "菜单", "指令"})
EXEC_PREFIX_RE = re.compile(r"^(?:执行|run|exec)\s*[:：]\s*(.+)$", re.IGNORECASE | re.DOTALL)
FRESH_EXEC_PREFIX_RE = re.compile(r"^(?:新执行|fresh-exec)\s*[:：]\s*(.+)$", re.IGNORECASE | re.DOTALL)
CLI_FRESH_PREFIX_RE = re.compile(r"^(?:cli|新分析|新对话分析|命令行)\s*[:：]\s*(.+)$", re.IGNORECASE | re.DOTALL)
DEEP_PREFIX_RE = re.compile(r"^(?:深度|deep)\s*[:：]\s*(.+)$", re.IGNORECASE | re.DOTALL)
READ_PREFIX_RE = re.compile(r"^(?:查|问|分析)\s*[:：]\s*(.+)$", re.IGNORECASE | re.DOTALL)
SEND_FILE_CMD_RE = re.compile(r"^(?:发文件|发送文件|sendfile)\s+(.+)$", re.IGNORECASE)

MODEL_ALIASES: dict[str, str] = {
    "neon": "gemini-4-neon-medium",
    "neon-m": "gemini-4-neon-medium",
    "neon-l": "gemini-4-neon-low",
    "neon-low": "gemini-4-neon-low",
    "neon-h": "gemini-4-neon-high",
    "neon-high": "gemini-4-neon-high",
    "neon-x": "gemini-4-neon-xhigh",
    "neon-xhigh": "gemini-4-neon-xhigh",
    "carbon": "gemini-4-carbon-medium",
    "carbon-m": "gemini-4-carbon-medium",
    "carbon-l": "gemini-4-carbon-low",
    "carbon-low": "gemini-4-carbon-low",
    "carbon-h": "gemini-4-carbon-high",
    "carbon-high": "gemini-4-carbon-high",
    "hydrogen": "gemini-4-hydrogen-medium",
    "hydrogen-m": "gemini-4-hydrogen-medium",
    "fast": "gemini-4-hydrogen-medium",
    "hydrogen-l": "gemini-4-hydrogen-low",
    "hydrogen-low": "gemini-4-hydrogen-low",
    "hydrogen-h": "gemini-4-hydrogen-high",
    "hydrogen-high": "gemini-4-hydrogen-high",
    "orch": "gemini-pro-orchestrator-neon",
    "orchestrator": "gemini-pro-orchestrator-neon",
    "opus": "claude-opus-5-5-medium",
    "opus-m": "claude-opus-5-5-medium",
    "opus-h": "claude-opus-5-5-high",
    "opus-high": "claude-opus-5-5-high",
    "sonnet": "claude-sonnet-5-5-medium",
    "sonnet-m": "claude-sonnet-5-5-medium",
    "sonnet-h": "claude-sonnet-5-5-high",
    "sonnet-high": "claude-sonnet-5-5-high",
}
MODEL_ID_RE = re.compile(r"^(?:gemini|claude)-[a-z0-9-]+$", re.IGNORECASE)
MODEL_VIEW_CMDS = frozenset({"模型", "/model", "当前模型", "models"})
MODEL_SET_DEEP_RE = re.compile(r"^(?:深度模型|模型\s+深度|cli模型)\s+(.+)$", re.IGNORECASE)
MODEL_SET_DEFAULT_RE = re.compile(r"^(?:模型|切模型|切换模型|/model)\s+(.+)$", re.IGNORECASE)
_SORTED_ALIASES = "|".join(re.escape(k) for k in sorted(MODEL_ALIASES, key=len, reverse=True))
MODEL_ONCE_PREFIX_RE = re.compile(
    rf"^({_SORTED_ALIASES})(?:\s+(cli|新分析|执行|新执行))?\s*[:：]\s*(.+)$",
    re.IGNORECASE | re.DOTALL,
)


def resolve_model_alias(token: str) -> str | None:
    """Resolve a short mobile model alias or full Gemini/Claude model ID."""
    clean = (token or "").strip().lower()
    if not clean:
        return None
    if clean in MODEL_ALIASES:
        return MODEL_ALIASES[clean]
    if MODEL_ID_RE.match(clean):
        return clean
    return None


def _model_help_text(machine: str, default_model: str, deep_model: str) -> str:
    return (
        f"【{machine} 模型配置】\n"
        f"日常默认：{default_model}\n"
        f"cli:/深度: 强模型：{deep_model}\n\n"
        "可用简写：\n"
        "• neon / neon-l / neon-h / neon-x（Gemini 4 Neon）\n"
        "• carbon / carbon-l / carbon-h（Gemini 4 Carbon）\n"
        "• hydrogen / fast / hydrogen-h（Gemini 4 Hydrogen）\n"
        "• orch（Orchestrator Neon）\n"
        "• opus / opus-h（Claude Opus 5.5）\n"
        "• sonnet / sonnet-h（Claude Sonnet 5.5）\n\n"
        "切换默认：\n"
        "• 模型 neon（切日常默认）\n"
        "• 模型 深度 neon-h（切 cli:/深度: 默认）\n"
        "单次指定（不改默认）：\n"
        "• neon: 你的问题\n"
        "• neon-h cli: 排查日志\n"
        "• opus 执行: 跑测试"
    )

MSG_DEDUP_TTL_SEC = 600.0
MSG_DEDUP_MAX_SIZE = 500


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
    machine_name: str = ""
    agent_enabled: bool = True
    agent_model: str = "gemini-4-hydrogen-medium"
    agent_deep_model: str = "gemini-4-carbon-medium"
    agent_timeout_sec: int = 180
    allow_exec_mode: bool = True
    agy_bin: str = ""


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


def _clean_incoming_text(text: str) -> str:
    """Remove Feishu group-chat mention placeholders (`@_user_1`) and normalize whitespace."""
    return MENTION_PLACEHOLDER_RE.sub("", text or "").strip()


def _effective_machine_name(cfg: FeishuConfig | None) -> str:
    if cfg and cfg.machine_name.strip():
        return cfg.machine_name.strip()
    return default_machine_name()


def _help_text(machine_name: str, agent_enabled: bool, allow_exec: bool) -> str:
    lines = [
        f"【{machine_name} 反重力远控指令清单】",
        "快捷指令（0 Token 秒回）：",
        "• 状态 / 查日志：检查五步网络、出口节点、电源电量与日志计数",
        "• 外出开启 / 外出关闭 / 熄屏：控制安全熄屏防休眠模式（macOS）",
        "• 清连接：清理 Clash 残留半开连接（不换节点）",
        "• 切节点：测速并切换到最优 AI 节点",
        "• 发文件 <路径>：把电脑里的单个文件（≤25MB）直接发回手机",
    ]
    if agent_enabled:
        lines.extend(
            [
                "",
                "Antigravity 无头 Agent（直接发自然语言）：",
                "• 查资料/分析日志：例如「查一下最近改过的文件」或「分析 Antigravity 日志报错」",
                "• 深度: <问题>：切换强模型做深入分析（默认只读）",
                "• cli: / 新分析: <问题>：新开独立 CLI 对话调用诊断命令深入分析（不污染日常会话、禁删改）",
                (
                    "• 执行: / 新执行: <任务>：授权调用 CLI/修改文件（需已绑定白名单）"
                    if allow_exec
                    else "• 执行模式当前已关闭（仅只读查询与分析）"
                ),
                "• 模型 / 模型 neon / 模型 深度 neon-h：查看或切换默认模型",
                "• neon: <问题> / neon-h cli: <问题>：单次指定模型（支持 neon/carbon/hydrogen/orch/opus/sonnet）",
                "• 新对话 / 任务状态 / 取消：管理多轮上下文与后台任务",
            ]
        )
    return "\n".join(lines)


async def handle_feishu_command(
    text: str,
    sender_open_id: str,
    monitor: Any,
    allowed_open_ids: list[str] | None = None,
    enforce_whitelist: bool = True,
    chat_id: str = "",
    execute_agent_inline: bool = False,
) -> dict[str, Any]:
    """Route an incoming Feishu message to either a fast builtin command or Antigravity CLI."""
    feishu_svc = getattr(monitor, "feishu", None)
    cfg: FeishuConfig = getattr(feishu_svc, "config", None) or FeishuConfig()
    machine = _effective_machine_name(cfg)

    wl_source = allowed_open_ids if allowed_open_ids is not None else cfg.allowed_open_ids
    wl = [x.strip() for x in wl_source if x and x.strip()]
    if enforce_whitelist and wl and sender_open_id not in wl:
        return {
            "ok": False,
            "authorized": False,
            "route": "builtin",
            "reply": (
                f"已拒绝未授权发送者 ({_mask_id(sender_open_id)})，"
                "请先在 18888 外出控制台登记你的 Open ID。"
            ),
            "files_to_send": [],
        }

    raw_clean = _clean_incoming_text(text)
    cmd = raw_clean.lower()

    if not cmd or cmd in HELP_CMDS:
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": _help_text(machine, cfg.agent_enabled, cfg.allow_exec_mode),
            "files_to_send": [],
        }

    if cmd in NEW_CHAT_CMDS:
        conv_key = chat_id or sender_open_id
        if feishu_svc is not None and hasattr(feishu_svc, "reset_conversation"):
            feishu_svc.reset_conversation(conv_key)
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": f"[{machine}] 已重置当前对话上下文，下一条消息将开启新的 Antigravity 会话。",
            "files_to_send": [],
        }

    if cmd in CANCEL_CMDS:
        if feishu_svc is not None and hasattr(feishu_svc, "cancel_active_task"):
            ok, msg = feishu_svc.cancel_active_task()
            return {"ok": ok, "authorized": True, "route": "builtin", "reply": msg, "files_to_send": []}
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": f"[{machine}] 当前没有正在运行的 Antigravity 任务。",
            "files_to_send": [],
        }

    if cmd in TASK_STATUS_CMDS:
        active = feishu_svc.get_active_task_summary() if feishu_svc and hasattr(feishu_svc, "get_active_task_summary") else None
        if active:
            return {
                "ok": True,
                "authorized": True,
                "route": "builtin",
                "reply": (
                    f"[{machine}] 当前有任务执行中：\n"
                    f"模式：{active.get('mode_label')} · 模型：{active.get('model')}\n"
                    f"已耗时：{active.get('elapsed_sec', 0):.0f} 秒\n"
                    f"指令：{active.get('prompt_preview', '')}"
                ),
                "files_to_send": [],
            }
        last = getattr(feishu_svc, "last_agent_result", None) if feishu_svc else None
        if last:
            return {
                "ok": True,
                "authorized": True,
                "route": "builtin",
                "reply": (
                    f"[{machine}] 当前空闲。\n"
                    f"上次任务：{last.get('at')} · {'成功' if last.get('ok') else '失败'} "
                    f"({last.get('duration_sec', 0):.1f}s)"
                ),
                "files_to_send": [],
            }
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": f"[{machine}] 当前空闲，无正在运行的 Antigravity 任务。",
            "files_to_send": [],
        }

    if cmd in MODEL_VIEW_CMDS:
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": _model_help_text(machine, cfg.agent_model, cfg.agent_deep_model),
            "files_to_send": [],
        }

    set_deep_match = MODEL_SET_DEEP_RE.match(raw_clean)
    set_default_match = MODEL_SET_DEFAULT_RE.match(raw_clean)
    if set_deep_match or set_default_match:
        if enforce_whitelist and not wl:
            return {
                "ok": False,
                "authorized": False,
                "route": "builtin",
                "reply": (
                    f"为保护配置安全，请先在 18888/#guard 绑定你的 Open ID"
                    f"（{sender_open_id or '未识别'}）后再切换模型。"
                ),
                "files_to_send": [],
            }
        is_deep = set_deep_match is not None
        token = (set_deep_match.group(1) if set_deep_match else set_default_match.group(1)).strip()  # type: ignore[union-attr]
        resolved = resolve_model_alias(token)
        if not resolved:
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 未识别模型「{token}」。\n\n{_model_help_text(machine, cfg.agent_model, cfg.agent_deep_model)}",
                "files_to_send": [],
            }
        if feishu_svc is not None and hasattr(feishu_svc, "update_config"):
            if is_deep:
                feishu_svc.update_config(agent_deep_model=resolved)
            else:
                feishu_svc.update_config(agent_model=resolved)
        elif is_deep:
            cfg.agent_deep_model = resolved
        else:
            cfg.agent_model = resolved
        slot_label = "cli:/深度: 强模型" if is_deep else "日常默认模型"
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": f"[{machine}] 已将{slot_label}切换为：{resolved}",
            "files_to_send": [],
        }

    send_file_match = SEND_FILE_CMD_RE.match(raw_clean)
    if send_file_match:
        target_str = send_file_match.group(1).strip()
        if enforce_whitelist and not wl:
            return {
                "ok": False,
                "authorized": False,
                "route": "builtin",
                "reply": (
                    f"为保护电脑文件安全，请先在 18888/#guard 绑定你的 Open ID"
                    f"（{sender_open_id or '未识别'}）后再使用「发文件」。"
                ),
                "files_to_send": [],
            }
        valid_path, err = validate_outbound_file(target_str)
        if valid_path is None:
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 无法发送文件：{err}",
                "files_to_send": [],
            }
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": f"[{machine}] 正在上传文件：{valid_path.name}",
            "files_to_send": [str(valid_path)],
        }

    if "外出关闭" in cmd or "关闭外出" in cmd or "停止托管" in cmd:
        if sys.platform != "darwin":
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 当前系统不是 macOS，不支持 caffeinate 外出托管开关。",
                "files_to_send": [],
            }
        st = monitor.outing.stop()
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": (
                f"[{machine}] 已关闭外出防休眠托管。\n"
                f"当前电源：{'插电' if st['power'].get('ac_connected') else '电池'} "
                f"{st['power'].get('battery_pct') or '--'}%"
            ),
            "files_to_send": [],
        }

    if "熄屏" in cmd and "开启" not in cmd:
        if sys.platform != "darwin":
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 当前系统不是 macOS，不支持远程熄屏指令。",
                "files_to_send": [],
            }
        ok, msg = monitor.outing.display_sleep_now()
        return {"ok": ok, "authorized": True, "route": "builtin", "reply": msg, "files_to_send": []}

    if cmd in ("外出", "外出开启", "开启外出", "防休眠", "托管", "开启托管"):
        if sys.platform != "darwin":
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 当前系统不是 macOS，不支持 caffeinate 外出托管。",
                "files_to_send": [],
            }
        st = monitor.outing.start(mode="safe_screen_off", duration_minutes=240)
        p = st["power"]
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": (
                f"[{machine}] 已开启「安全熄屏托管」（4 小时，允许熄屏/锁屏省电防偷窥，CPU 与网络持续运行）。\n"
                f"电源：{'AC 插电' if p.get('ac_connected') else '未插电电池'} · 电量 {p.get('battery_pct') or '--'}%\n"
                f"到期时间：{st.get('expires_at') or '不限时'}"
            ),
            "files_to_send": [],
        }

    if cmd in ("清连接", "清理", "清理连接"):
        res = await monitor.flush_connections(reason="飞书远程清理残留连接")
        return {
            "ok": bool(res.get("ok")),
            "authorized": True,
            "route": "builtin",
            "reply": res.get("message") or "清理完成",
            "files_to_send": [],
        }

    if cmd in ("切节点", "换线", "切换节点"):
        res = await monitor.trigger_antigravity_recover(reason="飞书远程请求切换最优节点")
        return {
            "ok": bool(res.get("ok")),
            "authorized": True,
            "route": "builtin",
            "reply": res.get("message") or "切换完成",
            "files_to_send": [],
        }

    if cmd in QUICK_STATUS_CMDS:
        diag = await monitor.diagnose_antigravity()
        out = await monitor.get_outing_status()
        pwr = out["power"]
        ls = diag.get("log_summary") or {}
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        agy_ok = bool(resolve_agy_bin(cfg.agy_bin))
        lines = [
            f"【{machine} 状态巡检 {now_str}】",
            f"网络：{diag.get('overall_status')}（{diag.get('summary')}）",
            f"节点：{diag.get('current_node') or '--'} ({diag.get('exit_country') or '--'} {diag.get('exit_ip') or '--'})",
            f"日志统计(尾500行)：重试 {ls.get('stream_retry_count', 0)} 次 · 终态错误 {ls.get('terminal_error_count', 0)} 次",
            (
                f"电源托管：{'开启(' + out['mode'] + ')' if out['active'] else '未开启'} · "
                f"{'AC插电' if pwr.get('ac_connected') else '电池'} {pwr.get('battery_pct') or '--'}% · "
                f"{'已锁屏' if pwr.get('screen_locked') else '未锁屏'}"
            ),
            f"Antigravity CLI：{'已就绪' if agy_ok else '未检测到'}",
        ]
        if enforce_whitelist and not wl and sender_open_id:
            lines.append(
                f"\n提示：尚未绑定白名单。你的 Open ID：{sender_open_id}（可在 18888/#guard 一键绑定后开启查资料/执行）。"
            )
        return {
            "ok": True,
            "authorized": True,
            "route": "builtin",
            "reply": "\n".join(lines),
            "files_to_send": [],
        }

    # Tier 2: Headless Antigravity CLI Agent
    if not cfg.agent_enabled:
        return {
            "ok": False,
            "authorized": True,
            "route": "builtin",
            "reply": (
                f"[{machine}] 当前未启用 Antigravity Agent，可在 18888/#guard 开启；"
                "或发送「状态 / 帮助」使用快捷指令。"
            ),
            "files_to_send": [],
        }

    if enforce_whitelist and not wl:
        return {
            "ok": False,
            "authorized": False,
            "route": "builtin",
            "reply": (
                f"为保护电脑安全，请先在 18888/#guard 绑定你的 Open ID"
                f"（{sender_open_id or '未识别'}）后再启用 Antigravity 查资料/分析。"
            ),
            "files_to_send": [],
        }

    model_once_match = MODEL_ONCE_PREFIX_RE.match(raw_clean)
    fresh_exec_match = FRESH_EXEC_PREFIX_RE.match(raw_clean)
    exec_match = EXEC_PREFIX_RE.match(raw_clean)
    cli_fresh_match = CLI_FRESH_PREFIX_RE.match(raw_clean)
    deep_match = DEEP_PREFIX_RE.match(raw_clean)
    read_match = READ_PREFIX_RE.match(raw_clean)
    fresh_session = False

    if model_once_match:
        alias_tok = model_once_match.group(1).strip()
        sub_mode = (model_once_match.group(2) or "").strip().lower()
        agent_prompt = model_once_match.group(3).strip()
        model = resolve_model_alias(alias_tok) or (cfg.agent_model or "gemini-4-hydrogen-medium")
        if sub_mode in ("cli", "新分析"):
            mode = "cli_fresh"
            mode_label = "CLI 新对话分析"
            fresh_session = True
        elif sub_mode in ("执行", "新执行"):
            if not cfg.allow_exec_mode:
                return {
                    "ok": False,
                    "authorized": True,
                    "route": "builtin",
                    "reply": f"[{machine}] 当前已关闭「{sub_mode}:」写操作模式，请先在 18888/#guard 勾选允许。",
                    "files_to_send": [],
                }
            mode = "exec"
            fresh_session = sub_mode == "新执行"
            mode_label = "新对话执行模式" if fresh_session else "执行模式"
        else:
            mode = "readonly"
            mode_label = "只读查找/分析"
    elif fresh_exec_match:
        if not cfg.allow_exec_mode:
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 当前已关闭「新执行:」写操作模式，请先在 18888/#guard 勾选允许。",
                "files_to_send": [],
            }
        mode = "exec"
        mode_label = "新对话执行模式"
        model = cfg.agent_model or "gemini-4-hydrogen-medium"
        agent_prompt = fresh_exec_match.group(1).strip()
        fresh_session = True
    elif exec_match:
        if not cfg.allow_exec_mode:
            return {
                "ok": False,
                "authorized": True,
                "route": "builtin",
                "reply": f"[{machine}] 当前已关闭「执行:」写操作模式，请先在 18888/#guard 勾选允许。",
                "files_to_send": [],
            }
        mode = "exec"
        mode_label = "执行模式"
        model = cfg.agent_model or "gemini-4-hydrogen-medium"
        agent_prompt = exec_match.group(1).strip()
    elif cli_fresh_match:
        mode = "cli_fresh"
        mode_label = "CLI 新对话分析"
        model = cfg.agent_deep_model or "gemini-4-carbon-medium"
        agent_prompt = cli_fresh_match.group(1).strip()
        fresh_session = True
    elif deep_match:
        mode = "readonly"
        mode_label = "只读查找/分析"
        model = cfg.agent_deep_model or "gemini-4-carbon-medium"
        agent_prompt = deep_match.group(1).strip()
    elif read_match:
        mode = "readonly"
        mode_label = "只读查找/分析"
        model = cfg.agent_model or "gemini-4-hydrogen-medium"
        agent_prompt = read_match.group(1).strip()
    else:
        mode = "readonly"
        mode_label = "只读查找/分析"
        model = cfg.agent_model or "gemini-4-hydrogen-medium"
        agent_prompt = raw_clean

    agent_spec = {
        "prompt": agent_prompt,
        "mode": mode,
        "mode_label": mode_label,
        "model": model,
        "timeout_sec": max(30, min(600, int(cfg.agent_timeout_sec or 180))),
        "machine_name": machine,
        "agy_bin": cfg.agy_bin,
        "fresh_session": fresh_session,
    }

    if execute_agent_inline:
        res = await run_agy_task(
            prompt=agent_prompt,
            mode=mode,
            model=model,
            timeout_sec=agent_spec["timeout_sec"],
            machine_name=machine,
            agy_bin=cfg.agy_bin,
        )
        return {
            "ok": res.ok,
            "authorized": True,
            "route": "agent",
            "agent_spec": agent_spec,
            "reply": f"[{machine} · {mode_label} · {res.duration_sec:.1f}s]\n{res.reply}",
            "files_to_send": [str(p) for p in res.files_to_send],
            "conversation_id": res.conversation_id,
        }

    return {
        "ok": True,
        "authorized": True,
        "route": "agent",
        "agent_spec": agent_spec,
        "reply": f"🤖 [{machine}] 已交给 Antigravity（{mode_label} · {model}），完成后回传…",
        "files_to_send": [],
    }


class FeishuBotService:
    """Manage domestic Feishu WebSocket long-connection worker, alerts, and headless agy tasks."""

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
        self._seen_message_ids: dict[str, float] = {}
        self._dedup_lock = threading.Lock()
        self._chat_conversations: dict[str, str] = {}
        self._active_task: asyncio.Task[None] | None = None
        self._active_meta: dict[str, Any] | None = None
        self._active_proc_holder: dict[str, Any] = {"proc": None}
        self.last_agent_result: dict[str, Any] | None = None

    def effective_machine_name(self) -> str:
        return _effective_machine_name(self.config)

    def _is_duplicate_message(self, message_id: str) -> bool:
        if not message_id:
            return False
        now = time.monotonic()
        with self._dedup_lock:
            expired = [k for k, ts in self._seen_message_ids.items() if now - ts > MSG_DEDUP_TTL_SEC]
            for k in expired:
                self._seen_message_ids.pop(k, None)
            if message_id in self._seen_message_ids:
                return True
            if len(self._seen_message_ids) >= MSG_DEDUP_MAX_SIZE:
                oldest = min(self._seen_message_ids, key=self._seen_message_ids.get)  # type: ignore[arg-type]
                self._seen_message_ids.pop(oldest, None)
            self._seen_message_ids[message_id] = now
            return False

    def reset_conversation(self, conv_key: str) -> None:
        if conv_key:
            self._chat_conversations.pop(conv_key, None)

    def get_active_task_summary(self) -> dict[str, Any] | None:
        if self._active_task is None or self._active_task.done() or not self._active_meta:
            return None
        elapsed = max(0.0, time.monotonic() - float(self._active_meta.get("started_mono", time.monotonic())))
        return {
            "mode_label": self._active_meta.get("mode_label", ""),
            "model": self._active_meta.get("model", ""),
            "prompt_preview": self._active_meta.get("prompt_preview", ""),
            "elapsed_sec": round(elapsed, 1),
        }

    def cancel_active_task(self) -> tuple[bool, str]:
        machine = self.effective_machine_name()
        if self._active_task is None or self._active_task.done():
            return True, f"[{machine}] 当前没有正在运行的 Antigravity 任务。"
        proc = self._active_proc_holder.get("proc")
        if proc is not None and getattr(proc, "returncode", None) is None:
            try:
                proc.kill()
            except OSError:
                pass
        if self._main_loop is not None and self._main_loop.is_running():
            self._main_loop.call_soon_threadsafe(self._active_task.cancel)
        else:
            self._active_task.cancel()
        return True, f"[{machine}] 已发送取消指令，正在终止当前 Antigravity 任务。"

    def status_dict(self) -> dict[str, Any]:
        agy_path = resolve_agy_bin(self.config.agy_bin)
        return {
            "sdk_installed": LARK_SDK_AVAILABLE,
            "enabled": self.config.enabled,
            "app_id_preview": _mask_id(self.config.app_id),
            "has_secret": bool(self.config.app_secret.strip()),
            "allowed_open_ids": list(self.config.allowed_open_ids),
            "notify_chat_id": self.config.notify_chat_id,
            "notify_on_alert": self.config.notify_on_alert,
            "machine_name": self.effective_machine_name(),
            "agent_enabled": self.config.agent_enabled,
            "agent_model": self.config.agent_model,
            "agent_deep_model": self.config.agent_deep_model,
            "agent_timeout_sec": self.config.agent_timeout_sec,
            "allow_exec_mode": self.config.allow_exec_mode,
            "agy_available": bool(agy_path),
            "agy_bin_preview": Path(agy_path).name if agy_path else "",
            "active_task": self.get_active_task_summary(),
            "last_agent_result": self.last_agent_result,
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
        machine_name: str | None = None,
        agent_enabled: bool | None = None,
        agent_model: str | None = None,
        agent_deep_model: str | None = None,
        agent_timeout_sec: int | None = None,
        allow_exec_mode: bool | None = None,
        agy_bin: str | None = None,
    ) -> dict[str, Any]:
        need_ws_restart = False
        if enabled is not None and bool(enabled) != self.config.enabled:
            self.config.enabled = bool(enabled)
            need_ws_restart = True
        if app_id is not None and app_id.strip() and app_id.strip() != self.config.app_id:
            self.config.app_id = app_id.strip()
            need_ws_restart = True
        if app_secret is not None and app_secret.strip() and app_secret.strip() != self.config.app_secret:
            self.config.app_secret = app_secret.strip()
            need_ws_restart = True
        if allowed_open_ids is not None:
            self.config.allowed_open_ids = [x.strip() for x in allowed_open_ids if x and x.strip()]
        if notify_chat_id is not None:
            self.config.notify_chat_id = notify_chat_id.strip()
        if notify_on_alert is not None:
            self.config.notify_on_alert = bool(notify_on_alert)
        if machine_name is not None:
            self.config.machine_name = machine_name.strip()
        if agent_enabled is not None:
            self.config.agent_enabled = bool(agent_enabled)
        if agent_model is not None and agent_model.strip():
            self.config.agent_model = agent_model.strip()
        if agent_deep_model is not None and agent_deep_model.strip():
            self.config.agent_deep_model = agent_deep_model.strip()
        if agent_timeout_sec is not None:
            self.config.agent_timeout_sec = max(30, min(600, int(agent_timeout_sec)))
        if allow_exec_mode is not None:
            self.config.allow_exec_mode = bool(allow_exec_mode)
        if agy_bin is not None:
            self.config.agy_bin = agy_bin.strip()

        save_feishu_config(self.config)
        if need_ws_restart or (self.config.enabled and not self.running):
            self.restart_if_needed()
        return self.status_dict()

    def bind_last_sender(self) -> dict[str, Any]:
        """Add the most recent inbound sender Open ID to the whitelist and persist."""
        oid = self.last_sender_open_id.strip()
        if not oid:
            return {"ok": False, "message": "尚未收到任何飞书消息，请先在手机飞书给机器人发一条「状态」。", "status": self.status_dict()}
        if oid not in self.config.allowed_open_ids:
            self.config.allowed_open_ids.append(oid)
            save_feishu_config(self.config)
        return {"ok": True, "open_id": oid, "message": f"已将 {oid} 加入白名单。", "status": self.status_dict()}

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

    def _dispatch_agent_task(
        self,
        agent_spec: dict[str, Any],
        chat_id: str,
        open_id: str,
    ) -> tuple[bool, str]:
        machine = str(agent_spec.get("machine_name") or self.effective_machine_name())
        if self._main_loop is None:
            return False, f"[{machine}] 后台事件循环未就绪。"
        active = self.get_active_task_summary()
        if active is not None:
            return (
                False,
                (
                    f"[{machine}] 上一个任务还在运行中（已耗时 {active['elapsed_sec']:.0f}s），"
                    "可发「任务状态」查看或发「取消」中止。"
                ),
            )

        conv_key = chat_id or open_id
        target_id = chat_id or open_id
        self._active_meta = {
            "mode_label": agent_spec.get("mode_label", ""),
            "model": agent_spec.get("model", ""),
            "prompt_preview": str(agent_spec.get("prompt") or "")[:60],
            "started_mono": time.monotonic(),
        }

        async def _runner() -> None:
            is_fresh = bool(agent_spec.get("fresh_session"))
            conv_id = "" if is_fresh else self._chat_conversations.get(conv_key, "")
            try:
                res: AgyRunResult = await run_agy_task(
                    prompt=str(agent_spec["prompt"]),
                    mode=str(agent_spec["mode"]),
                    model=str(agent_spec["model"]),
                    timeout_sec=int(agent_spec["timeout_sec"]),
                    conversation_id=conv_id,
                    machine_name=machine,
                    agy_bin=str(agent_spec.get("agy_bin") or ""),
                    process_holder=self._active_proc_holder,
                )
                if not is_fresh and res.ok and res.conversation_id and conv_key:
                    self._chat_conversations[conv_key] = res.conversation_id
                self.last_agent_result = {
                    "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "ok": res.ok,
                    "status": res.status,
                    "duration_sec": res.duration_sec,
                    "mode": agent_spec["mode"],
                    "model": agent_spec["model"],
                }
                if res.status == "cancelled":
                    header = f"⏹️ [{machine}] Antigravity 任务已取消"
                else:
                    cid_tag = f" · 会话 {res.conversation_id[:8]}" if (is_fresh and res.conversation_id) else ""
                    header = f"【{machine} · {agent_spec['mode_label']} · {res.duration_sec:.1f}s{cid_tag}】"
                await asyncio.to_thread(self._send_text_message, target_id, f"{header}\n{res.reply}")
                for fp in res.files_to_send:
                    await asyncio.to_thread(self._send_file_message, target_id, fp)
            except (
                OSError,
                RuntimeError,
                ValueError,
                TimeoutError,
                TypeError,
                AttributeError,
                KeyError,
                *LARK_SDK_EXCEPTIONS,
            ) as exc:  # pragma: no cover
                self.last_error = f"后台 Agent 任务异常: {exc}"
                await asyncio.to_thread(self._send_text_message, target_id, f"[{machine}] 后台任务异常：{exc}")
            finally:
                self._active_meta = None

        def _schedule() -> None:
            self._active_task = self._main_loop.create_task(_runner())  # type: ignore[union-attr]

        self._main_loop.call_soon_threadsafe(_schedule)
        return True, ""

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
                chat_id = str(getattr(msg, "chat_id", "") or "")
                message_id = str(getattr(msg, "message_id", "") or "")
                if self._is_duplicate_message(message_id):
                    return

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
                        chat_id=chat_id,
                        execute_agent_inline=False,
                    ),
                    self._main_loop,
                )
                result = fut.result(timeout=20.0)
                reply_text = str(result.get("reply") or "处理完成")
                target_id = chat_id or open_id

                if result.get("route") == "agent" and result.get("agent_spec"):
                    started, busy_msg = self._dispatch_agent_task(
                        agent_spec=result["agent_spec"],
                        chat_id=chat_id,
                        open_id=open_id,
                    )
                    ack_text = reply_text if started else busy_msg
                    if message_id:
                        self._reply_message(message_id, ack_text)
                    elif target_id:
                        self._send_text_message(target_id, ack_text)
                    return

                if message_id:
                    self._reply_message(message_id, reply_text)
                elif target_id:
                    self._send_text_message(target_id, reply_text)

                for file_str in result.get("files_to_send") or []:
                    if target_id:
                        self._send_file_message(target_id, Path(file_str))
            except (
                OSError,
                RuntimeError,
                ValueError,
                TimeoutError,
                TypeError,
                AttributeError,
                *LARK_SDK_EXCEPTIONS,
            ) as exc:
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
        return (
            lark.Client.builder()
            .app_id(self.config.app_id.strip())
            .app_secret(self.config.app_secret.strip())
            .build()
        )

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

    def _send_text_message(self, target_id: str, text: str) -> bool:  # pragma: no cover
        client = self._build_api_client()
        if client is None or not target_id:
            return False
        receive_type = "chat_id" if target_id.startswith("oc_") else "open_id"
        req = (
            CreateMessageRequest.builder()
            .receive_id_type(receive_type)
            .request_body(
                CreateMessageRequestBody.builder()
                .receive_id(target_id)
                .msg_type("text")
                .content(json.dumps({"text": text}, ensure_ascii=False))
                .build()
            )
            .build()
        )
        resp = client.im.v1.message.create(req)
        if not resp.success():
            self.last_error = f"发送消息失败: {getattr(resp, 'code', '')} {getattr(resp, 'msg', '')}"
            return False
        return True

    def _send_file_message(self, target_id: str, file_path: Path) -> bool:  # pragma: no cover
        client = self._build_api_client()
        if client is None or not target_id:
            return False
        valid_path, err = validate_outbound_file(str(file_path))
        if valid_path is None:
            self._send_text_message(target_id, f"⚠️ 附件未发送：{err}")
            return False
        try:
            with valid_path.open("rb") as fh:
                upload_req = (
                    CreateFileRequest.builder()
                    .request_body(
                        CreateFileRequestBody.builder()
                        .file_type("stream")
                        .file_name(valid_path.name)
                        .file(fh)
                        .build()
                    )
                    .build()
                )
                upload_resp = client.im.v1.file.create(upload_req)
            if not upload_resp.success() or not getattr(upload_resp.data, "file_key", None):
                msg = f"{getattr(upload_resp, 'code', '')} {getattr(upload_resp, 'msg', '')}".strip()
                self._send_text_message(
                    target_id,
                    f"⚠️ 文件 {valid_path.name} 上传失败（请确认已开通 im:resource 权限）：{msg}",
                )
                return False
            file_key = str(upload_resp.data.file_key)
            receive_type = "chat_id" if target_id.startswith("oc_") else "open_id"
            msg_req = (
                CreateMessageRequest.builder()
                .receive_id_type(receive_type)
                .request_body(
                    CreateMessageRequestBody.builder()
                    .receive_id(target_id)
                    .msg_type("file")
                    .content(json.dumps({"file_key": file_key}, ensure_ascii=False))
                    .build()
                )
                .build()
            )
            msg_resp = client.im.v1.message.create(msg_req)
            if not msg_resp.success():
                self._send_text_message(
                    target_id,
                    f"⚠️ 文件 {valid_path.name} 发送失败：{getattr(msg_resp, 'msg', '')}",
                )
                return False
            return True
        except (OSError, RuntimeError, ValueError, TimeoutError, *LARK_SDK_EXCEPTIONS) as exc:
            self.last_error = f"文件发送异常: {exc}"
            self._send_text_message(target_id, f"⚠️ 文件 {valid_path.name} 发送异常：{exc}")
            return False

    def send_alert(self, key: str, text: str, cooldown_sec: int = 600) -> bool:
        """Send proactive outbound Feishu alert with per-key cooldown."""
        if not (LARK_SDK_AVAILABLE and self.config.enabled and self.config.notify_on_alert):
            return False
        if not self.config.app_id.strip() or not self.config.app_secret.strip():
            return False
        target = self.config.notify_chat_id.strip() or (
            self.config.allowed_open_ids[0] if self.config.allowed_open_ids else ""
        )
        if not target:
            return False
        now = time.monotonic()
        if now - self._last_alert_mono.get(key, 0.0) < cooldown_sec:
            return False
        self._last_alert_mono[key] = now

        try:
            return self._send_text_message(target, text)
        except (OSError, RuntimeError, ValueError, TimeoutError, *LARK_SDK_EXCEPTIONS) as exc:
            self.last_error = f"主动推送失败: {exc}"
            return False
