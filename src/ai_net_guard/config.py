"""Configuration and state file paths for AI NetGuard."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .antigravity_watchdog import default_antigravity_log_path


def get_config_dir() -> Path:
    base = Path(os.environ.get("AI_NET_GUARD_CONFIG_DIR", Path.home() / ".config" / "ai-net-guard"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_state_dir() -> Path:
    base = Path(os.environ.get("AI_NET_GUARD_STATE_DIR", Path.home() / ".local" / "state" / "ai-net-guard"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_config_path() -> Path:
    return get_config_dir() / "config.json"


def get_events_log_path() -> Path:
    return get_state_dir() / "events.jsonl"


def get_ip_history_path() -> Path:
    return get_state_dir() / "ip_history.jsonl"


def get_heal_history_path() -> Path:
    return get_state_dir() / "heal_history.jsonl"


def get_cn_blocked_nodes_path() -> Path:
    return get_state_dir() / "cn_blocked_nodes.json"


def get_speedtest_history_path() -> Path:
    return get_state_dir() / "speedtests.json"


def get_quota_history_path() -> Path:
    return get_state_dir() / "quota_history.jsonl"


DEFAULT_MANAGED_PARENTS: tuple[str, ...] = ("🤖 AI", "✨ Gemini", "🎬 影音")


def get_effective_managed_parents(
    configured: list[str] | tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    """Return deduplicated managed parent proxy group names from defaults, config, and env."""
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


def _default_allowed_nodes_file() -> str:
    return str(get_config_dir() / "allowed_nodes.json")


@dataclass
class AppConfig:
    proxy_url: str = "auto"
    mihomo_api: str = "http://127.0.0.1:9097"
    mihomo_secret: str = ""
    mihomo_group: str = "🤖 AI-稳定池"
    auto_heal: bool = True
    guard_paused: bool = False
    manual_lock: bool = False
    check_interval_sec: int = 30
    fail_threshold: int = 5
    heal_cooldown_sec: int = 1800
    max_heals_per_hour: int = 2
    max_heals_per_day: int = 5
    dashboard_port: int = 18888
    custom_sites: list[dict[str, str]] = field(default_factory=list)
    custom_direct_domains: list[str] = field(default_factory=list)
    custom_proxy_domains: list[str] = field(default_factory=list)
    clash_verge_dir: str = ""
    ag_watchdog_enabled: bool = True
    ag_eof_threshold: int = 4
    ag_eof_window_sec: int = 420
    ag_heal_cooldown_sec: int = 300
    ag_silent_heal: bool = True
    ag_log_path: str = field(default_factory=lambda: str(default_antigravity_log_path()))
    ag_cn_threshold: int = 2
    ag_cn_heal_enabled: bool = True
    allowed_nodes_file: str = field(default_factory=_default_allowed_nodes_file)
    strict_whitelist: bool = True
    managed_parent_groups: list[str] = field(default_factory=lambda: list(DEFAULT_MANAGED_PARENTS))


def load_allowed_nodes(path_str: str) -> list[str]:
    """Safely parse a JSON list of non-empty node names; return [] if missing or invalid."""
    if not path_str or not isinstance(path_str, str) or not path_str.strip():
        return []
    path = Path(path_str).expanduser()
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, str) and item.strip()]


def save_allowed_nodes(path_str: str, nodes: list[str]) -> Path:
    """Atomically save a deduplicated list of node names as JSON array."""
    if not path_str or not isinstance(path_str, str) or not path_str.strip():
        path_str = _default_allowed_nodes_file()
    path = Path(path_str).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in nodes:
        if not isinstance(item, str):
            continue
        name = item.strip()
        if name and name not in seen:
            seen.add(name)
            cleaned.append(name)
    payload = json.dumps(cleaned, ensure_ascii=False, indent=2) + "\n"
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
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return path


def load_config() -> AppConfig:
    path = get_config_path()
    defaults = AppConfig()
    if not path.exists():
        save_config(defaults)
        return defaults
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        data = asdict(defaults)
        for key in data:
            if key in raw and raw[key] is not None:
                data[key] = raw[key]
        return AppConfig(**data)
    except (OSError, ValueError, TypeError):
        return defaults


def save_config(cfg: AppConfig) -> AppConfig:
    path = get_config_path()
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
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return cfg
