"""Cross-platform headless Antigravity (`agy`) CLI bridge for mobile Feishu control."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

SEND_FILE_RE = re.compile(r"^\s*\[\[SEND_FILE:(.+?)\]\]\s*$", re.MULTILINE)
MD_FILE_LINK_RE = re.compile(r"\[([^\]]+)\]\(file://[^)]+\)")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_BATCH_DANGEROUS_CHARS = frozenset("&|^%<>\n\r!")

MAX_OUTBOUND_FILES = 3
DEFAULT_MAX_FILE_BYTES = 25 * 1024 * 1024
DEFAULT_FEISHU_CHUNK_CHARS = 3500
DEFAULT_FEISHU_MAX_CHUNKS = 4
_TRUNCATE_SUFFIX = "\n\n…（内容较长已截断，可继续追问细节或回复「发文件 路径」获取原文件）"

SENSITIVE_DIR_NAMES = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".azure",
        ".gcloud",
        ".kube",
        ".docker",
        ".gemini",
        "keychains",
        ".password-store",
        ".1password",
        "io.github.clash-verge-rev.clash-verge-rev",
    }
)
SENSITIVE_REL_DIR_PREFIXES: tuple[tuple[str, ...], ...] = (
    (".config", "ai-net-guard"),
    (".config", "gh"),
    (".config", "gcloud"),
    (".config", "op"),
    ("library", "keychains"),
    ("library", "cookies"),
)
SENSITIVE_FILE_NAMES = frozenset(
    {
        "feishu.json",
        "mcp_config.json",
        "credentials.json",
        "credentials",
        "secrets.json",
        "secret.json",
        "token.json",
        "tokens.json",
        "auth.json",
        "oauth_creds.json",
        "cookies.sqlite",
        "login data",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".zsh_history",
        ".bash_history",
        ".sh_history",
        ".python_history",
        "known_hosts",
        "authorized_keys",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "id_ed25519_sk",
        "id_ecdsa_sk",
    }
)
SENSITIVE_SUFFIXES = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".keystore",
        ".jks",
        ".keychain",
        ".keychain-db",
        ".env",
        ".ovpn",
        ".ppk",
    }
)


def default_machine_name() -> str:
    """Return a friendly default machine label for cross-device bots."""
    if sys.platform == "darwin":
        return "Mac"
    if sys.platform == "win32":
        return "Windows"
    return socket.gethostname() or "Host"


def resolve_agy_bin(configured_path: str = "") -> str | None:
    """Locate the Antigravity CLI (`agy`) binary across macOS, Linux, and Windows."""
    clean = (configured_path or "").strip()
    if clean:
        candidate = Path(clean).expanduser()
        if candidate.is_file():
            return str(candidate)

    for name in ("agy.exe", "agy", "agy.cmd") if sys.platform == "win32" else ("agy",):
        found = shutil.which(name)
        if found:
            return found

    home = Path.home()
    fallbacks: list[Path]
    if sys.platform == "win32":
        local_app = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
        app_data = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        fallbacks = [
            local_app / "agy" / "bin" / "agy.exe",
            home / ".local" / "bin" / "agy.exe",
            local_app / "Programs" / "antigravity" / "agy.exe",
            home / ".local" / "bin" / "agy.cmd",
            app_data / "npm" / "agy.cmd",
        ]
    else:
        fallbacks = [
            home / ".local" / "bin" / "agy",
            Path("/opt/homebrew/bin/agy"),
            Path("/usr/local/bin/agy"),
        ]

    for path in fallbacks:
        if path.is_file():
            return str(path)
    return None


def collect_search_dirs(extra_dirs: list[str] | None = None) -> tuple[Path, list[Path]]:
    """Determine primary working directory and extra readable directories for `agy`."""
    home = Path.home()
    workspace = home / "Workspace"
    cwd = workspace if workspace.is_dir() else home
    cwd_resolved = cwd.resolve()

    candidates: list[Path] = [
        home / "Desktop",
        home / "Documents",
        home / "Downloads",
    ]
    if sys.platform == "darwin":
        candidates.append(home / "Library" / "Logs")
    elif sys.platform == "win32":
        app_data = os.environ.get("APPDATA")
        if app_data:
            candidates.append(Path(app_data) / "Antigravity" / "logs")
    else:
        candidates.append(home / ".local" / "state")

    env_extra = os.environ.get("AI_NET_GUARD_SEARCH_DIRS", "")
    if env_extra:
        for raw_env in env_extra.split(os.pathsep):
            if raw_env and raw_env.strip():
                candidates.append(Path(raw_env.strip()).expanduser())

    for raw in extra_dirs or []:
        if raw and raw.strip():
            candidates.append(Path(raw.strip()).expanduser())

    add_dirs: list[Path] = []
    seen: set[Path] = {cwd_resolved}
    for cand in candidates:
        if not cand.is_dir():
            continue
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        add_dirs.append(resolved)
    return cwd_resolved, add_dirs


def _is_relative_to(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def _has_sensitive_subpath(parts_lower: tuple[str, ...]) -> str:
    """Check directory segments (excluding filename) against single-dir and multi-dir blocklists."""
    dir_parts = parts_lower[:-1]
    blocked_dir = set(dir_parts) & SENSITIVE_DIR_NAMES
    if blocked_dir:
        return min(blocked_dir)
    n = len(dir_parts)
    for seq in SENSITIVE_REL_DIR_PREFIXES:
        k = len(seq)
        if k > n:
            continue
        for idx in range(n - k + 1):
            if dir_parts[idx : idx + k] == seq:
                return "/".join(seq)
    return ""


def _is_sensitive_filename(path: Path) -> tuple[bool, str]:
    name_lower = path.name.lower()
    if (
        name_lower.startswith(".env")
        or name_lower.endswith(".env")
        or ".env." in name_lower
        or name_lower in SENSITIVE_FILE_NAMES
    ):
        return True, f"拒绝发送凭证/密钥类文件：{path.name}"
    for sfx in path.suffixes:
        sfx_low = sfx.lower()
        if sfx_low in SENSITIVE_SUFFIXES:
            return True, f"拒绝发送密钥/证书后缀文件：{sfx}"
    return False, ""


def _relative_parts_case_insensitive(path: Path, base: Path) -> tuple[str, ...] | None:
    """Return lowercased relative path parts even across case-insensitive mounts (e.g., APFS/NTFS)."""
    p_parts = tuple(p.lower() for p in path.parts)
    b_parts = tuple(p.lower() for p in base.parts)
    if len(p_parts) >= len(b_parts) and p_parts[: len(b_parts)] == b_parts:
        return p_parts[len(b_parts) :]
    return None


def _validate_windows_batch_safety(bin_path: str, args: list[str]) -> str:
    """Guard against cmd.exe metacharacter injection when invoking .cmd/.bat wrappers on Windows."""
    if sys.platform != "win32":
        return ""
    suffix = Path(bin_path).suffix.lower()
    if suffix not in (".cmd", ".bat"):
        return ""
    for arg in args:
        if any(ch in _WIN_BATCH_DANGEROUS_CHARS for ch in arg):
            return (
                "为防止 Windows 批处理 (.cmd/.bat) 命令注入风险，拒绝使用含特殊字符的参数调用批处理包装器；"
                "请在配置中将 agy_bin 指向原生 agy.exe。"
            )
    return ""


def _validate_raw_outbound_syntax(raw: str) -> str:
    if not raw:
        return "文件路径为空"
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        return "文件路径包含非法控制字符"
    if raw.lower().startswith("file://"):
        return "请提供本机文件路径，不要使用 file:// 链接"
    if raw.startswith(("\\\\", "//")):
        return "拒绝访问 UNC 网络共享路径"
    colon_tail = raw[2:] if _WIN_DRIVE_PREFIX_RE.match(raw) else raw
    if ":" in colon_tail:
        return "文件路径包含非法冒号或备用数据流标识"
    for seg in re.split(r"[\\/]", raw):
        if seg in ("", ".", ".."):
            continue
        if seg.endswith((".", " ")):
            return "文件路径包含非法末尾点号或空格"
    return ""


def validate_outbound_file(
    path_str: str,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[Path | None, str]:
    """Validate that a local file is safe and eligible to upload back to mobile Feishu."""
    raw = (path_str or "").strip().strip("`\"'“”‘’「」").strip()
    syntax_err = _validate_raw_outbound_syntax(raw)
    if syntax_err:
        return None, syntax_err

    try:
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = Path.home() / candidate
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        return None, f"文件不存在或无法访问：{raw}"

    try:
        st = resolved.stat()
    except OSError:
        return None, f"无法读取文件信息：{resolved.name}"

    if not stat.S_ISREG(st.st_mode):
        return None, f"目标不是普通文件：{resolved.name}"

    if st.st_nlink > 1:
        return None, f"拒绝发送硬链接文件（链接数 {st.st_nlink}）：{resolved.name}"

    home_resolved = Path.home().resolve()
    if not _is_relative_to(resolved, home_resolved):
        return None, "为保护系统安全，仅允许发送用户主目录内的文件"

    # Check real resolved path under $HOME (blocks symlink targets into sensitive dirs/files)
    rel_resolved = tuple(p.lower() for p in resolved.relative_to(home_resolved).parts)
    blocked_resolved = _has_sensitive_subpath(rel_resolved)
    if blocked_resolved:
        return None, f"拒绝发送敏感目录中的文件（{blocked_resolved}）"

    # Also check pre-symlink normalized path case-insensitively (handles APFS/NTFS case bypasses)
    try:
        norm_candidate = Path(os.path.normpath(str(candidate)))
        norm_home = Path(os.path.normpath(str(Path.home())))
        for base in (home_resolved, norm_home):
            rel_cand = _relative_parts_case_insensitive(norm_candidate, base)
            if rel_cand is not None:
                blocked_cand = _has_sensitive_subpath(rel_cand)
                if blocked_cand:
                    return None, f"拒绝发送敏感目录中的文件（{blocked_cand}）"
                break
    except (OSError, ValueError):
        pass

    is_sens, sens_err = _is_sensitive_filename(resolved)
    if is_sens:
        return None, sens_err
    is_sens_cand, sens_cand_err = _is_sensitive_filename(candidate)
    if is_sens_cand:
        return None, sens_cand_err

    size = st.st_size
    if size <= 0:
        return None, f"文件为空：{resolved.name}"
    if size > max_bytes:
        mb = size / (1024 * 1024)
        limit_mb = max_bytes / (1024 * 1024)
        return None, f"文件过大（{mb:.1f} MB），超过飞书回传上限 {limit_mb:.0f} MB"

    return resolved, ""


def open_validated_outbound_file(
    path_str: str,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[Path | None, BinaryIO | None, str]:
    """Validate and atomically open an outbound file with O_NOFOLLOW + fstat TOCTOU checks."""
    resolved, err = validate_outbound_file(path_str, max_bytes=max_bytes)
    if resolved is None:
        return None, None, err

    try:
        pre_st = resolved.stat()
    except OSError:
        return None, None, f"无法读取文件信息：{resolved.name}"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError as exc:
        return None, None, f"无法安全打开文件（可能为符号链接或权限不足）：{exc}"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            os.close(fd)
            return None, None, f"目标不是普通文件：{resolved.name}"
        if fst.st_nlink > 1:
            os.close(fd)
            return None, None, f"拒绝发送硬链接文件（链接数 {fst.st_nlink}）：{resolved.name}"
        if fst.st_ino != pre_st.st_ino or fst.st_dev != pre_st.st_dev:
            os.close(fd)
            return None, None, f"文件在校验期间发生变更，已拒绝发送：{resolved.name}"
        if fst.st_size <= 0:
            os.close(fd)
            return None, None, f"文件为空：{resolved.name}"
        if fst.st_size > max_bytes:
            mb = fst.st_size / (1024 * 1024)
            limit_mb = max_bytes / (1024 * 1024)
            os.close(fd)
            return None, None, f"文件过大（{mb:.1f} MB），超过飞书回传上限 {limit_mb:.0f} MB"
        fh = os.fdopen(fd, "rb")
        return resolved, fh, ""
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, None, f"读取文件句柄失败：{exc}"


def extract_send_files(
    text: str,
    max_files: int = MAX_OUTBOUND_FILES,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[str, list[Path], list[str]]:
    """Strip `[[SEND_FILE:...]]` directives and validate up to `max_files` paths."""
    accepted: list[Path] = []
    seen: set[Path] = set()
    warnings: list[str] = []

    for match in SEND_FILE_RE.finditer(text or ""):
        raw_path = match.group(1).strip()
        if len(accepted) >= max_files:
            warnings.append(f"超出单次发送上限（{max_files} 个），已跳过：{Path(raw_path).name}")
            continue
        valid_path, err = validate_outbound_file(raw_path, max_bytes=max_bytes)
        if valid_path is None:
            warnings.append(err)
            continue
        if valid_path not in seen:
            seen.add(valid_path)
            accepted.append(valid_path)

    cleaned = SEND_FILE_RE.sub("", text or "")
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, accepted, warnings


def format_mobile_reply(text: str, max_chars: int = DEFAULT_FEISHU_CHUNK_CHARS) -> str:
    """Clean markdown file links and trim overly long replies for mobile Feishu."""
    cleaned = MD_FILE_LINK_RE.sub(r"\1", text or "")
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").strip()
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    limit = max(1, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned
    budget = limit - len(_TRUNCATE_SUFFIX)
    if budget <= 0:
        return cleaned[:limit]
    head = cleaned[:budget]
    nl_pos = head.rfind("\n")
    if nl_pos >= int(budget * 0.8):
        head = head[:nl_pos]
    return head.rstrip() + _TRUNCATE_SUFFIX


def split_feishu_chunks(
    text: str,
    max_chars: int = DEFAULT_FEISHU_CHUNK_CHARS,
    max_chunks: int = DEFAULT_FEISHU_MAX_CHUNKS,
) -> list[str]:
    """Split long replies into bounded Feishu text chunks along paragraph/line boundaries."""
    cleaned = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    limit = max(1, int(max_chars))
    cap = max(1, int(max_chunks))
    if not cleaned:
        return [""]
    if len(cleaned) <= limit:
        return [cleaned]

    # When limit is too small to fit a "[i/N]\n" header cleanly, split raw fixed-width chunks
    prefix_reserve = len(f"[{cap}/{cap}]\n")
    if limit <= prefix_reserve + 2:
        raw_parts: list[str] = []
        pos = 0
        while pos < len(cleaned) and len(raw_parts) < cap:
            raw_parts.append(cleaned[pos : pos + limit])
            pos += limit
        return raw_parts

    body_limit = limit - prefix_reserve
    parts: list[str] = []
    remaining = cleaned
    truncated = False

    while remaining:
        if len(remaining) <= body_limit:
            parts.append(remaining)
            remaining = ""
            break
        if len(parts) + 1 >= cap:
            truncated = True
            last_budget = body_limit - len(_TRUNCATE_SUFFIX)
            if last_budget <= 0:
                parts.append(remaining[:body_limit].rstrip())
            else:
                slice_head = remaining[:last_budget]
                cut = slice_head.rfind("\n")
                if cut >= int(last_budget * 0.7):
                    slice_head = slice_head[:cut]
                parts.append(slice_head.rstrip() + _TRUNCATE_SUFFIX)
            remaining = ""
            break

        window = remaining[:body_limit]
        cut = window.rfind("\n\n")
        if cut < int(body_limit * 0.45):
            cut = window.rfind("\n")
        if cut < int(body_limit * 0.45):
            cut = window.rfind(" ")
        if cut < int(body_limit * 0.45):
            cut = body_limit
        chunk = remaining[:cut].rstrip()
        if not chunk:
            chunk = remaining[:body_limit]
            cut = body_limit
        parts.append(chunk)
        remaining = remaining[cut:].lstrip(" \t\n")

    if len(parts) == 1 and not truncated:
        return parts

    total = len(parts)
    if total == 1:
        return [parts[0][:limit]]
    return [f"[{idx}/{total}]\n{chunk}"[:limit] for idx, chunk in enumerate(parts, start=1)]


def parse_agy_json_output(raw: str) -> dict[str, Any]:
    """Parse JSON result from `agy --output-format json`, tolerating stray log lines and ANSI."""
    content = _ANSI_ESCAPE_RE.sub("", raw or "").strip()
    if not content:
        return {}
    try:
        parsed = json.loads(content)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        pass

    for line in reversed(content.splitlines()):
        stripped = line.strip()
        if not (stripped.startswith("{") and stripped.endswith("}")):
            continue
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            continue
    return {}


def _build_wrapped_prompt(prompt: str, mode: str, machine_name: str) -> str:
    label = machine_name or default_machine_name()
    if mode == "exec":
        policy = (
            "权限：当前已通过机主白名单授权执行模式，可调用本机 CLI（如 `agy`、运维脚本、系统工具等）、"
            "修改文件或运行命令，完成后简明说明做了什么及验证结果。"
        )
    elif mode == "cli_fresh":
        policy = (
            "权限：已通过机主白名单授权：当前在全新独立 CLI 对话中运行，可调用本机只读/诊断类命令行工具"
            "（查看系统与应用日志、进程端口、本地服务状态、网络诊断、查询 `agy` 会话等）进行深入分析；"
            "严禁修改、删除或覆盖用户代码/文件，严禁执行破坏性命令。"
        )
    else:
        policy = (
            "权限：当前为只读查找与分析模式，仅可查看文件、搜索目录、分析日志与检查状态，"
            "严禁创建、修改、移动或删除任何文件。"
            "若机主需求超出只读范围（如须调用受限 CLI 做深度诊断，或须执行写操作/建提醒），"
            "先回答能查到的部分，末尾简洁提示：可用 `cli: 问题` 调用本机 CLI 开新对话分析，或用 `执行: 任务` 授权执行。"
        )
    return (
        f"你正在本机「{label}」上通过手机飞书协助机主。\n"
        f"{policy}\n"
        "输出要求：请用简洁、手机小屏易读的中文短句或要点直接回复结论，不要输出长篇废话；"
        "不要读取或输出任何密钥、Token 或凭证内容。"
        "如果机主明确要求把某个本地文件发到手机，可在回复末尾另起一行输出 `[[SEND_FILE:/绝对路径]]`"
        "（最多 3 个，单文件不超过 25MB，禁止敏感文件）。\n\n"
        f"机主指令：{prompt.strip()}"
    )


def _build_subprocess_env(bin_path: str) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"

    extra_paths: list[str] = [str(Path(bin_path).parent)]
    if sys.platform != "win32":
        extra_paths.extend(
            [
                str(Path.home() / ".local" / "bin"),
                "/opt/homebrew/bin",
                "/usr/local/bin",
            ]
        )
    current = env.get("PATH", "")
    parts = [p for p in current.split(os.pathsep) if p]
    for item in reversed(extra_paths):
        if item and item not in parts:
            parts.insert(0, item)
    env["PATH"] = os.pathsep.join(parts)
    return env


def _resolve_isolated_pgid(proc: Any) -> int | None:
    """Return process group ID on POSIX only if child leads its own isolated process group."""
    if sys.platform == "win32":
        return None
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int) or pid <= 0:
        return None
    try:
        my_pgid = os.getpgrp()
        proc_pgid = os.getpgid(pid)
    except OSError:
        return None
    if proc_pgid == pid and proc_pgid != my_pgid:
        return proc_pgid
    return None


def _resolve_target_pgid(proc: Any, pgid: int | None = None) -> int | None:
    """Resolve safe target PGID on POSIX, honoring pre-recorded PGID even after leader exits."""
    if sys.platform == "win32":
        return None
    try:
        my_pgid = os.getpgrp()
    except OSError:
        return None
    if isinstance(pgid, int) and pgid > 0 and pgid != my_pgid:
        return pgid
    return _resolve_isolated_pgid(proc)


def _pid_is_alive(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _pgid_has_members(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _windows_taskkill_tree(pid: int | None) -> None:
    """Force-terminate a Windows process tree via `taskkill /F /T /PID`."""
    if os.name != "nt" or not isinstance(pid, int) or pid <= 0:
        return
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        pass


def terminate_process_group_sync(
    proc: Any,
    grace_sec: float = 2.0,
    pgid: int | None = None,
) -> None:
    """Gracefully terminate a sync or asyncio subprocess and its process group (SIGTERM -> SIGKILL)."""
    if proc is None and pgid is None:
        return
    clean_grace = max(0.05, float(grace_sec))
    target_pgid = _resolve_target_pgid(proc, pgid=pgid)
    pid = getattr(proc, "pid", None) if proc is not None else None
    is_async_proc = proc is not None and inspect.iscoroutinefunction(getattr(proc, "wait", None))

    if proc is not None and getattr(proc, "returncode", None) is None:
        if target_pgid is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except OSError:
                pass
        else:
            try:
                proc.terminate()
            except OSError:
                pass

        if is_async_proc:
            # Never call asyncio.subprocess.Process.wait(timeout=...) synchronously
            deadline = time.monotonic() + clean_grace
            while time.monotonic() < deadline:
                if getattr(proc, "returncode", None) is not None:
                    break
                if target_pgid is not None:
                    if not _pgid_has_members(target_pgid):
                        break
                elif sys.platform != "win32" and not _pid_is_alive(pid):
                    break
                time.sleep(0.02)

            still_alive = getattr(proc, "returncode", None) is None and (
                (target_pgid is not None and _pgid_has_members(target_pgid))
                or (sys.platform != "win32" and target_pgid is None and _pid_is_alive(pid))
                or (sys.platform == "win32")
            )
            if still_alive:
                if target_pgid is not None:
                    try:
                        os.killpg(target_pgid, signal.SIGKILL)
                    except OSError:
                        pass
                else:
                    if os.name == "nt":
                        _windows_taskkill_tree(pid)
                    try:
                        proc.kill()
                    except OSError:
                        pass
        else:
            try:
                proc.wait(timeout=clean_grace)
            except subprocess.TimeoutExpired:
                if target_pgid is not None:
                    try:
                        os.killpg(target_pgid, signal.SIGKILL)
                    except OSError:
                        pass
                else:
                    if os.name == "nt":
                        _windows_taskkill_tree(pid)
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=5.0)
                except (subprocess.TimeoutExpired, OSError):
                    pass
            except OSError:
                pass

    if target_pgid is not None and _pgid_has_members(target_pgid):
        if proc is None or getattr(proc, "returncode", None) is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + min(0.3, clean_grace)
        while time.monotonic() < deadline and _pgid_has_members(target_pgid):
            time.sleep(0.02)
        if _pgid_has_members(target_pgid):
            try:
                os.killpg(target_pgid, signal.SIGKILL)
            except OSError:
                pass


async def terminate_process_group_async(
    proc: Any,
    grace_sec: float = 2.0,
    pgid: int | None = None,
) -> None:
    """Gracefully terminate an asyncio subprocess and its entire process group (SIGTERM -> SIGKILL)."""
    if proc is None and pgid is None:
        return
    clean_grace = max(0.05, float(grace_sec))
    target_pgid = _resolve_target_pgid(proc, pgid=pgid)
    pid = getattr(proc, "pid", None) if proc is not None else None

    if proc is not None and getattr(proc, "returncode", None) is None:
        if target_pgid is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except OSError:
                pass
        else:
            try:
                proc.terminate()
            except OSError:
                pass

        try:
            await asyncio.wait_for(proc.wait(), timeout=clean_grace)
        except (TimeoutError, asyncio.CancelledError):
            if target_pgid is not None:
                try:
                    os.killpg(target_pgid, signal.SIGKILL)
                except OSError:
                    pass
            else:
                if os.name == "nt":
                    await asyncio.to_thread(_windows_taskkill_tree, pid)
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except (TimeoutError, OSError, asyncio.CancelledError):
                pass
        except OSError:
            pass

    if target_pgid is not None and _pgid_has_members(target_pgid):
        if proc is None or getattr(proc, "returncode", None) is not None:
            try:
                os.killpg(target_pgid, signal.SIGTERM)
            except OSError:
                pass
        deadline = time.monotonic() + min(0.3, clean_grace)
        while time.monotonic() < deadline and _pgid_has_members(target_pgid):
            await asyncio.sleep(0.02)
        if _pgid_has_members(target_pgid):
            try:
                os.killpg(target_pgid, signal.SIGKILL)
            except OSError:
                pass


@dataclass
class AgyRunResult:
    ok: bool
    reply: str
    conversation_id: str = ""
    duration_sec: float = 0.0
    session_duration_sec: float = 0.0
    status: str = ""
    error: str = ""
    files_to_send: list[Path] = field(default_factory=list)
    file_warnings: list[str] = field(default_factory=list)


async def run_agy_task(
    prompt: str,
    mode: str = "readonly",
    model: str = "gemini-4-hydrogen-medium",
    timeout_sec: int = 180,
    conversation_id: str = "",
    machine_name: str = "",
    agy_bin: str = "",
    extra_dirs: list[str] | None = None,
    process_holder: dict[str, Any] | None = None,
    termination_grace_sec: float = 2.0,
    hard_timeout_buffer_sec: float = 20.0,
    max_reply_chars: int = 9600,
    allow_exec_mode: bool = True,
) -> AgyRunResult:
    """Execute a headless `agy` CLI prompt asynchronously and parse structured output."""
    t0 = time.monotonic()
    if process_holder is not None and process_holder.get("cancelled"):
        return AgyRunResult(
            ok=False,
            reply="任务已取消。",
            duration_sec=0.0,
            status="cancelled",
            error="cancelled",
        )

    bin_path = resolve_agy_bin(agy_bin)
    if not bin_path:
        return AgyRunResult(
            ok=False,
            reply="未找到本机 Antigravity CLI（agy），请先确认已安装并在 PATH 或 ~/.local/bin 中可用。",
            status="missing_bin",
            error="agy binary not found",
        )

    cwd, add_dirs = collect_search_dirs(extra_dirs=extra_dirs)
    if mode in ("exec", "cli_fresh"):
        clean_mode = mode
    else:
        clean_mode = "readonly"
    clean_timeout = max(1, min(600, int(timeout_sec or 180)))
    wrapped = _build_wrapped_prompt(prompt=prompt, mode=clean_mode, machine_name=machine_name)

    cmd: list[str] = [
        bin_path,
        "--disable-slash-commands",
        "--output-format",
        "json",
        "--model",
        model,
        "--print-timeout",
        f"{clean_timeout}s",
    ]
    if clean_mode in ("exec", "cli_fresh") and allow_exec_mode:
        cmd.extend(["--mode", "auto"])
    else:
        cmd.append("--sandbox")

    for d in add_dirs:
        cmd.extend(["--add-dir", str(d)])

    if conversation_id and clean_mode != "cli_fresh":
        cmd.extend(["-r", conversation_id])

    cmd.extend(["-p", wrapped])

    batch_err = _validate_windows_batch_safety(bin_path, cmd[1:])
    if batch_err:
        return AgyRunResult(
            ok=False,
            reply=batch_err,
            duration_sec=round(time.monotonic() - t0, 2),
            status="unsafe_cmd_wrapper",
            error=batch_err,
        )

    env = _build_subprocess_env(bin_path)
    spawn_kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.PIPE,
    }
    if sys.platform == "win32":
        spawn_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    else:
        spawn_kwargs["start_new_session"] = True

    proc: asyncio.subprocess.Process | None = None
    recorded_pgid: int | None = None
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, **spawn_kwargs)
        recorded_pgid = _resolve_isolated_pgid(proc)
        if process_holder is not None:
            process_holder["proc"] = proc
            process_holder["pgid"] = recorded_pgid
            if process_holder.get("cancelled"):
                await terminate_process_group_async(
                    proc, grace_sec=termination_grace_sec, pgid=recorded_pgid
                )
                return AgyRunResult(
                    ok=False,
                    reply="任务已取消。",
                    duration_sec=round(time.monotonic() - t0, 2),
                    status="cancelled",
                    error="cancelled",
                )

        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=float(clean_timeout) + max(0.0, float(hard_timeout_buffer_sec)),
        )
    except asyncio.CancelledError:
        if proc is not None or recorded_pgid is not None:
            await terminate_process_group_async(
                proc, grace_sec=termination_grace_sec, pgid=recorded_pgid
            )
        return AgyRunResult(
            ok=False,
            reply="任务已取消。",
            duration_sec=round(time.monotonic() - t0, 2),
            status="cancelled",
            error="cancelled",
        )
    except TimeoutError:
        if proc is not None or recorded_pgid is not None:
            await terminate_process_group_async(
                proc, grace_sec=termination_grace_sec, pgid=recorded_pgid
            )
        return AgyRunResult(
            ok=False,
            reply=f"Antigravity 执行超时（超过 {clean_timeout} 秒），已自动终止。可缩小查询范围重试。",
            duration_sec=round(time.monotonic() - t0, 2),
            status="timeout",
            error=f"timeout after {clean_timeout}s",
        )
    except OSError as exc:
        return AgyRunResult(
            ok=False,
            reply=f"启动 Antigravity CLI 失败：{exc}",
            duration_sec=round(time.monotonic() - t0, 2),
            status="spawn_error",
            error=str(exc),
        )
    finally:
        if process_holder is not None and process_holder.get("proc") is proc:
            process_holder["proc"] = None
            process_holder["pgid"] = None

    if process_holder is not None and process_holder.get("cancelled"):
        return AgyRunResult(
            ok=False,
            reply="任务已取消。",
            duration_sec=round(time.monotonic() - t0, 2),
            status="cancelled",
            error="cancelled",
        )

    stdout_txt = (stdout_b or b"").decode("utf-8", errors="replace").strip()
    stderr_txt = (stderr_b or b"").decode("utf-8", errors="replace").strip()
    elapsed = round(time.monotonic() - t0, 2)

    parsed = parse_agy_json_output(stdout_txt)
    conv_id = str(parsed.get("conversation_id") or "")
    status = str(parsed.get("status") or "")
    response_raw = str(parsed.get("response") or "")
    # Always report actual wall-clock duration for this turn; agy `-r` returns
    # cumulative conversation age in `duration_seconds` (potentially tens of hours).
    try:
        raw_session_dur = parsed.get("duration_seconds")
        session_dur = round(float(raw_session_dur), 2) if raw_session_dur is not None else 0.0
    except (TypeError, ValueError):
        session_dur = 0.0
    dur = round(elapsed, 2)

    if proc.returncode != 0:
        detail = _ANSI_ESCAPE_RE.sub("", response_raw or stderr_txt or stdout_txt)[-350:].strip()
        return AgyRunResult(
            ok=False,
            reply=f"Antigravity 执行出错（退出码 {proc.returncode}）：\n{detail or '无详细输出'}",
            conversation_id=conv_id,
            duration_sec=dur,
            session_duration_sec=session_dur,
            status=status or "error",
            error=detail,
        )

    if not response_raw:
        response_raw = stdout_txt or "（执行完成，但未返回文本内容）"

    cleaned_raw, files_to_send, file_warnings = extract_send_files(response_raw)
    mobile_text = format_mobile_reply(cleaned_raw, max_chars=max_reply_chars)
    if file_warnings:
        warn_block = "\n".join(f"⚠️ 附件未发送：{w}" for w in file_warnings)
        mobile_text = f"{mobile_text}\n\n{warn_block}".strip()

    return AgyRunResult(
        ok=True,
        reply=mobile_text,
        conversation_id=conv_id,
        duration_sec=dur,
        session_duration_sec=session_dur,
        status=status or "SUCCESS",
        files_to_send=files_to_send,
        file_warnings=file_warnings,
    )
