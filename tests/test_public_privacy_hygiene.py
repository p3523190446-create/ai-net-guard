"""Permanent public-repository privacy & secret hygiene gate for AI NetGuard."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from ai_net_guard.config import AppConfig
from ai_net_guard.server import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
SELF_REL_PATH = "tests/test_public_privacy_hygiene.py"

# Build forbidden patterns via fragments so this test file itself stays readable and unambiguous.
FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("personal_latin_id", re.compile(r"pan" + r"yuanhao", re.IGNORECASE)),
    ("personal_cn_name", re.compile(r"潘元" + r"昊|元" + r"昊")),
    ("airport_brand_en", re.compile(r"tian" + r"ji", re.IGNORECASE)),
    ("airport_brand_cn", re.compile(r"天" + r"机")),
    ("airport_domain_alt", re.compile(r"divinations\." + r"top", re.IGNORECASE)),
    ("profile_uid_leak", re.compile(r"AiNeticf4" + r"go")),
    ("hardcoded_macos_home", re.compile(r"/Users/[A-Za-z0-9_.-]+/")),
    ("personal_context_dorm", re.compile(r"宿" + r"舍")),
    ("personal_context_drill", re.compile(r"军" + r"训")),
    ("personal_context_edu", re.compile(r"教务" + r"处")),
    ("personal_context_accel", re.compile(r"阿里" + r"加速")),
    ("personal_plan_quota", re.compile(r"500" + r"GB|2027-01-" + r"17")),
    ("real_feishu_open_id", re.compile(r"\bou_[0-9a-f]{16,}\b", re.IGNORECASE)),
    ("real_feishu_chat_id", re.compile(r"\boc_[0-9a-f]{16,}\b", re.IGNORECASE)),
    ("real_feishu_app_id", re.compile(r"\bcli_[0-9a-f]{12,}\b", re.IGNORECASE)),
    (
        "leaked_personal_isp_ips",
        re.compile(
            r"202\.192\.72\.36|119\.145\.71\.239|60\.71\.147\.142|126\.51\.123\.1"
            r"|45\.207\.158\.199|120\.230\.109\.114"
        ),
    ),
    ("hardcoded_personal_win_drive_path", re.compile(r"D:[/\\]AI-" + r"Projects", re.IGNORECASE)),
]


def _tracked_files() -> list[Path]:
    res = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    )
    rel_paths = [p for p in res.stdout.decode("utf-8", errors="replace").split("\0") if p]
    return [REPO_ROOT / rel for rel in rel_paths]


def test_no_tracked_audit_files() -> None:
    tracked = [p.relative_to(REPO_ROOT).as_posix() for p in _tracked_files()]
    audit_files = [rel for rel in tracked if rel.startswith("audits/") or "/audits/" in rel]
    assert audit_files == [], f"Local node audit files must never be tracked in public repo: {audit_files}"


def test_public_repo_zero_privacy_and_airport_leaks() -> None:
    violations: list[str] = []
    for path in _tracked_files():
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == SELF_REL_PATH or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pattern in FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{rel}:{lineno} [{label}] {line.strip()[:120]}")

    assert violations == [], "Public repo privacy violations detected:\n" + "\n".join(violations)


def test_api_status_and_feishu_status_redact_secrets(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AI_NET_GUARD_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("AI_NET_GUARD_STATE_DIR", str(tmp_path / "state"))

    secret_val = "super-secret-mihomo-token-999"
    cfg = AppConfig(
        mihomo_secret=secret_val,
        ag_log_path=str(tmp_path / "missing.log"),
    )
    app = create_app(config=cfg, start_monitor=False)
    app.state.monitor.feishu.config.allowed_open_ids = ["ou_1234567890abcdef123456"]
    app.state.monitor.feishu.last_sender_open_id = "ou_abcdef1234567890abcdef"

    with TestClient(app) as client:
        # Mocked snapshot via /api/config avoids network probes while exercising exact snapshot redaction
        resp = client.post("/api/config", json={"mihomo_secret": ""})
        assert resp.status_code == 200
        body = resp.json()
        assert body["config"]["mihomo_secret"] == ""
        assert body["config"]["has_mihomo_secret"] is True
        assert secret_val not in resp.text
        # Submitting empty secret MUST preserve the real stored secret in monitor.config
        assert app.state.monitor.config.mihomo_secret == secret_val

        fs_resp = client.get("/api/feishu/status")
        assert fs_resp.status_code == 200
        fs = fs_resp.json()
        assert fs["allowed_open_ids_masked"] == ["ou_123...3456"]
        assert fs["last_sender_open_id_masked"] == "ou_abc...cdef"
