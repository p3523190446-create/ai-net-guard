"""Dual-mode domestic & proxy network speedtest engine (lite ~3MB + macOS native networkQuality)."""

from __future__ import annotations

import json
import locale
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import get_speedtest_history_path
from .diagnostics import (
    collect_local_network_info,
    collect_local_proxy_state,
    parse_ping_output,
)

MAX_HISTORY_ON_DISK = 20
MAX_HISTORY_IN_API = 12
VALID_MODES = {"lite", "native"}
NETWORK_QUALITY_BIN = "/usr/bin/networkQuality"


def _now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _curl_bin() -> str:
    if sys.platform == "win32":
        return shutil.which("curl.exe") or "curl.exe"
    return "/usr/bin/curl"


def _ping_cmd(count: int, target: str, timeout_sec: int) -> list[str]:
    if sys.platform == "win32":
        return ["ping", "-n", str(count), "-w", "1000", target]
    return ["/sbin/ping", "-c", str(count), "-i", "0.25", "-t", str(timeout_sec), target]


def _decode_bytes(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "cp936", "gbk", locale.getpreferredencoding(False)):
        if not enc:
            continue
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _run_cmd(
    cmd: list[str],
    timeout: float = 10.0,
    input_bytes: bytes | None = None,
) -> tuple[int, str, str]:
    try:
        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            cmd,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
            **kwargs,
        )
        out = _decode_bytes(proc.stdout or b"")
        err = _decode_bytes(proc.stderr or b"")
        return proc.returncode, out, err
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)


def parse_network_quality_json(raw_output: str) -> dict[str, Any]:
    """Parse `/usr/bin/networkQuality -c` JSON output into normalized Mbps/KBps/RPM fields."""
    text = (raw_output or "").strip()
    if not text:
        return {"ok": False, "error": "networkQuality 未返回数据"}
    try:
        data = json.loads(text)
    except ValueError as exc:
        return {"ok": False, "error": f"networkQuality 输出解析失败: {exc}"}
    if not isinstance(data, dict):
        return {"ok": False, "error": "networkQuality 输出格式异常"}

    err_code = data.get("error_code")
    if err_code is not None and err_code != 0:
        err_dom = data.get("error_domain") or "NetworkQualityError"
        return {"ok": False, "error": f"networkQuality 执行出错 ({err_dom}: {err_code})"}

    def _to_mbps_kbps(bps: Any) -> tuple[float | None, float | None]:
        if not isinstance(bps, (int, float)) or bps <= 0:
            return None, None
        mbps = round(float(bps) / 1_000_000.0, 2)
        kbps = round((float(bps) / 8.0) / 1024.0, 1)
        return mbps, kbps

    dl_mbps, dl_kbps = _to_mbps_kbps(data.get("dl_throughput"))
    ul_mbps, ul_kbps = _to_mbps_kbps(data.get("ul_throughput"))

    dl_bytes = float(data.get("dl_bytes_transferred") or 0)
    ul_bytes = float(data.get("ul_bytes_transferred") or 0)
    used_mb = round((dl_bytes + ul_bytes) / (1024.0 * 1024.0), 2)

    rpm_raw = data.get("responsiveness")
    dl_rpm_raw = data.get("dl_responsiveness")
    ul_rpm_raw = data.get("ul_responsiveness")
    rpm = round(float(rpm_raw)) if isinstance(rpm_raw, (int, float)) and rpm_raw > 0 else None
    dl_rpm = round(float(dl_rpm_raw)) if isinstance(dl_rpm_raw, (int, float)) and dl_rpm_raw > 0 else None
    ul_rpm = round(float(ul_rpm_raw)) if isinstance(ul_rpm_raw, (int, float)) and ul_rpm_raw > 0 else None
    if rpm is None and (dl_rpm is not None or ul_rpm is not None):
        vals = [v for v in (dl_rpm, ul_rpm) if v is not None]
        rpm = round(sum(vals) / len(vals))

    base_rtt = data.get("base_rtt")
    base_rtt_ms = round(float(base_rtt), 1) if isinstance(base_rtt, (int, float)) and base_rtt > 0 else None

    if dl_mbps is None and ul_mbps is None:
        return {"ok": False, "error": "networkQuality 未测得有效带宽"}

    return {
        "ok": True,
        "dl_mbps": dl_mbps,
        "dl_kbps": dl_kbps,
        "ul_mbps": ul_mbps,
        "ul_kbps": ul_kbps,
        "used_mb": used_mb,
        "rpm": rpm,
        "dl_rpm": dl_rpm,
        "ul_rpm": ul_rpm,
        "base_rtt_ms": base_rtt_ms,
        "interface_name": str(data.get("interface_name") or ""),
    }


def compute_speedtest_verdict(
    *,
    mode: str,
    direct_dl_mbps: float | None = None,
    proxy_dl_mbps: float | None = None,
    proxy_ok: bool = False,
    proxy_configured: bool = False,
    tower_avg_ms: float | None = None,
    tower_loss_pct: float | None = None,
    native_dl_mbps: float | None = None,
    rpm: int | None = None,
    proxy_active_during_native: bool = False,
) -> tuple[str, str, str]:
    """Compute `(verdict_level, verdict_text, verdict_tip)` for lite or native speedtest results."""
    if mode == "native":
        if native_dl_mbps is None or native_dl_mbps < 2.0 or (tower_loss_pct is not None and tower_loss_pct >= 5.0):
            return (
                "danger",
                "基础网络带宽偏低或丢包明显",
                "当前网络下行偏弱或存在丢包，建议切换 Wi-Fi 频段 / 改善信号位置",
            )
        path_note = "（注意：本次原生测速期间系统代理开启，结果含代理链路）" if proxy_active_during_native else "（直连测得本机真实满速带宽）"
        if native_dl_mbps < 20.0 or (rpm is not None and 0 < rpm < 200):
            return (
                "warn",
                f"原生满速可用 · {native_dl_mbps:.1f} Mbps",
                f"带宽与响应度中等{path_note}，日常编码流畅，大文件拉取可能偏慢",
            )
        return (
            "ok",
            f"原生满速优秀 · {native_dl_mbps:.1f} Mbps",
            f"高带宽高响应度{path_note}，可流畅支撑多 Agent 并行与大仓库拉取",
        )

    # Lite mode verdict
    if (
        (tower_loss_pct is None and direct_dl_mbps is None)
        or (tower_loss_pct is not None and tower_loss_pct >= 5.0)
        or (direct_dl_mbps is not None and direct_dl_mbps < 0.8)
    ):
        return (
            "danger",
            "基础网络拥堵或丢包明显",
            "优先排查 Wi-Fi / 校园网 / 手机热点信号，或切换 4G/5G 位置",
        )

    if (
        direct_dl_mbps is not None
        and direct_dl_mbps >= 6.0
        and proxy_configured
        and (not proxy_ok or (proxy_dl_mbps is not None and proxy_dl_mbps < 1.5))
    ):
        return (
            "warn",
            "国内直连流畅，但代理链路偏慢/异常",
            "基础网络正常，瓶颈在当前代理节点，建议点「一键切最优 AI 节点」",
        )

    if (direct_dl_mbps is not None and direct_dl_mbps < 6.0) or (tower_avg_ms is not None and tower_avg_ms >= 120.0):
        return (
            "warn",
            "轻度可用 · 适合文字 AI 与日常浏览",
            "国内带宽偏紧或基站延迟偏高；建议切换信号更好的网络或频段",
        )

    return (
        "ok",
        "国内直连与代理链路均流畅",
        "基础带宽、基站延迟与代理表现良好，可放心跑长会话 AI 与下载任务",
    )


class SpeedtestManager:
    """Thread-safe manager for manual lite and native macOS speedtests with persistent history."""

    def __init__(self, history_path: Path | None = None) -> None:
        self._history_path = history_path or get_speedtest_history_path()
        self._lock = threading.RLock()
        self._running = False
        self._mode = "lite"
        self._tag = "自动"
        self._stage = ""
        self._progress = 0
        self._error: str | None = None
        self._history: list[dict[str, Any]] = self._load_history()

    def _load_history(self) -> list[dict[str, Any]]:
        if not self._history_path.exists():
            return []
        try:
            raw = json.loads(self._history_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(raw, list):
            return []
        records: list[dict[str, Any]] = []
        for item in raw:
            if isinstance(item, dict):
                rec = dict(item)
                rec.setdefault("mode", "lite")
                records.append(rec)
        return records[:MAX_HISTORY_ON_DISK]

    def _save_history_unlocked(self) -> None:
        self._history_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._history[:MAX_HISTORY_ON_DISK], ensure_ascii=False, indent=2) + "\n"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._history_path.parent,
                prefix=f".{self._history_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._history_path)
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "mode": self._mode,
                "tag": self._tag,
                "stage": self._stage,
                "progress_pct": self._progress,
                "error": self._error,
                "native_available": Path(NETWORK_QUALITY_BIN).is_file(),
                "latest": self._history[0] if self._history else None,
                "history": list(self._history[:MAX_HISTORY_IN_API]),
            }

    def clear_history(self) -> None:
        with self._lock:
            self._history = []
            self._error = None
            self._save_history_unlocked()

    def start(
        self,
        mode: str = "lite",
        tag: str = "自动",
        proxy_url: str | None = None,
        on_complete: Callable[[dict[str, Any]], None] | None = None,
    ) -> tuple[bool, str]:
        clean_mode = (mode or "lite").strip().lower()
        if clean_mode not in VALID_MODES:
            return False, f"不支持的测速模式: {mode}（仅支持 lite / native）"
        if clean_mode == "native" and not Path(NETWORK_QUALITY_BIN).is_file():
            return False, "当前系统未找到 macOS 原生 networkQuality 命令（native 模式仅支持 macOS）"

        clean_tag = str(tag or "自动").strip()[:16] or "自动"
        with self._lock:
            if self._running:
                return False, "测速正在进行中，请稍候"
            self._running = True
            self._mode = clean_mode
            self._tag = clean_tag
            self._error = None
            self._stage = "准备启动原生满速测速..." if clean_mode == "native" else "准备开始轻量测速..."
            self._progress = 5

        target = self._run_native_worker if clean_mode == "native" else self._run_lite_worker
        threading.Thread(
            target=target,
            args=(clean_tag, proxy_url, on_complete),
            name="ai-net-speedtest",
            daemon=True,
        ).start()
        return True, "ok"

    def _resolve_active_proxy(self, explicit_proxy_url: str | None) -> str | None:
        if explicit_proxy_url:
            return explicit_proxy_url
        state = collect_local_proxy_state("auto")
        if state.effective_proxy_url and state.port_listening:
            return state.effective_proxy_url
        return None

    @staticmethod
    def _query_domestic_carrier() -> tuple[str | None, str]:
        exit_ip: str | None = None
        carrier = "未识别"

        curl = _curl_bin()
        rc, out, _ = _run_cmd(
            [curl, "--noproxy", "*", "-s", "--max-time", "5", "https://myip.ipip.net/json"],
            timeout=6.0,
        )
        if rc == 0 and out.strip():
            try:
                payload = json.loads(out)
                data = payload.get("data") or {}
                ip_val = str(data.get("ip") or "").strip()
                loc = data.get("location") or []
                if ip_val:
                    exit_ip = ip_val
                loc_str = " ".join(str(x).strip() for x in loc if str(x).strip())
                if loc_str:
                    carrier = loc_str
                if exit_ip:
                    return exit_ip, carrier
            except ValueError:
                pass

        rc, out, _ = _run_cmd(
            [curl, "--noproxy", "*", "-s", "--max-time", "5", "https://myip.ipip.net"],
            timeout=6.0,
        )
        if rc == 0 and out.strip():
            m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", out)
            if m_ip:
                exit_ip = m_ip.group(1)
            m_loc = re.search(r"来自于[：:]\s*(.+)", out)
            if m_loc:
                carrier = re.sub(r"\s+", " ", m_loc.group(1)).strip()
            if exit_ip:
                return exit_ip, carrier

        rc, out, _ = _run_cmd(
            [curl, "--noproxy", "*", "-s", "--max-time", "5", "-A", "curl/8.0", "http://cip.cc"],
            timeout=6.0,
        )
        if rc == 0 and out.strip():
            m_ip = re.search(r"IP\s*:\s*(\S+)", out)
            m_addr = re.search(r"地址\s*:\s*(.+)", out)
            m_isp = re.search(r"运营商\s*:\s*(.+)", out)
            if m_ip:
                exit_ip = m_ip.group(1).strip()
            parts = [m_addr.group(1).strip() if m_addr else "", m_isp.group(1).strip() if m_isp else ""]
            loc_str = " ".join(p for p in parts if p)
            if loc_str:
                carrier = re.sub(r"\s+", " ", loc_str).strip()

        return exit_ip, carrier

    @staticmethod
    def _ping_gateway_and_tower(gateway_ip: str) -> tuple[float | None, float | None, float | None, float | None, float | None]:
        is_win = sys.platform == "win32"
        timeout_6 = 9.0 if is_win else 7.0
        timeout_10 = 15.0 if is_win else 11.0
        gateway_ms = None
        gateway_loss = None
        if gateway_ip:
            _, out_gw, _ = _run_cmd(_ping_cmd(6, gateway_ip, 6), timeout=timeout_6)
            _, gw_avg, _, _, gw_loss = parse_ping_output(out_gw)
            gateway_ms = gw_avg
            gateway_loss = gw_loss

        _, out_tw, _ = _run_cmd(_ping_cmd(10, "223.5.5.5", 8), timeout=timeout_10)
        _, tw_avg, _, tw_jit, tw_loss = parse_ping_output(out_tw)
        if tw_avg is None:
            _, out_tw2, _ = _run_cmd(_ping_cmd(6, "119.29.29.29", 6), timeout=timeout_6)
            _, tw_avg, _, tw_jit, tw_loss = parse_ping_output(out_tw2)
        return gateway_ms, gateway_loss, tw_avg, tw_jit, tw_loss

    def _finish_with_entry(self, entry: dict[str, Any], on_complete: Callable[[dict[str, Any]], None] | None) -> None:
        with self._lock:
            self._history.insert(0, entry)
            self._history = self._history[:MAX_HISTORY_ON_DISK]
            self._save_history_unlocked()
            self._error = None
        if on_complete is not None:
            try:
                on_complete(entry)
            except (OSError, RuntimeError, ValueError, TypeError) as exc:
                self._error = f"测速回调异常: {exc}"

    def _finish_with_error(self, msg: str, on_complete: Callable[[dict[str, Any]], None] | None) -> None:
        with self._lock:
            self._error = msg
        if on_complete is not None:
            try:
                on_complete({"ok": False, "error": msg, "mode": self._mode, "tag": self._tag})
            except (OSError, RuntimeError, ValueError, TypeError):
                return

    def _run_lite_worker(
        self,
        tag: str,
        explicit_proxy_url: str | None,
        on_complete: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        total_bytes = 0
        direct_dl_kbps: float | None = None
        direct_dl_mbps: float | None = None
        direct_ttfb_ms: int | None = None
        direct_source = ""
        proxy_dl_kbps: float | None = None
        proxy_dl_mbps: float | None = None
        google_ttfb_ms: int | None = None
        proxy_ok = False
        upload_kbps: float | None = None
        upload_mbps: float | None = None
        upload_via = ""

        try:
            with self._lock:
                self._stage = "1/5 识别运营商与国内出口 IP..."
                self._progress = 15
            local_net = collect_local_network_info()
            exit_ip, carrier = self._query_domestic_carrier()

            with self._lock:
                self._stage = "2/5 检测网关跳数与国内基站延迟..."
                self._progress = 35
            gateway_ms, gateway_loss, tower_avg_ms, tower_jitter_ms, tower_loss_pct = self._ping_gateway_and_tower(
                local_net.gateway_ip
            )

            with self._lock:
                self._stage = "3/5 测国内直连下载 (≤2MB)..."
                self._progress = 55
            direct_targets = [
                ("阿里云镜像", "https://mirrors.aliyun.com/ubuntu/ls-lR.gz", ["-r", "0-2097151"]),
                ("清华镜像", "https://mirrors.tuna.tsinghua.edu.cn/ubuntu/ls-lR.gz", ["-r", "0-2097151"]),
                ("Cloudflare", "https://speed.cloudflare.com/__down?bytes=1500000", []),
            ]
            curl = _curl_bin()
            null_sink = os.devnull
            for src_name, url, extra_args in direct_targets:
                cmd = [
                    curl,
                    "--noproxy",
                    "*",
                    "-o",
                    null_sink,
                    "-s",
                    "--max-time",
                    "8",
                    *extra_args,
                    "-w",
                    "%{http_code} %{time_starttransfer} %{size_download} %{speed_download}",
                    url,
                ]
                _, out_dl, _ = _run_cmd(cmd, timeout=9.5)
                parts = out_dl.strip().split()
                if len(parts) == 4:
                    try:
                        code = int(parts[0])
                        ttfb_s = float(parts[1])
                        sz = int(float(parts[2]))
                        spd_bps = float(parts[3])
                        total_bytes += max(0, sz)
                        if code in (200, 206) and sz > 0 and spd_bps > 0:
                            direct_ttfb_ms = round(ttfb_s * 1000.0)
                            direct_dl_kbps = round(spd_bps / 1024.0, 1)
                            direct_dl_mbps = round((spd_bps * 8.0) / 1_000_000.0, 2)
                            direct_source = src_name
                            break
                    except ValueError:
                        continue

            with self._lock:
                self._stage = "4/5 测代理下载 (≤1MB) 与 Google 首包..."
                self._progress = 78
            proxy_url = self._resolve_active_proxy(explicit_proxy_url)
            if proxy_url:
                _, out_px, _ = _run_cmd(
                    [
                        curl,
                        "-x",
                        proxy_url,
                        "-o",
                        null_sink,
                        "-s",
                        "--max-time",
                        "10",
                        "-w",
                        "%{http_code} %{time_starttransfer} %{size_download} %{speed_download}",
                        "https://speed.cloudflare.com/__down?bytes=1000000",
                    ],
                    timeout=11.0,
                )
                px = out_px.strip().split()
                if len(px) == 4:
                    try:
                        code = int(px[0])
                        sz = int(float(px[2]))
                        spd_bps = float(px[3])
                        total_bytes += max(0, sz)
                        if code == 200 and sz > 0 and spd_bps > 0:
                            proxy_dl_kbps = round(spd_bps / 1024.0, 1)
                            proxy_dl_mbps = round((spd_bps * 8.0) / 1_000_000.0, 2)
                    except ValueError:
                        pass

                _, out_gg, _ = _run_cmd(
                    [
                        curl,
                        "-x",
                        proxy_url,
                        "-o",
                        null_sink,
                        "-s",
                        "--max-time",
                        "6",
                        "-w",
                        "%{http_code} %{time_starttransfer}",
                        "https://www.google.com/generate_204",
                    ],
                    timeout=7.0,
                )
                gg = out_gg.strip().split()
                if len(gg) == 2:
                    try:
                        code = int(gg[0])
                        ttfb_s = float(gg[1])
                        if code in (200, 204):
                            proxy_ok = True
                            google_ttfb_ms = round(ttfb_s * 1000.0)
                    except ValueError:
                        pass

            with self._lock:
                self._stage = "5/5 测上传速率 (512KB)..."
                self._progress = 92
            payload = b"\x00" * (512 * 1024)
            ul_attempts: list[tuple[str, list[str]]] = []
            if proxy_url:
                ul_attempts.append(
                    (
                        "proxy",
                        [
                            curl,
                            "-x",
                            proxy_url,
                            "-X",
                            "POST",
                            "--data-binary",
                            "@-",
                            "-o",
                            null_sink,
                            "-s",
                            "--max-time",
                            "8",
                            "-w",
                            "%{http_code} %{size_upload} %{speed_upload}",
                            "https://speed.cloudflare.com/__up",
                        ],
                    )
                )
            ul_attempts.append(
                (
                    "direct",
                    [
                        curl,
                        "--noproxy",
                        "*",
                        "-X",
                        "POST",
                        "--data-binary",
                        "@-",
                        "-o",
                        null_sink,
                        "-s",
                        "--max-time",
                        "8",
                        "-w",
                        "%{http_code} %{size_upload} %{speed_upload}",
                        "https://speed.cloudflare.com/__up",
                    ],
                )
            )
            for via, cmd_ul in ul_attempts:
                _, out_ul, _ = _run_cmd(cmd_ul, timeout=9.5, input_bytes=payload)
                parts = out_ul.strip().split()
                if len(parts) == 3:
                    try:
                        code = int(parts[0])
                        sz_u = int(float(parts[1]))
                        spd_u = float(parts[2])
                        total_bytes += max(0, sz_u)
                        if code == 200 and sz_u > 0 and spd_u > 0:
                            upload_kbps = round(spd_u / 1024.0, 1)
                            upload_mbps = round((spd_u * 8.0) / 1_000_000.0, 2)
                            upload_via = via
                            break
                    except ValueError:
                        continue

            used_mb = round(total_bytes / (1024.0 * 1024.0), 2)
            verdict_level, verdict_text, verdict_tip = compute_speedtest_verdict(
                mode="lite",
                direct_dl_mbps=direct_dl_mbps,
                proxy_dl_mbps=proxy_dl_mbps,
                proxy_ok=proxy_ok,
                proxy_configured=bool(proxy_url),
                tower_avg_ms=tower_avg_ms,
                tower_loss_pct=tower_loss_pct,
            )

            entry = {
                "ts": _now_ts(),
                "mode": "lite",
                "tag": tag,
                "network_label": local_net.network_label,
                "wifi_ip": local_net.lan_ip or None,
                "exit_ip": exit_ip,
                "carrier": carrier,
                "gateway_ms": gateway_ms,
                "gateway_loss_pct": gateway_loss,
                "tower_avg_ms": tower_avg_ms,
                "tower_jitter_ms": tower_jitter_ms,
                "tower_loss_pct": tower_loss_pct,
                "direct_dl_mbps": direct_dl_mbps,
                "direct_dl_kbps": direct_dl_kbps,
                "direct_ttfb_ms": direct_ttfb_ms,
                "direct_source": direct_source,
                "proxy_dl_mbps": proxy_dl_mbps,
                "proxy_dl_kbps": proxy_dl_kbps,
                "google_ttfb_ms": google_ttfb_ms,
                "proxy_ok": proxy_ok,
                "upload_mbps": upload_mbps,
                "upload_kbps": upload_kbps,
                "upload_via": upload_via,
                "used_mb": used_mb,
                "verdict_level": verdict_level,
                "verdict_text": verdict_text,
                "verdict_tip": verdict_tip,
            }
            self._finish_with_entry(entry, on_complete)
        except (OSError, RuntimeError, ValueError, TypeError, subprocess.SubprocessError) as exc:
            self._finish_with_error(f"轻量测速异常: {exc}", on_complete)
        finally:
            with self._lock:
                self._running = False
                self._stage = ""
                self._progress = 100

    def _run_native_worker(
        self,
        tag: str,
        explicit_proxy_url: str | None,
        on_complete: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        try:
            with self._lock:
                self._stage = "1/3 采集本地网关、基站延迟与代理状态..."
                self._progress = 20
            local_net = collect_local_network_info()
            exit_ip, carrier = self._query_domestic_carrier()
            gateway_ms, gateway_loss, tower_avg_ms, tower_jitter_ms, tower_loss_pct = self._ping_gateway_and_tower(
                local_net.gateway_ip
            )
            proxy_url = self._resolve_active_proxy(explicit_proxy_url)
            proxy_active = bool(proxy_url)

            with self._lock:
                self._stage = "2/3 正在运行 macOS 原生 networkQuality（约 15 秒）..."
                self._progress = 55
            rc, out, err = _run_cmd([NETWORK_QUALITY_BIN, "-c", "-s", "-M", "15"], timeout=45.0)
            if rc != 0 and not out.strip():
                self._finish_with_error(f"networkQuality 执行失败: {err.strip() or rc}", on_complete)
                return

            parsed = parse_network_quality_json(out)
            if not parsed.get("ok"):
                self._finish_with_error(str(parsed.get("error") or "原生测速失败"), on_complete)
                return

            with self._lock:
                self._stage = "3/3 汇总原生带宽与响应度..."
                self._progress = 92

            native_dl_mbps = parsed.get("dl_mbps")
            native_dl_kbps = parsed.get("dl_kbps")
            upload_mbps = parsed.get("ul_mbps")
            upload_kbps = parsed.get("ul_kbps")
            rpm = parsed.get("rpm")

            verdict_level, verdict_text, verdict_tip = compute_speedtest_verdict(
                mode="native",
                tower_avg_ms=tower_avg_ms,
                tower_loss_pct=tower_loss_pct,
                native_dl_mbps=native_dl_mbps,
                rpm=rpm,
                proxy_active_during_native=proxy_active,
            )

            entry = {
                "ts": _now_ts(),
                "mode": "native",
                "tag": tag,
                "network_label": local_net.network_label,
                "wifi_ip": local_net.lan_ip or None,
                "exit_ip": exit_ip,
                "carrier": carrier,
                "gateway_ms": gateway_ms,
                "gateway_loss_pct": gateway_loss,
                "tower_avg_ms": tower_avg_ms,
                "tower_jitter_ms": tower_jitter_ms,
                "tower_loss_pct": tower_loss_pct,
                "native_dl_mbps": native_dl_mbps,
                "native_dl_kbps": native_dl_kbps,
                "direct_dl_mbps": None if proxy_active else native_dl_mbps,
                "direct_dl_kbps": None if proxy_active else native_dl_kbps,
                "proxy_dl_mbps": native_dl_mbps if proxy_active else None,
                "proxy_dl_kbps": native_dl_kbps if proxy_active else None,
                "proxy_ok": proxy_active,
                "upload_mbps": upload_mbps,
                "upload_kbps": upload_kbps,
                "rpm": rpm,
                "dl_rpm": parsed.get("dl_rpm"),
                "ul_rpm": parsed.get("ul_rpm"),
                "base_rtt_ms": parsed.get("base_rtt_ms"),
                "proxy_active_during_native": proxy_active,
                "used_mb": parsed.get("used_mb", 0.0),
                "verdict_level": verdict_level,
                "verdict_text": verdict_text,
                "verdict_tip": verdict_tip,
            }
            self._finish_with_entry(entry, on_complete)
        except (OSError, RuntimeError, ValueError, TypeError, subprocess.SubprocessError) as exc:
            self._finish_with_error(f"原生测速异常: {exc}", on_complete)
        finally:
            with self._lock:
                self._running = False
                self._stage = ""
                self._progress = 100
