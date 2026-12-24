#!/usr/bin/env python3
from __future__ import annotations

import base64
import datetime as dt
import hmac
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import zipfile
import zlib
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse
from zoneinfo import ZoneInfo

BIND_HOST = os.environ.get("YKAPWEB_BIND_HOST", "127.0.0.1")
PORT = int(os.environ.get("YKAPWEB_PORT", "23138"))
USERNAME = os.environ.get("YKAPWEB_USERNAME", "owner")
PASSWORD = os.environ.get("YKAPWEB_PASSWORD", "")
CASE_ROOT = Path(os.environ.get("YKAPWEB_CASE_DIR", "/var/lib/ykaphone-pcap/cases")).resolve()
RESULT_ROOT = Path(os.environ.get("YKAPWEB_RESULT_DIR", "/var/lib/ykaphone-pcap-web/results")).resolve()
WORK_ROOT = Path(os.environ.get("YKAPWEB_WORK_DIR", "/var/lib/ykaphone-pcap-web/work")).resolve()
COLLECTOR_UNIT = os.environ.get("YKAPWEB_COLLECTOR_UNIT", "ykaphone-pcap-tls.service")
CASE_CODE = re.compile(r"^YKA-[A-Za-z0-9-]+$")
METADATA_FILES = {
    "device": "device.json",
    "app": "app.json",
    "game": "game.json",
    "effective-config": "config/effective.json",
}
DISPLAY_TIME_ZONE = ZoneInfo("Asia/Shanghai")
ALLOWED_ZIP_METHODS = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
# Match the collector's hard limits so every normally published artifact can be read.
MAX_METADATA_BYTES = 16 * 1024 * 1024
MAX_CAPTURE_BYTES = 112 * 1024 * 1024
MAX_ANALYSIS_JOBS = 1
MAX_HTTP_CONNECTIONS = 16
HTTP_SOCKET_TIMEOUT_SECONDS = 15
ANALYZE_HEADER = "X-YKAPWEB-Action"
CACHE_TOOL_OUTPUT_BYTES = 2 * 1024 * 1024
STREAM_BLOCK_BYTES = 1024 * 1024


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def display_time(value: Any) -> str:
    """Render persisted UTC timestamps in the operator's UTC+8 timezone."""
    if not isinstance(value, str) or not value.strip():
        return "-"
    try:
        parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return "-"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    local = parsed.astimezone(DISPLAY_TIME_ZONE)
    return local.strftime("%Y-%m-%d %H:%M:%S") + " UTC+8"


def human_bytes(value: int | None) -> str:
    if value is None:
        return "-"
    number = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if number < 1024.0 or unit == "TiB":
            return f"{number:.1f} {unit}"
        number /= 1024.0
    return f"{number:.1f} TiB"


def parse_json(data: bytes) -> dict[str, Any]:
    value = json.loads(data.decode("utf-8"))
    return value if isinstance(value, dict) else {}


def read_json(path: Path, maximum_bytes: int | None = None) -> dict[str, Any]:
    try:
        with path.open("rb") as file:
            data = file.read() if maximum_bytes is None else file.read(maximum_bytes + 1)
        if maximum_bytes is not None and len(data) > maximum_bytes:
            return {}
        return parse_json(data)
    except (OSError, ValueError, RecursionError):
        return {}


@dataclass(frozen=True)
class CaseRecord:
    code: str
    directory: Path
    bundle: Path
    manifest: dict[str, Any]
    bundle_size: int
    modified_ns: int

    @property
    def source_signature(self) -> dict[str, Any]:
        return {
            "analysis_version": 1,
            "archive_sha256": self.manifest.get("archive_sha256", ""),
            "bundle_size": self.bundle_size,
            "modified_ns": self.modified_ns,
        }


def bounded_member(info: zipfile.ZipInfo, maximum_bytes: int) -> bool:
    return (not info.is_dir()
            and info.compress_type in ALLOWED_ZIP_METHODS
            and 0 <= info.file_size <= maximum_bytes)


def loose_metadata(record: CaseRecord, relative: str) -> Path | None:
    path = record.directory / relative
    try:
        if path.resolve(strict=True) == path and path.is_file() and path.stat().st_size <= MAX_METADATA_BYTES:
            return path
    except (OSError, RuntimeError):
        pass
    return None


def bundle_artifacts(record: CaseRecord) -> tuple[int | None, list[str]]:
    capture_bytes = None
    members: dict[str, zipfile.ZipInfo] = {}
    try:
        with zipfile.ZipFile(record.bundle) as archive:
            members = {info.filename: info for info in archive.infolist()}
    except (OSError, zipfile.BadZipFile):
        pass
    capture = members.get("capture.pcapng")
    if capture is not None and bounded_member(capture, MAX_CAPTURE_BYTES):
        capture_bytes = capture.file_size
    metadata = []
    for name, relative in METADATA_FILES.items():
        info = members.get(relative)
        if info is not None:
            available = bounded_member(info, MAX_METADATA_BYTES)
        else:
            available = loose_metadata(record, relative) is not None
        if available:
            metadata.append(name)
    return capture_bytes, sorted(metadata)


def read_metadata(record: CaseRecord, name: str) -> dict[str, Any]:
    relative = METADATA_FILES[name]
    try:
        with zipfile.ZipFile(record.bundle) as archive:
            try:
                info = archive.getinfo(relative)
            except KeyError:
                info = None
            if info is not None:
                if not bounded_member(info, MAX_METADATA_BYTES):
                    return {}
                with archive.open(info) as source:
                    data = source.read(MAX_METADATA_BYTES + 1)
                return parse_json(data) if len(data) <= MAX_METADATA_BYTES else {}
    except (OSError, EOFError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error):
        return {}
    path = loose_metadata(record, relative)
    return read_json(path, MAX_METADATA_BYTES) if path is not None else {}


def _case_record(root: Path, code: str) -> CaseRecord | None:
    candidate = root / code
    if not candidate.is_dir():
        return None

    try:
        directory = candidate.resolve(strict=True)
        if directory.parent != root:
            return None
        # Keep the published path and code exact, including on Windows.
        if directory.name != code:
            return None
        bundle = (directory / "bundle.zip").resolve(strict=True)
        if bundle.parent != directory or not bundle.is_file():
            return None
        stat = bundle.stat()
    except (FileNotFoundError, OSError):
        return None

    return CaseRecord(
        code=code,
        directory=directory,
        bundle=bundle,
        manifest=read_json(directory / "manifest.json"),
        bundle_size=stat.st_size,
        modified_ns=stat.st_mtime_ns,
    )


def case_records() -> list[CaseRecord]:
    if not CASE_ROOT.is_dir():
        return []

    root = CASE_ROOT.resolve()
    records: list[CaseRecord] = []
    for candidate in root.iterdir():
        if not CASE_CODE.fullmatch(candidate.name):
            continue
        record = _case_record(root, candidate.name)
        if record is not None:
            records.append(record)
    records.sort(
        key=lambda record: (
            str(record.manifest.get("received_at", "")),
            record.modified_ns,
        ),
        reverse=True,
    )
    return records


def find_case(code: str) -> CaseRecord | None:
    if not CASE_CODE.fullmatch(code):
        return None
    return _case_record(CASE_ROOT.resolve(), code)


def case_payload(record: CaseRecord) -> dict[str, Any]:
    received_at = record.manifest.get("received_at")
    capture_bytes, metadata = bundle_artifacts(record)
    return {
        "code": record.code,
        "received_at": received_at,
        "received_at_display": display_time(received_at),
        "expires_at_epoch_ms": record.manifest.get("expires_at_epoch_ms"),
        "archive_sha256": record.manifest.get("archive_sha256"),
        "manifest_sha256": record.manifest.get("manifest_sha256"),
        "bundle_size": record.bundle_size,
        "bundle_size_human": human_bytes(record.bundle_size),
        "capture_size": capture_bytes,
        "capture_size_human": human_bytes(capture_bytes),
        "has_capture": capture_bytes is not None,
        "metadata": metadata,
    }


class HostStats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cpu: tuple[int, int, float] | None = None
        self._net: tuple[int, int, float] | None = None

    @staticmethod
    def _cpu_sample() -> tuple[int, int]:
        fields = Path("/proc/stat").read_text(encoding="utf-8").splitlines()[0].split()[1:]
        values = [int(field) for field in fields]
        total = sum(values)
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return total, idle

    @staticmethod
    def _net_sample() -> tuple[int, int]:
        rx_total = 0
        tx_total = 0
        for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
            name, fields = line.split(":", 1)
            if name.strip() == "lo":
                continue
            values = fields.split()
            rx_total += int(values[0])
            tx_total += int(values[8])
        return rx_total, tx_total

    def cpu_percent(self) -> float | None:
        total, idle = self._cpu_sample()
        now = time.monotonic()
        with self._lock:
            previous = self._cpu
            self._cpu = (total, idle, now)
        if previous is None:
            return None
        total_delta = total - previous[0]
        idle_delta = idle - previous[1]
        if total_delta <= 0:
            return 0.0
        return round((1.0 - idle_delta / total_delta) * 100.0, 1)

    def network_rate(self) -> tuple[float | None, float | None]:
        rx_total, tx_total = self._net_sample()
        now = time.monotonic()
        with self._lock:
            previous = self._net
            self._net = (rx_total, tx_total, now)
        if previous is None:
            return None, None
        elapsed = now - previous[2]
        if elapsed <= 0:
            return 0.0, 0.0
        return max(0.0, (rx_total - previous[0]) / elapsed), max(0.0, (tx_total - previous[1]) / elapsed)


HOST_STATS = HostStats()
JOB_LOCK = threading.Lock()
JOBS: dict[str, dict[str, Any]] = {}


def memory_payload() -> dict[str, Any]:
    values: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        name, raw = line.split(":", 1)
        values[name] = int(raw.strip().split()[0]) * 1024
    memory_total = values.get("MemTotal", 0)
    memory_available = values.get("MemAvailable", 0)
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    return {
        "total_human": human_bytes(memory_total),
        "used_human": human_bytes(max(0, memory_total - memory_available)),
        "available_human": human_bytes(memory_available),
        "swap_total_human": human_bytes(swap_total),
        "swap_used_human": human_bytes(max(0, swap_total - swap_free)),
    }


def disk_payload(path: Path) -> dict[str, Any]:
    stat = os.statvfs(path)
    total = stat.f_blocks * stat.f_frsize
    available = stat.f_bavail * stat.f_frsize
    used = max(0, total - available)
    percent = round((used / total) * 100.0, 1) if total else 0.0
    return {
        "used_percent": percent,
        "total_human": human_bytes(total),
        "used_human": human_bytes(used),
        "available_human": human_bytes(available),
    }


def unit_state(unit: str) -> str:
    try:
        completed = subprocess.run(
            ["systemctl", "is-active", unit],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    return completed.stdout.strip() or "inactive"


def job_summary() -> dict[str, int]:
    with JOB_LOCK:
        states = [str(job.get("state", "idle")) for job in JOBS.values()]
    return {
        "running": states.count("running"),
        "completed": states.count("completed"),
        "failed": states.count("failed"),
    }


def host_payload() -> dict[str, Any]:
    records = case_records()
    cpu_percent = HOST_STATS.cpu_percent()
    rx_rate, tx_rate = HOST_STATS.network_rate()
    loads = os.getloadavg()
    generated_at = utc_now()
    latest = records[0].manifest.get("received_at") if records else None
    return {
        "generated_at": generated_at,
        "generated_at_display": display_time(generated_at),
        "hostname": socket.gethostname(),
        "load": {"one": round(loads[0], 2), "five": round(loads[1], 2), "fifteen": round(loads[2], 2)},
        "cpu_percent_label": "-" if cpu_percent is None else f"{cpu_percent:.1f}%",
        "memory": memory_payload(),
        "disk_root": disk_payload(Path("/")),
        "disk_cases": disk_payload(CASE_ROOT),
        "network": {
            "rx_label": "-" if rx_rate is None else human_bytes(int(rx_rate)) + "/s",
            "tx_label": "-" if tx_rate is None else human_bytes(int(tx_rate)) + "/s",
        },
        "services": {
            "collector": unit_state(COLLECTOR_UNIT),
            "web": unit_state("ykaphone-pcap-web.service"),
        },
        "captures": {
            "count": len(records),
            "bundle_bytes_human": human_bytes(sum(record.bundle_size for record in records)),
            "latest_received_at": latest,
            "latest_received_at_display": display_time(latest),
        },
        "analysis_jobs": job_summary(),
    }


def result_path(record: CaseRecord) -> Path:
    return RESULT_ROOT / (record.code + ".json")


def read_result(record: CaseRecord) -> dict[str, Any] | None:
    value = read_json(result_path(record))
    if not value or value.get("source_signature") != record.source_signature:
        return None
    return value


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def run_tool(arguments: list[str]) -> dict[str, Any]:
    try:
        with tempfile.TemporaryFile(dir=WORK_ROOT) as output_file:
            completed = subprocess.run(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=output_file,
                stderr=subprocess.STDOUT,
                timeout=300,
                check=False,
            )
            output_file.seek(0)
            raw = output_file.read(CACHE_TOOL_OUTPUT_BYTES + 1)
    except FileNotFoundError:
        return {"ok": False, "output": "", "error": arguments[0] + " is not installed"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "", "error": arguments[0] + " timed out"}
    truncated = len(raw) > CACHE_TOOL_OUTPUT_BYTES
    if truncated:
        raw = raw[:CACHE_TOOL_OUTPUT_BYTES].rpartition(b"\n")[0]
    return {
        "ok": completed.returncode == 0,
        "output": raw.decode("utf-8", errors="replace"),
        "output_truncated": truncated,
        "error": "" if completed.returncode == 0 else "exit " + str(completed.returncode),
    }


def unique_lines(output: str) -> list[str]:
    values: set[str] = set()
    for raw in output.splitlines():
        for item in raw.split(","):
            value = item.strip()
            if value:
                values.add(value)
    return sorted(values)


def extract_capture(record: CaseRecord, destination: Path) -> int:
    with zipfile.ZipFile(record.bundle) as archive:
        info = archive.getinfo("capture.pcapng")
        if not bounded_member(info, MAX_CAPTURE_BYTES):
            raise ValueError("capture artifact is unsupported")
        with archive.open(info) as source, destination.open("wb") as target:
            shutil.copyfileobj(source, target, length=STREAM_BLOCK_BYTES)
        return info.file_size


def analyze_case(record: CaseRecord) -> dict[str, Any]:
    if shutil.which("tshark") is None or shutil.which("capinfos") is None:
        raise RuntimeError("tshark and capinfos are required for analysis")

    reports: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix=record.code + "-", dir=WORK_ROOT) as temporary:
        capture = Path(temporary) / "capture.pcapng"
        capture_bytes = extract_capture(record, capture)
        reports["capinfos"] = run_tool(["capinfos", str(capture)])
        reports["protocol_hierarchy"] = run_tool(["tshark", "-n", "-r", str(capture), "-q", "-z", "io,phs"])
        reports["tcp_conversations"] = run_tool(["tshark", "-n", "-r", str(capture), "-q", "-z", "conv,tcp"])
        reports["udp_conversations"] = run_tool(["tshark", "-n", "-r", str(capture), "-q", "-z", "conv,udp"])
        dns = run_tool(["tshark", "-n", "-r", str(capture), "-Y", "dns.qry.name", "-T", "fields", "-e", "dns.qry.name"])
        sni = run_tool([
            "tshark",
            "-n",
            "-r",
            str(capture),
            "-Y",
            "tls.handshake.extensions_server_name",
            "-T",
            "fields",
            "-e",
            "tls.handshake.extensions_server_name",
        ])

    return {
        "case_code": record.code,
        "generated_at": utc_now(),
        "source_signature": record.source_signature,
        "capture": {"name": "capture.pcapng", "bytes": capture_bytes, "bytes_human": human_bytes(capture_bytes)},
        "reports": reports,
        "dns_query_names": unique_lines(dns["output"]) if dns["ok"] else [],
        "tls_server_names": unique_lines(sni["output"]) if sni["ok"] else [],
        "field_reports": {"dns": dns, "tls_sni": sni},
    }


def start_analysis(record: CaseRecord) -> dict[str, Any]:
    with JOB_LOCK:
        existing = JOBS.get(record.code)
        if existing and existing.get("state") == "running":
            return dict(existing)
        cached = read_result(record)
        if cached is not None:
            return {"state": "completed", "cached": True, "result": cached}
        if sum(job["state"] == "running" for job in JOBS.values()) >= MAX_ANALYSIS_JOBS:
            return {"state": "busy", "error": "analysis capacity reached"}
        job = {"state": "running", "started_at": utc_now(), "case_code": record.code}
        JOBS[record.code] = job

    def worker() -> None:
        try:
            result = analyze_case(record)
            atomic_json(result_path(record), result)
            final = {"state": "completed", "finished_at": utc_now(), "case_code": record.code}
        except Exception as exc:
            final = {"state": "failed", "finished_at": utc_now(), "case_code": record.code, "error": str(exc)}
        with JOB_LOCK:
            JOBS[record.code] = final

    try:
        threading.Thread(target=worker, name="analysis-" + record.code, daemon=True).start()
    except RuntimeError:
        with JOB_LOCK:
            JOBS.pop(record.code, None)
        raise
    return dict(job)


def analysis_payload(record: CaseRecord) -> dict[str, Any]:
    cached = read_result(record)
    if cached is not None:
        return {"state": "completed", "result": cached}
    with JOB_LOCK:
        job = JOBS.get(record.code)
    if job:
        return dict(job)
    return {"state": "idle", "case_code": record.code}


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>YKAPhone PCAP Vault</title>
<style>
:root{color-scheme:light;--ink:#1f2426;--muted:#617078;--page:#f3f5f2;--line:#d7ded9;--panel:#ffffff;--teal:#0b756d;--green:#27753f;--amber:#a35a00;--red:#b13737}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:14px/1.45 Arial,sans-serif}
header{background:#202827;color:#fff;padding:18px 24px;border-bottom:4px solid var(--teal)}
header h1{font-size:20px;margin:0;letter-spacing:0}header p{color:#c9d4d0;margin:4px 0 0}
main{max-width:1440px;margin:0 auto;padding:20px 24px 36px}.status{color:var(--muted);font-size:12px;margin:0 0 14px}
section{background:var(--panel);border:1px solid var(--line);border-radius:6px;margin:14px 0;overflow:hidden}
section h2{font-size:15px;margin:0;padding:11px 14px;background:#eef3ef;border-bottom:1px solid var(--line)}
.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:720px}th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #e7ece8;vertical-align:top}th{font-size:12px;color:#44514e;background:#fafcf9}tr:last-child td{border-bottom:0}
.pill{display:inline-block;border-radius:999px;padding:2px 8px;font-size:12px;font-weight:700}.active{background:#e3f4e7;color:var(--green)}.inactive{background:#f9e4e2;color:var(--red)}.unknown{background:#f6ecdb;color:var(--amber)}
button,.action{border:1px solid #afbbb5;border-radius:4px;background:#fff;color:#174e49;padding:5px 8px;font:inherit;cursor:pointer;text-decoration:none;white-space:nowrap}button:hover,.action:hover{background:#e7f2ee}button.primary{background:var(--teal);border-color:var(--teal);color:#fff}button.primary:hover{background:#075b55}
.actions{display:flex;gap:6px;flex-wrap:wrap}.detail{padding:14px}.detail pre{margin:12px 0 0;max-height:560px;overflow:auto;background:#18201f;color:#e8f0ed;padding:12px;border-radius:4px;font:12px/1.4 Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.empty{padding:18px;color:var(--muted)}.metrics td:first-child{width:200px;font-weight:700}.small{color:var(--muted);font-size:12px}
.notice{display:block;margin:0 0 14px;padding:10px 12px;border:1px solid #95c8b5;border-left:4px solid var(--teal);border-radius:4px;background:#eaf6f1;color:#174e49;font-weight:700}.notice.new{border-color:#d7b65e;border-left-color:#c07600;background:#fff4d8;color:#744600}.new-case{background:#fff9e9}
@media(max-width:720px){main{padding:14px}.metrics td:first-child{width:130px}header{padding:15px}table{min-width:600px}}
</style>
</head>
<body>
<header><h1>YKAPhone PCAP Vault</h1><p>Private capture review, download, analysis, and server status.</p></header>
<main>
<p class="status" id="status">Loading server state...</p>
<p class="notice" id="new-package-banner" role="status" aria-live="assertive">正在读取诊断包...</p>
<section><h2>Server Performance</h2><div class="table-wrap"><table class="metrics"><tbody id="metrics"></tbody></table></div></section>
<section><h2>Services And Analysis</h2><div class="table-wrap"><table><tbody id="services"></tbody></table></div></section>
<section><h2>Capture Cases</h2><div class="table-wrap"><table><thead><tr><th>Case</th><th>Received (UTC+8)</th><th>Bundle</th><th>PCAPNG</th><th>SHA-256</th><th>Action</th></tr></thead><tbody id="cases"></tbody></table></div></section>
<section><h2>Case Detail</h2><div class="detail" id="detail"><span class="empty">Select a case to inspect it.</span></div></section>
</main>
<script>
var selectedCase = null;
var newestCaseCode = null;
var pendingNewCaseCode = null;
function esc(value){
 var raw=String(value == null ? '-' : value);var map={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
 return raw.replace(/[&<>"']/g,function(character){return map[character];});
}
function badge(value){var state=value==='active'?'active':(value==='inactive'?'inactive':'unknown');return '<span class="pill '+state+'">'+esc(value)+'</span>';}
function row(label,value){return '<tr><td>'+label+'</td><td>'+value+'</td></tr>';}
async function api(path,options){var response=await fetch(path,options||{});if(!response.ok){throw new Error('HTTP '+response.status);}return response.json();}
function renderMetrics(data){
 var memory=data.memory,root=data.disk_root,cases=data.disk_cases,net=data.network;
 document.getElementById('status').textContent='Host '+data.hostname+' | refreshed '+data.generated_at_display;
 document.getElementById('metrics').innerHTML=
 row('Load average',esc(data.load.one)+' / '+esc(data.load.five)+' / '+esc(data.load.fifteen))+
 row('CPU',esc(data.cpu_percent_label))+
 row('Memory',esc(memory.used_human)+' used of '+esc(memory.total_human)+' | '+esc(memory.available_human)+' available')+
 row('Swap',esc(memory.swap_used_human)+' used of '+esc(memory.swap_total_human))+
 row('Root disk',esc(root.used_human)+' used of '+esc(root.total_human)+' ('+esc(root.used_percent)+'%) | '+esc(root.available_human)+' free')+
 row('Capture disk',esc(cases.used_human)+' used of '+esc(cases.total_human)+' ('+esc(cases.used_percent)+'%) | '+esc(cases.available_human)+' free')+
 row('Network',esc(net.rx_label)+' RX | '+esc(net.tx_label)+' TX')+
 row('Stored cases',esc(data.captures.count)+' cases | '+esc(data.captures.bundle_bytes_human)+' bundles | latest '+esc(data.captures.latest_received_at_display));
 document.getElementById('services').innerHTML=
 row('PCAP collector',badge(data.services.collector))+
 row('Web service',badge(data.services.web))+
 row('Analysis jobs','running '+esc(data.analysis_jobs.running)+' | completed '+esc(data.analysis_jobs.completed)+' | failed '+esc(data.analysis_jobs.failed));
}
function makeButton(label,handler,primary){var button=document.createElement('button');button.textContent=label;if(primary){button.className='primary';}button.onclick=handler;return button;}
function storedSeenCase(){try{return window.localStorage.getItem('ykap-last-seen-case');}catch(error){return null;}}
function rememberSeenCase(value){try{window.localStorage.setItem('ykap-last-seen-case',value);}catch(error){}}
function renderPackageNotice(items){
 var banner=document.getElementById('new-package-banner');
 if(!items.length){banner.className='notice';banner.textContent='当前没有已完成的诊断包。';newestCaseCode=null;pendingNewCaseCode=null;return;}
 var latest=items[0];var seen=storedSeenCase();
 if(seen===null&&newestCaseCode!==null){seen=newestCaseCode;}
 if(seen===null){pendingNewCaseCode=latest.code;}
 if(seen!==latest.code){pendingNewCaseCode=latest.code;}
 var isNew=pendingNewCaseCode===latest.code;
 banner.className=isNew?'notice new':'notice';
 banner.textContent=isNew
  ? '新诊断包已接收，时间：'+latest.received_at_display+'；当前共 '+items.length+' 个包。'
  : '已连接，当前共 '+items.length+' 个包；最新接收时间：'+latest.received_at_display+'。';
 if(isNew){document.title='新包已接收 | YKAPhone PCAP Vault';}
 newestCaseCode=latest.code;
}
function renderCases(items){
 var body=document.getElementById('cases');body.innerHTML='';
 if(!items.length){body.innerHTML='<tr><td colspan="6" class="empty">No capture cases are available yet.</td></tr>';return;}
 items.forEach(function(item){
  var tr=document.createElement('tr');
  if(item.code===pendingNewCaseCode){tr.className='new-case';}
  function cell(text){var td=document.createElement('td');td.textContent=text==null?'':String(text);tr.appendChild(td);}
  cell(item.code);cell(item.received_at_display);cell(item.bundle_size_human);cell(item.capture_size_human);cell(item.archive_sha256);
  var actions=document.createElement('td');var wrap=document.createElement('div');wrap.className='actions';
  wrap.appendChild(makeButton('Open',function(){openCase(item.code);},false));
  actions.appendChild(wrap);tr.appendChild(actions);body.appendChild(tr);
 });
}
async function refreshDashboard(){
 try{var status=await api('/api/status');renderMetrics(status);var cases=await api('/api/cases');renderPackageNotice(cases.cases);renderCases(cases.cases);}
 catch(error){document.getElementById('status').textContent='Dashboard error: '+error.message;}
}
function appendAction(parent,label,href){var link=document.createElement('a');link.className='action';link.href=href;link.textContent=label;parent.appendChild(link);}
async function openCase(code){
 selectedCase=code;
 var acknowledgeNew=code===pendingNewCaseCode;
 var detail=document.getElementById('detail');detail.innerHTML='<span class="empty">Loading '+esc(code)+'...</span>';
 try{
  var data=await api('/api/cases/'+encodeURIComponent(code));
  if(acknowledgeNew){
   rememberSeenCase(code);pendingNewCaseCode=null;document.title='YKAPhone PCAP Vault';
   var banner=document.getElementById('new-package-banner');banner.className='notice';banner.textContent='最新诊断包已打开。';
  }
  detail.innerHTML='';
  var actions=document.createElement('div');actions.className='actions';
  appendAction(actions,'Download bundle','/api/cases/'+encodeURIComponent(code)+'/download/bundle');
  if(data.case.has_capture){appendAction(actions,'Download PCAPNG','/api/cases/'+encodeURIComponent(code)+'/download/capture');}
  actions.appendChild(makeButton('Analyze',function(){runAnalysis(code);},true));detail.appendChild(actions);
  var pre=document.createElement('pre');pre.textContent=JSON.stringify(data.case,null,2);detail.appendChild(pre);
  await refreshAnalysis(code);
 }catch(error){detail.textContent='Case error: '+error.message;}
}
async function runAnalysis(code){
 try{await api('/api/cases/'+encodeURIComponent(code)+'/analyze',{method:'POST',headers:{'X-YKAPWEB-Action':'analyze'}});await refreshAnalysis(code);}
 catch(error){document.getElementById('detail').textContent='Analysis start error: '+error.message;}
}
async function refreshAnalysis(code){
 if(selectedCase!==code){return;}
 try{
  var data=await api('/api/cases/'+encodeURIComponent(code)+'/analysis');
  var detail=document.getElementById('detail');var old=document.getElementById('analysis-output');if(old){old.remove();}
  var pre=document.createElement('pre');pre.id='analysis-output';pre.textContent=JSON.stringify(data,null,2);detail.appendChild(pre);
  if(data.state==='running'){window.setTimeout(function(){refreshAnalysis(code);},2500);}
 }catch(error){}
}
refreshDashboard();window.setInterval(refreshDashboard,8000);
</script>
</body>
</html>
"""


class ApplicationHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        print(utc_now() + " " + self.client_address[0] + " " + (format % args), flush=True)

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            self._deny()
            return False
        try:
            decoded = base64.b64decode(header[6:], validate=True).decode("utf-8")
            username, password = decoded.split(":", 1)
        except (ValueError, UnicodeDecodeError):
            self._deny()
            return False
        if (not hmac.compare_digest(username.encode("utf-8"), USERNAME.encode("utf-8"))
                or not hmac.compare_digest(password.encode("utf-8"), PASSWORD.encode("utf-8"))):
            self._deny()
            return False
        return True

    def _deny(self) -> None:
        payload = b'{"error":"authentication required"}\n'
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="YKAPhone PCAP Vault"')
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: HTTPStatus, value: dict[str, Any]) -> None:
        body = (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self) -> None:
        body = PAGE.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, content_type: str, filename: str) -> None:
        with path.open("rb") as source:
            self._send_download(source, os.fstat(source.fileno()).st_size, content_type, filename)

    def _send_download(self, source: BinaryIO, size: int, content_type: str, filename: str) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
        self.send_header("Cache-Control", "no-store")
        try:
            self.end_headers()
            remaining = size
            while remaining:
                block = source.read(min(STREAM_BLOCK_BYTES, remaining))
                if not block:
                    self.close_connection = True
                    return
                self.wfile.write(block)
                remaining -= len(block)
        except (OSError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error):
            # Headers may already be on the wire. Close the incomplete response.
            self.close_connection = True

    def _send_capture(self, record: CaseRecord) -> None:
        with zipfile.ZipFile(record.bundle) as archive:
            info = archive.getinfo("capture.pcapng")
            if not bounded_member(info, MAX_CAPTURE_BYTES):
                raise KeyError("unsupported capture artifact")
            with archive.open(info) as source:
                self._send_download(source, info.file_size, "application/vnd.tcpdump.pcap",
                                    record.code + "-capture.pcapng")

    @staticmethod
    def _segments(path: str) -> list[str]:
        return [unquote(segment) for segment in urlparse(path).path.split("/") if segment]

    def _record_from_segments(self, segments: list[str]) -> CaseRecord | None:
        if len(segments) < 3 or segments[:2] != ["api", "cases"]:
            return None
        return find_case(segments[2])

    def do_GET(self) -> None:
        if not self._authorized():
            return
        try:
            segments = self._segments(self.path)
            if not segments:
                self._send_html()
                return
            if segments == ["api", "status"]:
                self._send_json(HTTPStatus.OK, host_payload())
                return
            if segments == ["api", "cases"]:
                self._send_json(HTTPStatus.OK, {"cases": [case_payload(record) for record in case_records()]})
                return
            record = self._record_from_segments(segments)
            if record is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "case not found"})
                return
            if len(segments) == 3:
                self._send_json(HTTPStatus.OK, {"case": case_payload(record), "manifest": record.manifest})
                return
            if segments[3:] == ["download", "bundle"]:
                self._send_file(record.bundle, "application/zip", record.code + "-bundle.zip")
                return
            if segments[3:] == ["download", "capture"]:
                self._send_capture(record)
                return
            if segments[3:] == ["analysis"]:
                self._send_json(HTTPStatus.OK, analysis_payload(record))
                return
            if len(segments) == 5 and segments[3] == "metadata" and segments[4] in METADATA_FILES:
                self._send_json(HTTPStatus.OK, {"case_code": record.code,
                                               "metadata": read_metadata(record, segments[4])})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "route not found"})
        except (FileNotFoundError, KeyError, zipfile.BadZipFile):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "capture artifact is unavailable"})
        except BrokenPipeError:
            return
        except Exception as exc:
            print(utc_now() + " request error " + type(exc).__name__, flush=True)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "internal server error"})

    def do_POST(self) -> None:
        self.close_connection = True
        if not self._authorized():
            return
        try:
            segments = self._segments(self.path)
            record = self._record_from_segments(segments)
            if record is None or segments[3:] != ["analyze"]:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "route not found"})
                return
            # A cross-origin browser cannot set this header without a CORS preflight.
            if self.headers.get(ANALYZE_HEADER) != "analyze" or self.headers.get(
                    "Sec-Fetch-Site", "same-origin") not in {"same-origin", "none"}:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "analysis action header required"})
                return
            job = start_analysis(record)
            status = HTTPStatus.SERVICE_UNAVAILABLE if job["state"] == "busy" else HTTPStatus.ACCEPTED
            self._send_json(status, job)
        except Exception as exc:
            print(utc_now() + " analysis request error " + type(exc).__name__, flush=True)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "could not start analysis"})


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler: type[BaseHTTPRequestHandler]) -> None:
        self.connection_slots = threading.BoundedSemaphore(MAX_HTTP_CONNECTIONS)
        super().__init__(server_address, handler)

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        connection, address = super().get_request()
        connection.settimeout(HTTP_SOCKET_TIMEOUT_SECONDS)
        return connection, address

    def process_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        if not self.connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connection_slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connection_slots.release()


def remove_stale_work() -> None:
    """Delete capture copies left by an instance that died during an analysis."""
    for entry in WORK_ROOT.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


def main() -> None:
    if not PASSWORD:
        raise SystemExit("YKAPWEB_PASSWORD must be configured")
    RESULT_ROOT.mkdir(parents=True, exist_ok=True)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    HOST_STATS.cpu_percent()
    HOST_STATS.network_rate()
    server = ReusableThreadingHTTPServer((BIND_HOST, PORT), ApplicationHandler)
    # The port is bound and no request is served yet, so nothing here is in use.
    remove_stale_work()
    print("YKAP web listening on " + BIND_HOST + ":" + str(PORT), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
