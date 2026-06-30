"""
Safe read-only DFIR agent.

This module collects forensic evidence metadata and writes JSON scan results.
It intentionally does not delete, move, quarantine, restore, terminate processes,
edit registry keys, clean startup entries, or perform recovery actions.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

try:
    import winreg
except ImportError:  # pragma: no cover - this agent is intended for Windows.
    winreg = None


READ_ONLY_MODE = True
RESULTS_DIR = Path(__file__).resolve().parent / "scan_results"
DEFAULT_HASH_LIMIT_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_FILE_FINDINGS = 500
DEFAULT_EVENT_LOG_HOURS = 24

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "schtasks.exe",
}
SUSPICIOUS_PROCESS_STEMS = {Path(name).stem for name in SUSPICIOUS_PROCESS_NAMES}

SUSPICIOUS_PATH_PARTS = (
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\windows\\temp\\",
    "\\temp\\",
)

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".dll",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".wsf",
    ".bat",
    ".cmd",
    ".scr",
    ".hta",
    ".lnk",
}

REGISTRY_AUTORUN_KEYS = [
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", winreg.HKEY_CURRENT_USER if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", winreg.HKEY_CURRENT_USER if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", winreg.HKEY_LOCAL_MACHINE if winreg else None, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]

STARTUP_FOLDERS = [
    r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
    r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup",
]


class ScanRequest(BaseModel):
    auto_quarantine: bool = Field(default=False, description="Accepted for compatibility but ignored in read-only mode.")
    scan_paths: Optional[List[str]] = Field(default=None, description="Optional paths to inspect for suspicious file metadata.")
    hash_files: bool = Field(default=True, description="Calculate SHA-256 hashes for readable files within size limit.")
    hash_limit_bytes: int = Field(default=DEFAULT_HASH_LIMIT_BYTES, ge=0)
    max_file_findings: int = Field(default=DEFAULT_MAX_FILE_FINDINGS, ge=1, le=5000)
    event_log_hours: int = Field(default=DEFAULT_EVENT_LOG_HOURS, ge=1, le=168)


class ScanState(BaseModel):
    scanId: str
    status: str
    readOnlyMode: bool
    progress: int
    phase: str
    startedAt: str
    updatedAt: str
    completedAt: Optional[str] = None
    resultPath: Optional[str] = None
    error: Optional[str] = None


app = FastAPI(title="Read-only DFIR Agent", version="1.0.0")
_scan_lock = threading.Lock()
_scan_states: Dict[str, ScanState] = {}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def update_scan(scan_id: str, *, status: Optional[str] = None, progress: Optional[int] = None,
                phase: Optional[str] = None, result_path: Optional[str] = None,
                error: Optional[str] = None, completed: bool = False) -> None:
    with _scan_lock:
        state = _scan_states[scan_id]
        if status is not None:
            state.status = status
        if progress is not None:
            state.progress = max(0, min(100, progress))
        if phase is not None:
            state.phase = phase
        if result_path is not None:
            state.resultPath = result_path
        if error is not None:
            state.error = error
        if completed:
            state.completedAt = utc_now()
        state.updatedAt = utc_now()
        _scan_states[scan_id] = state


def model_to_dict(model: BaseModel) -> Dict[str, Any]:
    if hasattr(model, "model_dump"):
        return model.model_dump()
    return model.dict()


def safe_string(value: Any) -> Optional[str]:
    if value is None:
        return None
    try:
        return str(value)
    except Exception:
        return None


def is_external_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        parsed = ipaddress.ip_address(ip)
        return not (
            parsed.is_private
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_reserved
            or parsed.is_unspecified
        )
    except ValueError:
        return False


def file_hash(path: str, algorithm: str = "sha256", limit_bytes: int = DEFAULT_HASH_LIMIT_BYTES) -> Optional[str]:
    try:
        stat_result = os.stat(path)
        if limit_bytes and stat_result.st_size > limit_bytes:
            return None
        digest = hashlib.new(algorithm)
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return None


def file_metadata(path: str, *, hash_files: bool, hash_limit_bytes: int) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {"path": path}
    try:
        stat_result = os.stat(path)
        metadata.update(
            {
                "exists": True,
                "sizeBytes": stat_result.st_size,
                "createdAt": datetime.fromtimestamp(stat_result.st_ctime, timezone.utc).isoformat(),
                "modifiedAt": datetime.fromtimestamp(stat_result.st_mtime, timezone.utc).isoformat(),
                "accessedAt": datetime.fromtimestamp(stat_result.st_atime, timezone.utc).isoformat(),
                "extension": Path(path).suffix.lower(),
            }
        )
        if hash_files and Path(path).is_file():
            metadata["sha256"] = file_hash(path, "sha256", hash_limit_bytes)
    except Exception as exc:
        metadata.update({"exists": False, "error": str(exc)})
    return metadata


def classify_score(score: int) -> str:
    if score >= 40:
        return "critical"
    if score >= 25:
        return "high"
    if score >= 12:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def score_path(path: Optional[str]) -> int:
    if not path:
        return 0
    lowered = path.lower()
    score = 0
    if any(part in lowered for part in SUSPICIOUS_PATH_PARTS):
        score += 12
    if Path(lowered).suffix in SUSPICIOUS_EXTENSIONS:
        score += 5
    if "\\windows\\system32\\" in lowered or "\\program files\\" in lowered:
        score -= 5
    return max(0, score)


def score_process(proc_info: Dict[str, Any], has_external_connection: bool) -> int:
    score = 0
    name = (proc_info.get("name") or "").lower()
    exe = proc_info.get("exe")
    cmdline = " ".join(proc_info.get("cmdline") or []).lower()

    if name in SUSPICIOUS_PROCESS_NAMES:
        score += 8
    score += score_path(exe)
    if has_external_connection:
        score += 10
    if any(flag in cmdline for flag in ("-enc", "frombase64string", "downloadstring", "iex ", "invoke-expression")):
        score += 14
    if proc_info.get("username") and "system" not in proc_info["username"].lower() and score_path(exe) > 0:
        score += 4
    return max(0, score)


def collect_network_connections() -> List[Dict[str, Any]]:
    connections: List[Dict[str, Any]] = []
    for conn in psutil.net_connections(kind="inet"):
        local_addr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None
        remote_ip = conn.raddr.ip if conn.raddr else None
        remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None
        connections.append(
            {
                "pid": conn.pid,
                "family": str(conn.family),
                "type": str(conn.type),
                "status": conn.status,
                "localAddress": local_addr,
                "remoteAddress": remote_addr,
                "remoteIp": remote_ip,
                "isExternal": is_external_ip(remote_ip),
            }
        )
    return connections


def collect_processes(connections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    external_pids = {item["pid"] for item in connections if item.get("pid") and item.get("isExternal")}
    processes: List[Dict[str, Any]] = []
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "status"]
    for proc in psutil.process_iter(attrs):
        try:
            info = dict(proc.info)
            create_time = info.get("create_time")
            if create_time:
                info["createdAt"] = datetime.fromtimestamp(create_time, timezone.utc).isoformat()
            info.pop("create_time", None)
            info["hasExternalConnection"] = info["pid"] in external_pids
            info["score"] = score_process(info, info["hasExternalConnection"])
            info["risk"] = classify_score(info["score"])
            info["parentChain"] = build_parent_chain(proc)
            processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return processes


def build_parent_chain(proc: psutil.Process) -> List[Dict[str, Any]]:
    chain: List[Dict[str, Any]] = []
    current = proc
    for _ in range(12):
        try:
            parent = current.parent()
            if not parent:
                break
            chain.append({"pid": parent.pid, "name": parent.name(), "exe": parent.exe() if parent.exe() else None})
            current = parent
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            break
    return chain


def read_registry_autoruns() -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    if winreg is None:
        return entries

    for display_key, hive, subkey in REGISTRY_AUTORUN_KEYS:
        if hive is None:
            continue
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    score = score_path(safe_string(value))
                    entries.append(
                        {
                            "key": display_key,
                            "name": name,
                            "value": safe_string(value),
                            "type": value_type,
                            "score": score,
                            "risk": classify_score(score),
                        }
                    )
                    index += 1
        except OSError:
            continue
    return entries


def collect_startup_entries(hash_files: bool, hash_limit_bytes: int) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    for raw_folder in STARTUP_FOLDERS:
        folder = os.path.expandvars(raw_folder)
        try:
            for item in Path(folder).iterdir():
                metadata = file_metadata(str(item), hash_files=hash_files, hash_limit_bytes=hash_limit_bytes)
                score = score_path(str(item))
                entries.append(
                    {
                        "name": item.name,
                        "location": folder,
                        "path": str(item),
                        "metadata": metadata,
                        "score": score,
                        "risk": classify_score(score),
                    }
                )
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return entries


def collect_scheduled_tasks() -> List[Dict[str, Any]]:
    try:
        completed = subprocess.run(
            ["schtasks.exe", "/query", "/fo", "CSV", "/v"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except Exception as exc:
        return [{"error": str(exc)}]

    if completed.returncode != 0:
        return [{"error": completed.stderr.strip() or "schtasks query failed"}]

    import csv
    from io import StringIO

    tasks: List[Dict[str, Any]] = []
    reader = csv.DictReader(StringIO(completed.stdout))
    for row in reader:
        action = row.get("Task To Run") or row.get("Actions") or ""
        score = score_path(action)
        lowered = action.lower()
        if any(stem in lowered for stem in SUSPICIOUS_PROCESS_STEMS):
            score += 8
        row["score"] = score
        row["risk"] = classify_score(score)
        tasks.append(row)
    return tasks


def collect_event_log_summaries(hours: int) -> List[Dict[str, Any]]:
    query = (
        "$start=(Get-Date).AddHours(-" + str(hours) + ");"
        "$logs='System','Application','Security';"
        "foreach($log in $logs){"
        "Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$start} -ErrorAction SilentlyContinue | "
        "Group-Object Id,ProviderName,LevelDisplayName | "
        "Select-Object @{n='LogName';e={$log}},"
        "@{n='EventId';e={($_.Name -split ', ')[0]}},"
        "@{n='Provider';e={($_.Name -split ', ')[1]}},"
        "@{n='Level';e={($_.Name -split ', ')[2]}},Count"
        "} | ConvertTo-Json -Depth 4"
    )

    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", query],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except Exception as exc:
        return [{"error": str(exc)}]

    if completed.returncode != 0 or not completed.stdout.strip():
        return [{"error": completed.stderr.strip() or "No event log summary returned"}]

    try:
        parsed = json.loads(completed.stdout)
        if isinstance(parsed, dict):
            return [parsed]
        return parsed
    except json.JSONDecodeError:
        return [{"raw": completed.stdout.strip()[:10000]}]


def default_scan_paths() -> List[str]:
    candidates = [
        os.environ.get("TEMP"),
        os.environ.get("TMP"),
        os.path.expandvars(r"%APPDATA%"),
        os.path.expandvars(r"%LOCALAPPDATA%"),
        os.path.expandvars(r"%ProgramData%"),
        r"C:\Windows\Temp",
    ]
    return [path for path in candidates if path and os.path.exists(path)]


def collect_suspicious_files(paths: Optional[List[str]], hash_files: bool, hash_limit_bytes: int,
                             max_findings: int) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for root in paths or default_scan_paths():
        root_path = Path(os.path.expandvars(root))
        if not root_path.exists():
            continue
        try:
            iterator = root_path.rglob("*") if root_path.is_dir() else iter([root_path])
            for item in iterator:
                if len(findings) >= max_findings:
                    return findings
                try:
                    if not item.is_file():
                        continue
                    path = str(item)
                    score = score_path(path)
                    suffix = item.suffix.lower()
                    if suffix not in SUSPICIOUS_EXTENSIONS and score < 8:
                        continue
                    metadata = file_metadata(path, hash_files=hash_files, hash_limit_bytes=hash_limit_bytes)
                    metadata["score"] = score
                    metadata["risk"] = classify_score(score)
                    findings.append(metadata)
                except (PermissionError, OSError):
                    continue
        except (PermissionError, OSError):
            continue
    return findings


def correlate_incidents(evidence: Dict[str, Any]) -> List[Dict[str, Any]]:
    incidents: List[Dict[str, Any]] = []
    connections_by_pid = {}
    for conn in evidence.get("networkConnections", []):
        if conn.get("pid"):
            connections_by_pid.setdefault(conn["pid"], []).append(conn)

    for proc in evidence.get("processes", []):
        if proc.get("score", 0) >= 12:
            incidents.append(
                {
                    "type": "suspicious_process",
                    "title": f"Suspicious process: {proc.get('name')} ({proc.get('pid')})",
                    "risk": proc.get("risk"),
                    "score": proc.get("score"),
                    "evidence": {
                        "process": proc,
                        "networkConnections": connections_by_pid.get(proc.get("pid"), []),
                    },
                }
            )

    for entry_type, key in (
        ("registry_autorun", "registryAutoruns"),
        ("startup_entry", "startupEntries"),
        ("scheduled_task", "scheduledTasks"),
        ("suspicious_file", "suspiciousFiles"),
    ):
        for item in evidence.get(key, []):
            if item.get("score", 0) >= 8:
                incidents.append(
                    {
                        "type": entry_type,
                        "title": item.get("name") or item.get("TaskName") or item.get("path") or entry_type,
                        "risk": item.get("risk"),
                        "score": item.get("score"),
                        "evidence": item,
                    }
                )

    incidents.sort(key=lambda item: item.get("score", 0), reverse=True)
    return incidents


def summarize(evidence: Dict[str, Any], incidents: List[Dict[str, Any]]) -> Dict[str, Any]:
    risk_counts: Dict[str, int] = {}
    for incident in incidents:
        risk = incident.get("risk") or "unknown"
        risk_counts[risk] = risk_counts.get(risk, 0) + 1

    return {
        "processCount": len(evidence.get("processes", [])),
        "networkConnectionCount": len(evidence.get("networkConnections", [])),
        "externalConnectionCount": sum(1 for item in evidence.get("networkConnections", []) if item.get("isExternal")),
        "registryAutorunCount": len(evidence.get("registryAutoruns", [])),
        "startupEntryCount": len(evidence.get("startupEntries", [])),
        "scheduledTaskCount": len(evidence.get("scheduledTasks", [])),
        "scheduledTaskFindingCount": sum(1 for item in evidence.get("scheduledTasks", []) if item.get("score", 0) > 0),
        "suspiciousFileCount": len(evidence.get("suspiciousFiles", [])),
        "incidentCount": len(incidents),
        "incidentRiskCounts": risk_counts,
        "readOnlyActions": [
            "Collected process metadata",
            "Collected network connection metadata",
            "Read startup folders",
            "Read registry autorun keys",
            "Queried scheduled tasks",
            "Summarized event logs",
            "Collected suspicious file metadata and hashes",
            "Wrote JSON report",
        ],
        "disabledActions": [
            "quarantine",
            "process termination",
            "file deletion",
            "file move",
            "file restore",
            "registry edit",
            "startup cleanup",
            "recovery",
        ],
    }


def run_scan(scan_id: str, request: ScanRequest) -> None:
    try:
        update_scan(scan_id, status="running", progress=5, phase="initializing")
        if READ_ONLY_MODE and request.auto_quarantine:
            request.auto_quarantine = False

        evidence: Dict[str, Any] = {}

        update_scan(scan_id, progress=15, phase="network_connection_analysis")
        evidence["networkConnections"] = collect_network_connections()

        update_scan(scan_id, progress=30, phase="process_analysis")
        evidence["processes"] = collect_processes(evidence["networkConnections"])

        update_scan(scan_id, progress=42, phase="registry_autorun_reading")
        evidence["registryAutoruns"] = read_registry_autoruns()

        update_scan(scan_id, progress=52, phase="startup_entries_detection")
        evidence["startupEntries"] = collect_startup_entries(request.hash_files, request.hash_limit_bytes)

        update_scan(scan_id, progress=62, phase="scheduled_tasks_detection")
        evidence["scheduledTasks"] = collect_scheduled_tasks()

        update_scan(scan_id, progress=74, phase="event_log_summaries")
        evidence["eventLogSummaries"] = collect_event_log_summaries(request.event_log_hours)

        update_scan(scan_id, progress=86, phase="suspicious_files_metadata")
        evidence["suspiciousFiles"] = collect_suspicious_files(
            request.scan_paths,
            request.hash_files,
            request.hash_limit_bytes,
            request.max_file_findings,
        )

        update_scan(scan_id, progress=94, phase="incident_correlation")
        incidents = correlate_incidents(evidence)
        result = {
            "scanId": scan_id,
            "readOnlyMode": READ_ONLY_MODE,
            "autoQuarantine": False,
            "startedAt": _scan_states[scan_id].startedAt,
            "completedAt": utc_now(),
            "host": {
                "hostname": socket.gethostname(),
                "platform": os.name,
            },
            "request": model_to_dict(request),
            "summary": summarize(evidence, incidents),
            "evidence": evidence,
            "incidents": incidents,
        }

        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        result_path = RESULTS_DIR / f"{scan_id}.json"
        with open(result_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, default=str)

        update_scan(scan_id, status="completed", progress=100, phase="completed",
                    result_path=str(result_path), completed=True)
    except Exception as exc:
        update_scan(scan_id, status="failed", progress=100, phase="failed", error=str(exc), completed=True)


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "readOnlyMode": READ_ONLY_MODE,
        "service": "dfir-agent-readonly",
        "timestamp": utc_now(),
    }


@app.post("/scan/start")
def start_scan(request: ScanRequest) -> Dict[str, Any]:
    scan_id = str(uuid.uuid4())
    state = ScanState(
        scanId=scan_id,
        status="queued",
        readOnlyMode=READ_ONLY_MODE,
        progress=0,
        phase="queued",
        startedAt=utc_now(),
        updatedAt=utc_now(),
    )
    with _scan_lock:
        _scan_states[scan_id] = state

    worker = threading.Thread(target=run_scan, args=(scan_id, request), daemon=True)
    worker.start()
    return model_to_dict(state)


@app.get("/scan/status/{scanId}")
def scan_status(scanId: str) -> Dict[str, Any]:
    with _scan_lock:
        state = _scan_states.get(scanId)
    if not state:
        result_path = RESULTS_DIR / f"{scanId}.json"
        if result_path.exists():
            return {
                "scanId": scanId,
                "status": "completed",
                "readOnlyMode": READ_ONLY_MODE,
                "progress": 100,
                "phase": "completed",
                "resultPath": str(result_path),
            }
        raise HTTPException(status_code=404, detail="scanId not found")
    return model_to_dict(state)


@app.get("/scan/results/{scanId}")
def scan_results(scanId: str) -> Dict[str, Any]:
    with _scan_lock:
        state = _scan_states.get(scanId)
    result_path = Path(state.resultPath) if state and state.resultPath else RESULTS_DIR / f"{scanId}.json"
    if not result_path.exists():
        raise HTTPException(status_code=404, detail="scan results not found")
    with open(result_path, "r", encoding="utf-8") as handle:
        return json.load(handle)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("dfir_agent_readonly:app", host="127.0.0.1", port=8765, reload=False)
