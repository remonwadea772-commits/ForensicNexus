"""
Windows DFIR Security Scanner - Professional Edition
Complete DFIR Pipeline with Quarantine, Recovery & Postmortem
Author: Security Analysis Tool
Version: 4.3 - Professional DFIR Suite (Production Ready)
"""

import os
import sys
import json
import platform
import hashlib
import psutil
import winreg
import socket
import shutil
import stat
import time
import threading
import re
import logging
import ipaddress
from datetime import datetime, timedelta
import subprocess
from pathlib import Path
import ctypes
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import signal
from typing import Optional, List, Dict, Any

# =========================
# Baseline Learning
# =========================
BASELINE_FILE = "baseline.json"

def create_baseline():
    """Create a baseline of normal system processes"""
    baseline = []
    
    try:
        for proc in psutil.process_iter(['name', 'exe', 'pid']):
            try:
                # 🔥 Skip system core processes when creating baseline
                if proc.pid < 10 or proc.name() in ["System Idle Process", "System"]:
                    continue
                    
                proc_info = {
                    'name': proc.name(),
                    'exe': proc.exe() if proc.exe() else '',
                    'pid': proc.pid,
                    'timestamp': datetime.now().isoformat()
                }
                baseline.append(proc_info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        with open(BASELINE_FILE, "w") as f:
            json.dump(baseline, f, indent=4)
        
        logger.info(f"Baseline created with {len(baseline)} processes")
        print(ColorOutput.GREEN + "[+] Baseline Created Successfully" + ColorOutput.RESET)
        print(ColorOutput.YELLOW + "[!] IMPORTANT: Verify baseline contains only trusted processes!" + ColorOutput.RESET)
        return True
    except Exception as e:
        logger.error(f"Error creating baseline: {str(e)}")
        return False

def check_against_baseline(proc_name, proc_exe=None):
    """Check if a process is new (not in baseline)"""
    if not os.path.exists(BASELINE_FILE):
        return False
    
    try:
        with open(BASELINE_FILE, "r") as f:
            baseline = json.load(f)
        
        baseline_names = set()
        for item in baseline:
            if isinstance(item, dict):
                baseline_names.add(item.get('name', '').lower())
            else:
                baseline_names.add(item.lower())
        
        if proc_name.lower() in baseline_names:
            return False
        
        system_processes = {'svchost.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 
                           'lsass.exe', 'winlogon.exe', 'smss.exe', 'system', 'system idle process'}
        
        if proc_name.lower() in system_processes:
            return False
            
        return True
    except Exception as e:
        logger.error(f"Error checking baseline: {str(e)}")
        return False

# =========================
# Attack Chain Builder
# =========================
def build_process_chain(proc):
    """Build parent-child process chain for attack reconstruction"""
    chain = []
    current = proc
    
    try:
        while current:
            try:
                chain.append(f"{current.name()} (PID: {current.pid})")
                current = current.parent()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break
    except Exception as e:
        logger.debug(f"Error building process chain: {str(e)}")
    
    return " -> ".join(chain) if chain else "Unknown"

# =========================
# Behavioral Scoring Engine (Enhanced)
# =========================
def calculate_behavior_score(proc, external_connection=False):
    """
    Advanced behavioral scoring engine
    Returns score from 0-15 based on multiple factors
    """
    score = 0
    
    try:
        # 🔥 Skip system core processes
        if proc.pid < 10 or proc.name() in ["System Idle Process", "System"]:
            return 0
        
        try:
            proc.cpu_percent(interval=0.1)
            cpu = proc.cpu_percent(interval=0)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            cpu = 0
        
        if cpu > 80:
            score += 3
        elif cpu > 60:
            score += 2
        elif cpu > 40:
            score += 1
        
        try:
            memory = proc.memory_percent()
            if memory > 60:
                score += 3
            elif memory > 40:
                score += 2
            elif memory > 20:
                score += 1
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        
        try:
            path = proc.exe()
            if path:
                path_lower = path.lower()
                
                if any(sus_dir.lower() in path_lower for sus_dir in ['temp', 'appdata', 'programdata']):
                    score += 3
                
                if 'users' in path_lower and not 'program files' in path_lower:
                    score += 2
                
                if 'windows\\system32' in path_lower:
                    score -= 2
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        
        # 🔥 Network activity - only add if not system path
        if external_connection:
            try:
                path = proc.exe()
                if path and not is_system_path(path):
                    score += 4
                else:
                    # System process with external connection - still suspicious but less
                    score += 2
            except:
                score += 2
        
        try:
            parent = proc.parent()
            if parent:
                try:
                    parent_name = parent.name().lower()
                    suspicious_parents = ['powershell.exe', 'cmd.exe', 'wscript.exe', 
                                         'cscript.exe', 'mshta.exe', 'rundll32.exe']
                    
                    if parent_name in suspicious_parents:
                        score += 3
                        
                        if check_against_baseline(parent_name):
                            score += 2
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    pass
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        
        try:
            threads = proc.num_threads()
            if threads > 100:
                score += 3
            elif threads > 50:
                score += 2
            elif threads > 20:
                score += 1
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        
        try:
            proc_name = proc.name()
            proc_exe = None
            try:
                proc_exe = proc.exe()
            except:
                pass
                
            if check_against_baseline(proc_name, proc_exe):
                score += 4
                logger.debug(f"New process detected: {proc_name}")
        except:
            pass
        
        score = max(0, score)
        
    except Exception as e:
        logger.debug(f"Error calculating behavior score: {str(e)}")
    
    return score

# =========================
# Enhanced External IP Detection
# =========================
def is_external_ip(ip):
    """Proper IP address detection using ipaddress module"""
    try:
        if not ip or ip in ['0.0.0.0', '::', '*']:
            return False
        
        ip_obj = ipaddress.ip_address(ip)
        
        if (ip_obj.is_private or 
            ip_obj.is_loopback or 
            ip_obj.is_multicast or 
            ip_obj.is_link_local or 
            ip_obj.is_unspecified):
            return False
        
        return True
    except ValueError:
        return False
    except Exception as e:
        logger.debug(f"Error checking IP {ip}: {str(e)}")
        return False

# =========================
# System Process Protection
# =========================
def is_system_critical_process(proc):
    """Check if process is system-critical and should not be quarantined"""
    try:
        proc_name = proc.name().lower()
        critical_processes = ['wininit.exe', 'csrss.exe', 'smss.exe', 'services.exe', 
                             'lsass.exe', 'winlogon.exe', 'system', 'system idle process']
        
        if proc_name in critical_processes:
            return True
        
        try:
            proc_path = proc.exe()
            if proc_path and '\\windows\\system32\\' in proc_path.lower():
                if is_microsoft_signed(proc_path):
                    return True
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
            
        return False
    except:
        return False

def is_system_file_safe(file_path):
    """Comprehensive system file safety check"""
    try:
        if not file_path or not os.path.exists(file_path):
            return False
        
        file_path_lower = file_path.lower()
        
        system_dirs = [
            'c:\\windows\\system32',
            'c:\\windows\\syswow64',
            'c:\\windows\\microsoft.net',
            'c:\\program files',
            'c:\\program files (x86)',
            'c:\\windows\\winsxs'
        ]
        
        for sys_dir in system_dirs:
            if file_path_lower.startswith(sys_dir):
                if is_microsoft_signed(file_path):
                    logger.debug(f"System file detected (signed): {file_path}")
                    return True
                else:
                    logger.warning(f"Unsigned file in system directory: {file_path}")
                    return False
        
        return False
    except Exception as e:
        logger.error(f"Error checking system file safety: {str(e)}")
        return False

# =========================
# Advanced Quarantine
# =========================
def quarantine_process(proc):
    """
    Enhanced quarantine with system protection
    1. Check if system-critical
    2. Kill process
    3. Calculate hash
    4. Move to quarantine
    5. Remove permissions
    6. Log everything
    """
    try:
        if is_system_critical_process(proc):
            logger.warning(f"Blocked quarantine of system-critical process: {proc.name()} (PID: {proc.pid})")
            log_event("QUARANTINE_BLOCKED", f"System process: {proc.name()}", "quarantine")
            return {
                "status": "blocked",
                "reason": "System-critical process",
                "process_name": proc.name(),
                "pid": proc.pid
            }
        
        try:
            file_path = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            file_path = None
            
        if not file_path or not os.path.exists(file_path):
            logger.warning(f"Cannot quarantine: executable not found for PID {proc.pid}")
            return None
        
        if is_system_file_safe(file_path):
            logger.warning(f"Blocked quarantine of system file: {file_path}")
            log_event("QUARANTINE_BLOCKED", f"System file: {file_path}", "quarantine")
            return {
                "status": "blocked",
                "reason": "System file",
                "file_path": file_path,
                "process_name": proc.name(),
                "pid": proc.pid
            }
        
        file_hash = calculate_file_hash(file_path)
        if not file_hash:
            file_hash = hashlib.md5(str(time.time()).encode()).hexdigest()[:16]
        
        logger.warning(f"Terminating process: {proc.name()} (PID: {proc.pid})")
        try:
            proc.terminate()
            
            try:
                proc.wait(timeout=5)
            except psutil.TimeoutExpired:
                logger.warning(f"Force killing process: {proc.name()} (PID: {proc.pid})")
                proc.kill()
        except (psutil.AccessDenied, psutil.NoSuchProcess) as e:
            logger.error(f"Failed to terminate process: {str(e)}")
            return {
                "status": "error",
                "reason": f"Failed to terminate: {str(e)}",
                "process_name": proc.name(),
                "pid": proc.pid
            }
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = re.sub(r'[^\w\-_\. ]', '_', os.path.basename(file_path))
        quarantine_filename = f"quarantine_{timestamp}_{file_hash[:8]}_{safe_name}.bin"
        quarantine_path = os.path.join(QUARANTINE_DIR, quarantine_filename)
        
        shutil.move(file_path, quarantine_path)
        logger.info(f"File moved to quarantine: {quarantine_path}")
        
        os.chmod(quarantine_path, stat.S_IREAD)
        
        attack_chain = build_process_chain(proc)
        
        log_event("QUARANTINED", f"{proc.name()} (PID: {proc.pid}) -> {quarantine_path}", "quarantine")
        if attack_chain:
            log_event("ATTACK_CHAIN", attack_chain, "quarantine")
        
        return {
            "status": "success",
            "process_name": proc.name(),
            "pid": proc.pid,
            "original_path": file_path,
            "quarantine_path": quarantine_path,
            "hash": file_hash,
            "attack_chain": attack_chain,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Quarantine failed for PID {proc.pid}: {str(e)}")
        log_event("QUARANTINE_FAILED", f"PID {proc.pid}: {str(e)}", "quarantine")
        return None

# =========================
# Persistence Detection
# =========================
def check_registry_run_keys():
    """Check registry run keys for persistence mechanisms"""
    suspicious = []
    
    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    
    for hive, key_path in run_keys:
        try:
            with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        
                        if is_executable_path(str(value)) and not is_system_path(str(value)):
                            suspicious.append({
                                'name': name,
                                'value': value,
                                'path': key_path,
                                'hive': 'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'
                            })
                            log_event("PERSISTENCE_REGISTRY", f"{name} -> {value}", "persistence")
                    except:
                        continue
        except:
            continue
    
    return suspicious


def check_startup_folder():
    """Check startup folder for persistence mechanisms"""
    items = []
    
    startup_paths = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    ]
    
    for startup_path in startup_paths:
        if os.path.exists(startup_path):
            for file in os.listdir(startup_path):
                full_path = os.path.join(startup_path, file)
                if os.path.isfile(full_path):
                    items.append({
                        'name': file,
                        'path': full_path,
                        'location': startup_path
                    })
                    log_event("PERSISTENCE_STARTUP", f"{file} in {startup_path}", "persistence")
    
    return items

# =========================
# Incident Summary AI Engine
# =========================
def generate_incident_summary(incidents, recovery_results, scan_summary):
    """Generate professional incident summary with root cause, entry point, and recommendations"""
    if not incidents:
        return {
            "summary": "No security incidents detected during this scan.",
            "status": "CLEAN",
            "recommendations": ["Maintain current security posture."]
        }
    
    critical_incidents = [i for i in incidents if i.get("severity") == "CRITICAL"]
    high_incidents = [i for i in incidents if i.get("severity") == "HIGH"]
    
    primary_incident = None
    if critical_incidents:
        primary_incident = critical_incidents[0]
        severity = "CRITICAL"
    elif high_incidents:
        primary_incident = high_incidents[0]
        severity = "HIGH"
    else:
        primary_incident = incidents[0]
        severity = "MEDIUM"
    
    incident_type = primary_incident.get("type", "Unknown")
    evidence = primary_incident.get("evidence", {})
    
    root_cause = "Unknown"
    entry_point = "Unknown"
    
    if "process" in evidence:
        proc = evidence["process"]
        root_cause = f"Suspicious process detected: {proc.get('name', 'Unknown')}"
        entry_point = f"Process execution from {proc.get('exe', 'Unknown location')}"
    elif "scheduled_task" in evidence:
        task = evidence["scheduled_task"]
        root_cause = f"Malicious scheduled task: {task.get('TaskName', 'Unknown')}"
        entry_point = "Task scheduler persistence mechanism"
    elif "registry_entry" in evidence:
        reg = evidence["registry_entry"]
        root_cause = f"Suspicious registry persistence: {reg.get('name', 'Unknown')}"
        entry_point = "Registry run key modification"
    elif "startup_item" in evidence:
        startup = evidence["startup_item"]
        root_cause = f"Suspicious startup item: {startup.get('name', 'Unknown')}"
        entry_point = "Startup folder persistence"
    elif "service" in evidence:
        svc = evidence["service"]
        root_cause = f"Suspicious Windows service: {svc.get('service_name', 'Unknown')}"
        entry_point = "Service installation/ modification"
    
    containment = "PARTIAL"
    if recovery_results.get("integrity_check", {}).get("passed"):
        containment = "FULL"
    elif recovery_results.get("actions_taken"):
        containment = "PARTIAL"
    else:
        containment = "NONE"
    
    summary_text = f"""
INCIDENT SUMMARY REPORT
{'='*50}

SEVERITY: {severity}
INCIDENT TYPE: {incident_type}
ROOT CAUSE: {root_cause}
ENTRY POINT: {entry_point}
CONTAINMENT STATUS: {containment}

DETAILED ANALYSIS:
The system was found to be compromised with {len(incidents)} security incidents detected.
The primary threat is a {incident_type.lower()} with {severity} severity level.
{root_cause} was identified as the root cause, with initial entry through {entry_point}.

CONTAINMENT ACTIONS:
"""
    if recovery_results.get("actions_taken"):
        for action in recovery_results.get("actions_taken", [])[:3]:
            summary_text += f"  • {action}\n"
    else:
        summary_text += "  • No automated containment actions were taken.\n"
    
    if recovery_results.get("integrity_check", {}).get("passed"):
        summary_text += "  • System integrity verification PASSED after cleanup.\n"
    else:
        summary_text += "  • System integrity verification FAILED - manual intervention required.\n"
    
    summary_text += f"""
RECOMMENDATIONS:
"""
    if severity == "CRITICAL":
        summary_text += """  • IMMEDIATE: Isolate the affected system from the network
  • URGENT: Perform full forensic analysis of quarantined files
  • CRITICAL: Reset all credentials used on this system
  • HIGH: Review and block any suspicious outbound connections
"""
    elif severity == "HIGH":
        summary_text += """  • HIGH: Schedule immediate maintenance window for investigation
  • MEDIUM: Review all persistence mechanisms
  • MEDIUM: Monitor system for any recurring suspicious activity
"""
    else:
        summary_text += """  • LOW: Review findings during next maintenance window
  • LOW: Update security policies based on lessons learned
"""
    
    return {
        "summary": summary_text,
        "severity": severity,
        "root_cause": root_cause,
        "entry_point": entry_point,
        "containment": containment,
        "incident_count": len(incidents)
    }

# =========================
# Quarantine Directory Setup
# =========================
QUARANTINE_DIR = r"C:\ForensicNexus\quarantine"
RECOVERY_LOG_DIR = r"C:\ForensicNexus\recovery"
TIMELINE_DIR = r"C:\ForensicNexus\timeline"

for dir_path in [QUARANTINE_DIR, RECOVERY_LOG_DIR, TIMELINE_DIR]:
    os.makedirs(dir_path, exist_ok=True)

# =========================
# Timeline for Postmortem
# =========================
TIMELINE = []

def log_event(event_type: str, details: str, source: str = "system"):
    """Log an event to the global timeline for postmortem analysis"""
    event = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "details": details,
        "source": source
    }
    TIMELINE.append(event)
    
    timeline_file = os.path.join(TIMELINE_DIR, f"timeline_{datetime.now().strftime('%Y%m%d')}.json")
    try:
        with open(timeline_file, 'a') as f:
            f.write(json.dumps(event) + "\n")
    except:
        pass
    
    return event

# Configure logging
LOG_DIR = r"C:\ForensicNexus\logs"
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, f'dfir_{datetime.now().strftime("%Y%m%d")}.log')),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("ForensicNexus")

# =========================
# System Safety Constants
# =========================

SYSTEM_SAFE_PATHS = [
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata\\microsoft",
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\microsoft.net",
]

TRUSTED_PUBLISHERS = [
    'Microsoft Corporation',
    'Microsoft Windows',
    'Microsoft Windows Publisher',
    'Microsoft Windows Component Publisher',
    'Microsoft Windows Hardware Compatibility Publisher',
    'Microsoft Corporation - Windows',
    'Microsoft Corporation - Windows Components',
]

def is_system_path(path: str) -> bool:
    """Check if a path is in system-protected locations"""
    if not path or not isinstance(path, str):
        return False
    
    try:
        path_lower = path.lower()
        for safe in SYSTEM_SAFE_PATHS:
            if path_lower.startswith(safe):
                logger.debug(f"System path detected: {path}")
                return True
    except:
        pass
    return False

def is_executable_path(path: str) -> bool:
    """Check if a path points to an executable or script file"""
    if not path or not isinstance(path, str):
        return False
    
    executable_extensions = r"\.(exe|bat|ps1|cmd|vbs|js|jar|dll|sys|scr|com)$"
    return bool(re.search(executable_extensions, path.lower()))

def is_executable_file(path: str) -> bool:
    """Check if a path points to an actual executable file (exists and is file)"""
    if not path:
        return False
    
    path = path.strip('"').strip("'")
    
    if not os.path.isfile(path):
        return False
    
    return is_executable_path(path)

def is_microsoft_signed(file_path: str) -> bool:
    """Check if file is digitally signed by Microsoft"""
    try:
        if not os.path.exists(file_path):
            return False
            
        result = subprocess.run(
            ["powershell", "-Command", 
             f"try {{ (Get-AuthenticodeSignature '{file_path}').SignerCertificate.Subject }} catch {{ $null }}"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0 and result.stdout.strip():
            signer = result.stdout.strip()
            for trusted in TRUSTED_PUBLISHERS:
                if trusted.lower() in signer.lower():
                    logger.info(f"Microsoft signed file detected: {file_path} (signed by {signer})")
                    return True
    except Exception as e:
        logger.debug(f"Error checking signature for {file_path}: {str(e)}")
    
    return False

def calculate_file_hash(filepath: str, algorithm='sha256') -> Optional[str]:
    """Calculate hash of a file with timeout"""
    try:
        hash_obj = hashlib.new(algorithm)
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                hash_obj.update(chunk)
        return hash_obj.hexdigest()
    except Exception as e:
        logger.error(f"Error calculating hash for {filepath}: {str(e)}")
        return None

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def collect_device_info(scan_mode: str = "Not returned", started_at: datetime = None, read_only: bool = True):
    """Collect real Windows device and scan metadata for dashboard/report."""
    started_at = started_at or datetime.now()

    hostname = socket.gethostname() or "Not returned"
    username = os.getenv("USERNAME") or "Not returned"
    user_domain = os.getenv("USERDOMAIN") or "Not returned"
    computer_name = os.getenv("COMPUTERNAME") or hostname

    if username != "Not returned" and user_domain != "Not returned":
        full_user = f"{user_domain}\\{username}"
    elif username != "Not returned":
        full_user = username
    else:
        full_user = "Not returned"

    device_info = {
        "deviceName": computer_name,
        "hostname": hostname,
        "username": username,
        "userDomain": user_domain,
        "fullUser": full_user,
        "os": "Not returned",
        "osVersion": "Not returned",
        "osBuild": "Not returned",
        "architecture": platform.machine() or "Not returned",
        "processor": platform.processor() or "Not returned",
        "pythonVersion": platform.python_version(),
        "scanMode": scan_mode or "Not returned",
        "isAdmin": is_admin(),
        "readOnlyMode": bool(read_only),
        "startedAt": started_at.isoformat(),
        "completedAt": None,
        "durationSeconds": None,
        "durationText": "Not returned",
    }

    try:
        device_info["os"] = platform.platform() or device_info["os"]
        device_info["osVersion"] = platform.version() or device_info["osVersion"]
    except Exception:
        pass

    try:
        ps_command = (
            "Get-CimInstance Win32_OperatingSystem | "
            "Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime | "
            "ConvertTo-Json"
        )
        result = subprocess.run(
            ["powershell", "-Command", ps_command],
            capture_output=True,
            text=True,
            timeout=8,
        )

        if result.returncode == 0 and result.stdout.strip():
            os_data = json.loads(result.stdout)
            if isinstance(os_data, dict):
                caption = os_data.get("Caption")
                version = os_data.get("Version")
                build = os_data.get("BuildNumber")
                os_arch = os_data.get("OSArchitecture")
                last_boot = os_data.get("LastBootUpTime")

                if caption:
                    device_info["os"] = caption
                if version:
                    device_info["osVersion"] = version
                if build:
                    device_info["osBuild"] = str(build)
                    if version:
                        device_info["osVersion"] = f"{version} Build {build}"
                if os_arch:
                    device_info["architecture"] = os_arch
                if last_boot:
                    device_info["lastBootUpTime"] = last_boot
    except Exception as e:
        logger.debug(f"Error collecting OS device info: {str(e)}")

    try:
        total_ram_gb = round(psutil.virtual_memory().total / (1024 ** 3), 2)
        device_info["totalMemoryGB"] = total_ram_gb
    except Exception:
        pass

    try:
        device_info["cpuCores"] = psutil.cpu_count(logical=True)
    except Exception:
        pass

    return device_info


def normalize_timestamp_value(value):
    """Return a clean ISO-like timestamp string when Windows/psutil returned one."""
    if value is None:
        return None

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, (int, float)):
        try:
            if value > 0:
                return datetime.fromtimestamp(value).isoformat()
        except Exception:
            return None

    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or cleaned.lower() in {"unknown", "n/a", "none", "null", "not returned", "not returned by agent"}:
            return None

        # PowerShell ConvertTo-Json sometimes returns /Date(1710000000000)/
        match = re.search(r"/Date\((\d+)\)/", cleaned)
        if match:
            try:
                return datetime.fromtimestamp(int(match.group(1)) / 1000).isoformat()
            except Exception:
                return cleaned

        return cleaned

    return None


def find_evidence_timestamp(record):
    """Find the best event time from common scanner fields."""
    if not isinstance(record, dict):
        return None, "missing"

    direct_fields = [
        ("timestamp", "event_time"),
        ("time", "event_time"),
        ("TimeCreated", "event_time"),
        ("timeCreated", "event_time"),
        ("eventTime", "event_time"),
        ("create_time", "process_create_time"),
        ("created", "file_created_time"),
        ("createdAt", "created_time"),
        ("creationTime", "creation_time"),
        ("CreationTime", "creation_time"),
        ("modified", "file_modified_time"),
        ("modifiedTime", "modified_time"),
        ("LastRunTime", "scheduled_task_last_run_time"),
        ("lastRunTime", "scheduled_task_last_run_time"),
        ("LastRun", "scheduled_task_last_run_time"),
        ("lastRun", "scheduled_task_last_run_time"),
        ("NextRunTime", "scheduled_task_next_run_time"),
        ("nextRunTime", "scheduled_task_next_run_time"),
        ("Date", "task_or_event_date"),
        ("quarantine_time", "quarantine_time"),
        ("generated_at", "generated_time"),
        ("completedAt", "scan_completed_time"),
        ("startedAt", "scan_started_time"),
        ("collectedAt", "collected_at"),
        ("collected_at", "collected_at"),
    ]

    for key, kind in direct_fields:
        value = normalize_timestamp_value(record.get(key))
        if value:
            return value, kind

    # Normalized evidence stores original object inside data.
    nested = record.get("data")
    if isinstance(nested, dict):
        return find_evidence_timestamp(nested)

    return None, "missing"


def add_evidence_time(record, collected_at=None):
    """Attach timestamp, timestampType, and collectedAt to one evidence record without overwriting real event time."""
    if not isinstance(record, dict):
        return record

    collected_at = collected_at or datetime.now().isoformat()
    event_time, event_type = find_evidence_timestamp(record)

    if not record.get("collectedAt"):
        record["collectedAt"] = collected_at

    if event_time:
        record["timestamp"] = event_time
        record["timestampType"] = event_type
        record["timeConfidence"] = "high" if event_type not in {"collected_at", "missing"} else "medium"
    else:
        record["timestamp"] = collected_at
        record["timestampType"] = "collected_at"
        record["timeConfidence"] = "medium"
        record["timestampNote"] = "Windows did not return a specific event time for this record; this is the scan collection time."

    return record


def stamp_evidence_collection(value, collected_at=None):
    """Recursively add display-ready timestamps to evidence returned to the dashboard/report."""
    if isinstance(value, list):
        return [stamp_evidence_collection(item, collected_at) for item in value]

    if isinstance(value, dict):
        add_evidence_time(value, collected_at)
        for key, child in list(value.items()):
            if isinstance(child, (list, dict)):
                value[key] = stamp_evidence_collection(child, collected_at)
        return value

    return value


def stamp_all_findings_timestamps(findings, scan_collected_at=None):
    """Apply timestamp normalization to all evidence groups in self.all_findings."""
    collected_at = scan_collected_at or datetime.now().isoformat()
    if not isinstance(findings, dict):
        return findings

    for key, value in list(findings.items()):
        if isinstance(value, (list, dict)):
            findings[key] = stamp_evidence_collection(value, collected_at)
    return findings

class ColorOutput:
    """Handle colored console output"""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

    @staticmethod
    def print_header(text):
        print(f"\n{ColorOutput.BOLD}{ColorOutput.CYAN}{'='*80}{ColorOutput.RESET}")
        print(f"{ColorOutput.BOLD}{ColorOutput.CYAN}{text.center(80)}{ColorOutput.RESET}")
        print(f"{ColorOutput.BOLD}{ColorOutput.CYAN}{'='*80}{ColorOutput.RESET}\n")
        logger.info(f"HEADER: {text}")
        log_event("HEADER", text, "system")

    @staticmethod
    def print_success(text):
        print(f"{ColorOutput.GREEN}[+] {text}{ColorOutput.RESET}")
        logger.info(f"SUCCESS: {text}")
        log_event("SUCCESS", text, "system")

    @staticmethod
    def print_warning(text):
        print(f"{ColorOutput.YELLOW}[!] {text}{ColorOutput.RESET}")
        logger.warning(f"WARNING: {text}")
        log_event("WARNING", text, "system")

    @staticmethod
    def print_error(text):
        print(f"{ColorOutput.RED}[-] {text}{ColorOutput.RESET}")
        logger.error(f"ERROR: {text}")
        log_event("ERROR", text, "system")

    @staticmethod
    def print_info(text):
        print(f"{ColorOutput.BLUE}[*] {text}{ColorOutput.RESET}")
        logger.info(f"INFO: {text}")
        log_event("INFO", text, "system")

    @staticmethod
    def print_critical(text):
        print(f"{ColorOutput.BOLD}{ColorOutput.RED}[!!!] CRITICAL: {text}{ColorOutput.RESET}")
        logger.critical(f"CRITICAL: {text}")
        log_event("CRITICAL", text, "system")


class SuspiciousIndicators:
    """Database of suspicious indicators"""
    
    SUSPICIOUS_PROCESS_NAMES = [
        'mimikatz', 'psexec', 'procdump', 'pwdump', 'wce.exe',
        'gsecdump', 'fgdump', 'cachedump', 'nircmd', 'quarks',
        'cobalt', 'meterpreter', 'metasploit', 'empire', 'covenant',
        'netcat', 'nc.exe', 'ncat', 'cryptcat', 'socat',
        'powercat', 'invoke-', 'sharphound', 'bloodhound', 'rubeus',
        'seatbelt', 'lazagne', 'keethief', 'nanodump', 'sharpview',
        'keylogger', 'logger', 'stealer', 'dumper', 'grabber'
    ]
    
    SUSPICIOUS_DIRECTORIES = [
        r'C:\Windows\Temp',
        r'C:\Users\Public',
        r'C:\ProgramData',
        r'C:\Windows\Tasks',
        r'C:\Temp',
        r'%APPDATA%\Local\Temp',
        r'%TEMP%',
    ]
    
    SUSPICIOUS_EXTENSIONS = [
        '.vbs', '.bat', '.cmd', '.ps1', '.psm1', '.psd1',
        '.exe', '.dll', '.scr', '.com', '.pif', '.hta',
        '.js', '.jse', '.wsf', '.wsh', '.msi', '.cpl'
    ]
    
    PERSISTENCE_REGISTRY_KEYS = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"),
    ]
    
    SUSPICIOUS_PORTS = [
        4444, 5555, 6666, 7777, 8888, 9999,
        31337, 12345, 54321,
        1337, 1338, 1339,
        6667, 6668, 6669,
    ]
    
    LEGITIMATE_WINDOWS_PATHS = [
        r'C:\Windows\System32',
        r'C:\Windows\SysWOW64',
        r'C:\Windows\WinSxS',
    ]
    
    SAFE_SYSTEM_PATHS = SYSTEM_SAFE_PATHS


class WhitelistManager:
    """Manage whitelisted files and signatures"""
    
    def __init__(self):
        self.whitelist_hashes = self._load_whitelist_hashes()
        self.trusted_publishers = TRUSTED_PUBLISHERS
        logger.info("WhitelistManager initialized")
        
    def _load_whitelist_hashes(self):
        """Load whitelisted file hashes"""
        return {}
    
    def is_hash_whitelisted(self, file_hash):
        """Check if file hash is whitelisted"""
        return file_hash in self.whitelist_hashes
    
    def add_to_whitelist(self, file_hash, reason="manual"):
        """Add hash to whitelist"""
        self.whitelist_hashes[file_hash] = reason
        logger.info(f"Added hash to whitelist: {file_hash[:16]}... (reason: {reason})")
        return True
    
    def verify_digital_signature(self, file_path):
        """Check if file has valid digital signature from trusted publisher"""
        try:
            ps_command = f"""
            $signature = Get-AuthenticodeSignature -FilePath '{file_path}'
            if ($signature.Status -eq 'Valid') {{
                $signature.SignerCertificate.Subject
            }} else {{
                $null
            }}
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0 and result.stdout.strip():
                signer = result.stdout.strip()
                
                for trusted in self.trusted_publishers:
                    if trusted.lower() in signer.lower():
                        logger.info(f"File has valid signature from trusted publisher: {signer}")
                        return {
                            'signed': True,
                            'trusted': True,
                            'signer': signer
                        }
                
                logger.warning(f"File has valid signature but untrusted publisher: {signer}")
                return {
                    'signed': True,
                    'trusted': False,
                    'signer': signer
                }
            
            return {
                'signed': False,
                'trusted': False,
                'signer': None
            }
            
        except Exception as e:
            logger.error(f"Error verifying digital signature for {file_path}: {str(e)}")
            return {
                'signed': False,
                'trusted': False,
                'error': str(e)
            }


class RiskClassifier:
    """Convert analysis results into 3 risk levels: LOW / MEDIUM / HIGH with smart detection"""

    @staticmethod
    def classify_by_score(score: int, file_path: str = None):
        """Classify risk based on score and file path"""
        if file_path and is_system_path(file_path):
            logger.debug(f"System path detected, reducing risk for {file_path}")
            score = max(0, score - 30)
        
        # 🔥 Adjusted thresholds for better sensitivity
        if score >= 40:
            return "HIGH"
        elif score >= 15:  # Changed from 20 to 15 for better sensitivity
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def classify_boolean(is_suspicious: bool, critical=False, file_path: str = None):
        """Classify boolean indicators with path awareness"""
        if not is_suspicious:
            return "LOW"
        
        if file_path and is_system_path(file_path):
            logger.debug(f"System path detected, downgrading risk for {file_path}")
            return "MEDIUM"
        
        if critical:
            return "HIGH"
        return "MEDIUM"


# ====================================================
# QuarantineManager Class
# ====================================================

class QuarantineManager:
    """
    Professional quarantine system with:
    - File isolation
    - Permission removal
    - Hash tracking
    - Process termination
    - Metadata logging
    - System file protection
    """
    
    def __init__(self):
        self.quarantine_dir = QUARANTINE_DIR
        self.quarantine_log = os.path.join(self.quarantine_dir, "quarantine_log.json")
        self.quarantined_items = self._load_quarantine_log()
        logger.info(f"QuarantineManager initialized. Directory: {self.quarantine_dir}")
        log_event("QUARANTINE_INIT", f"Quarantine directory: {self.quarantine_dir}", "quarantine")
    
    def _load_quarantine_log(self):
        """Load existing quarantine log"""
        if os.path.exists(self.quarantine_log):
            try:
                with open(self.quarantine_log, 'r') as f:
                    return json.load(f)
            except:
                return []
        return []
    
    def _save_quarantine_log(self):
        """Save quarantine log"""
        try:
            with open(self.quarantine_log, 'w') as f:
                json.dump(self.quarantined_items, f, indent=4)
        except Exception as e:
            logger.error(f"Error saving quarantine log: {str(e)}")
    
    def kill_process_by_file(self, file_path: str) -> List[Dict]:
        """Terminate any process using the specified file"""
        terminated = []
        try:
            abs_file_path = os.path.abspath(file_path).lower()
            
            for proc in psutil.process_iter(['pid', 'name', 'exe']):
                try:
                    proc_exe = proc.exe()
                    if not proc_exe:
                        continue
                    
                    if os.path.abspath(proc_exe).lower() == abs_file_path:
                        proc_info = {
                            'pid': proc.pid,
                            'name': proc.name(),
                            'exe': proc_exe
                        }
                        
                        if is_system_critical_process(proc):
                            logger.warning(f"Skipping system-critical process: {proc.name()}")
                            continue
                        
                        logger.warning(f"Terminating process: {proc.name()} (PID: {proc.pid})")
                        proc.terminate()
                        
                        gone, alive = psutil.wait_procs([proc], timeout=5)
                        if proc in alive:
                            proc.kill()
                            logger.warning(f"Force killed process: {proc.name()} (PID: {proc.pid})")
                        
                        terminated.append(proc_info)
                        log_event("PROCESS_TERMINATED", f"{proc.name()} (PID: {proc.pid})", "quarantine")
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.TimeoutExpired):
                    continue
                    
        except Exception as e:
            logger.error(f"Error killing processes for {file_path}: {str(e)}")
            log_event("QUARANTINE_ERROR", f"Error terminating processes: {str(e)}", "quarantine")
        
        return terminated
    
    def quarantine_file(self, file_path: str, reason: str = "", risk_level: str = "HIGH") -> Dict:
        """
        Complete quarantine flow:
        1. Verify file exists
        2. Kill processes
        3. Calculate hash
        4. Move to quarantine
        5. Remove permissions
        6. Log metadata
        """
        log_event("QUARANTINE_START", f"Starting quarantine for: {file_path}", "quarantine")
        
        try:
            if not os.path.exists(file_path):
                error_msg = f"File not found: {file_path}"
                logger.error(error_msg)
                log_event("QUARANTINE_FAILED", error_msg, "quarantine")
                return {"status": "error", "message": error_msg}
            
            if os.path.isdir(file_path):
                error_msg = f"Cannot quarantine directory: {file_path}"
                logger.error(error_msg)
                log_event("QUARANTINE_FAILED", error_msg, "quarantine")
                return {"status": "error", "message": error_msg}
            
            if is_system_file_safe(file_path):
                error_msg = f"Cannot quarantine system file: {file_path}"
                logger.warning(error_msg)
                log_event("QUARANTINE_BLOCKED", error_msg, "quarantine")
                return {"status": "blocked", "message": error_msg, "reason": "System file protection"}
            
            if is_system_path(file_path):
                if is_microsoft_signed(file_path):
                    error_msg = f"Cannot quarantine Microsoft signed system file: {file_path}"
                    logger.warning(error_msg)
                    log_event("QUARANTINE_BLOCKED", error_msg, "quarantine")
                    return {"status": "blocked", "message": error_msg, "reason": "Microsoft signed"}
            
            terminated_processes = self.kill_process_by_file(file_path)
            
            file_hash = calculate_file_hash(file_path)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            original_name = os.path.basename(file_path)
            safe_name = re.sub(r'[^\w\-_\. ]', '_', original_name)
            quarantine_filename = f"{timestamp}_{file_hash[:8]}_{safe_name}"
            quarantine_path = os.path.join(self.quarantine_dir, quarantine_filename)
            
            shutil.move(file_path, quarantine_path)
            logger.info(f"File moved to quarantine: {quarantine_path}")
            
            os.chmod(quarantine_path, stat.S_IREAD)
            
            metadata = {
                "quarantine_id": str(uuid.uuid4()),
                "original_path": file_path,
                "quarantine_path": quarantine_path,
                "quarantine_time": datetime.now().isoformat(),
                "file_name": original_name,
                "file_hash": file_hash,
                "file_size": os.path.getsize(quarantine_path),
                "reason": reason,
                "risk_level": risk_level,
                "terminated_processes": terminated_processes,
                "status": "quarantined"
            }
            
            metadata_path = quarantine_path + ".meta.json"
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=4)
            
            self.quarantined_items.append(metadata)
            self._save_quarantine_log()
            
            logger.info(f"File quarantined successfully: {original_name} (hash: {file_hash[:16]}...)")
            log_event("QUARANTINE_SUCCESS", f"Quarantined: {original_name} - {reason}", "quarantine")
            
            if terminated_processes:
                log_event("PROCESSES_TERMINATED", f"Terminated {len(terminated_processes)} processes", "quarantine")
            
            return {
                "status": "success",
                "quarantine_id": metadata["quarantine_id"],
                "original_path": file_path,
                "quarantine_path": quarantine_path,
                "file_hash": file_hash,
                "terminated_processes": terminated_processes,
                "metadata": metadata
            }
            
        except Exception as e:
            logger.error(f"Quarantine failed for {file_path}: {str(e)}")
            log_event("QUARANTINE_ERROR", f"Error: {str(e)}", "quarantine")
            return {"status": "error", "message": str(e)}
    
    def restore_file(self, quarantine_path: str, original_path: str = None) -> Dict:
        """Restore a file from quarantine"""
        try:
            if not os.path.exists(quarantine_path):
                return {"status": "error", "message": "Quarantine file not found"}
            
            metadata_path = quarantine_path + ".meta.json"
            metadata = {}
            if os.path.exists(metadata_path):
                with open(metadata_path, 'r') as f:
                    metadata = json.load(f)
            
            restore_to = original_path or metadata.get('original_path')
            if not restore_to:
                restore_to = os.path.join(
                    os.path.dirname(quarantine_path),
                    "restored_" + os.path.basename(quarantine_path)
                )
            
            shutil.move(quarantine_path, restore_to)
            os.chmod(restore_to, stat.S_IWRITE | stat.S_IREAD)
            
            if os.path.exists(metadata_path):
                os.remove(metadata_path)
            
            self.quarantined_items = [item for item in self.quarantined_items 
                                      if item.get('quarantine_path') != quarantine_path]
            self._save_quarantine_log()
            
            logger.info(f"File restored from quarantine: {restore_to}")
            log_event("RESTORE_SUCCESS", f"Restored: {restore_to}", "recovery")
            
            return {
                "status": "success",
                "restored_path": restore_to,
                "metadata": metadata
            }
            
        except Exception as e:
            logger.error(f"Restore failed: {str(e)}")
            log_event("RESTORE_ERROR", f"Error: {str(e)}", "recovery")
            return {"status": "error", "message": str(e)}
    
    def get_quarantine_list(self) -> List[Dict]:
        """Get list of all quarantined files"""
        return self.quarantined_items
    
    def quarantine_multiple(self, file_paths: List[str], reason: str = "") -> List[Dict]:
        """Quarantine multiple files"""
        results = []
        for file_path in file_paths:
            result = self.quarantine_file(file_path, reason)
            results.append(result)
        
        log_event("MULTIPLE_QUARANTINE", f"Processed {len(file_paths)} files", "quarantine")
        return results


# ====================================================
# RecoveryManager Class
# ====================================================

class RecoveryManager:
    """
    Professional recovery system with:
    - Persistence cleanup
    - Registry verification
    - Startup cleanup
    - Service verification
    - System validation
    """
    
    def __init__(self):
        self.recovery_log_dir = RECOVERY_LOG_DIR
        self.recovery_actions = []
        logger.info("RecoveryManager initialized")
        log_event("RECOVERY_INIT", "Recovery manager initialized", "recovery")
    
    def check_startup_entries(self) -> List[Dict]:
        """Check all startup locations for suspicious entries"""
        suspicious = []
        
        startup_paths = [
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
        ]
        
        for path in startup_paths:
            if os.path.exists(path):
                for item in os.listdir(path):
                    full_path = os.path.join(path, item)
                    if os.path.isfile(full_path) and is_executable_path(full_path):
                        if not is_system_path(full_path):
                            suspicious.append({
                                "type": "startup_folder",
                                "path": full_path,
                                "name": item,
                                "location": path
                            })
        
        log_event("STARTUP_CHECK", f"Found {len(suspicious)} suspicious startup entries", "recovery")
        return suspicious
    
    def check_registry_run_keys(self) -> List[Dict]:
        """Check registry run keys for suspicious entries"""
        suspicious = []
        
        run_keys = [
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
        ]
        
        for hive, key_path in run_keys:
            try:
                key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        value_str = str(value).lower()
                        
                        if is_executable_path(value_str) and not is_system_path(value_str):
                            suspicious.append({
                                "type": "registry_run",
                                "name": name,
                                "value": value,
                                "path": key_path,
                                "hive": "HKLM" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU"
                            })
                        i += 1
                    except WindowsError:
                        break
                winreg.CloseKey(key)
            except:
                continue
        
        log_event("REGISTRY_CHECK", f"Found {len(suspicious)} suspicious registry entries", "recovery")
        return suspicious
    
    def check_services(self) -> List[Dict]:
        """Check for suspicious services"""
        suspicious = []
        
        try:
            for service in psutil.win_service_iter():
                try:
                    svc = service.as_dict()
                    binpath = svc.get("binpath", "")
                    
                    if binpath and not is_system_path(binpath) and is_executable_path(binpath):
                        if os.path.exists(binpath):
                            suspicious.append({
                                "type": "service",
                                "name": svc.get("name"),
                                "display_name": svc.get("display_name"),
                                "binpath": binpath,
                                "status": svc.get("status")
                            })
                except:
                    continue
        except:
            pass
        
        return suspicious
    
    def cleanup_startup(self, startup_items: List[Dict]) -> List[Dict]:
        """Remove suspicious startup items"""
        cleaned = []
        for item in startup_items:
            try:
                if item["type"] == "startup_folder" and os.path.exists(item["path"]):
                    quarantine_name = f"startup_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{os.path.basename(item['path'])}"
                    quarantine_path = os.path.join(QUARANTINE_DIR, quarantine_name)
                    shutil.move(item["path"], quarantine_path)
                    
                    cleaned.append({
                        "item": item,
                        "action": "quarantined",
                        "destination": quarantine_path
                    })
                    
                    log_event("STARTUP_CLEANUP", f"Removed startup item: {item['name']}", "recovery")
            except Exception as e:
                logger.error(f"Error cleaning startup {item.get('path')}: {str(e)}")
        
        return cleaned
    
    def cleanup_registry(self, registry_items: List[Dict]) -> List[Dict]:
        """Remove suspicious registry entries"""
        cleaned = []
        for item in registry_items:
            try:
                hive = winreg.HKEY_LOCAL_MACHINE if item["hive"] == "HKLM" else winreg.HKEY_CURRENT_USER
                key = winreg.OpenKey(hive, item["path"], 0, winreg.KEY_SET_VALUE)
                
                winreg.DeleteValue(key, item["name"])
                winreg.CloseKey(key)
                
                cleaned.append({
                    "item": item,
                    "action": "deleted"
                })
                
                log_event("REGISTRY_CLEANUP", f"Removed registry entry: {item['name']}", "recovery")
            except Exception as e:
                logger.error(f"Error cleaning registry {item.get('name')}: {str(e)}")
        
        return cleaned
    
    def verify_system_integrity(self) -> Dict:
        """Verify system integrity after cleanup"""
        verification = {
            "timestamp": datetime.now().isoformat(),
            "checks": {},
            "passed": True
        }
        
        critical_files = [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\lsass.exe",
            r"C:\Windows\System32\services.exe"
        ]
        
        for file_path in critical_files:
            exists = os.path.exists(file_path)
            if not exists:
                verification["passed"] = False
                verification["checks"][file_path] = "MISSING"
                log_event("INTEGRITY_FAIL", f"Critical file missing: {file_path}", "recovery")
            else:
                verification["checks"][file_path] = "OK"
        
        suspicious_running = []
        for proc in psutil.process_iter(['name', 'exe']):
            try:
                if proc.exe() and not is_system_path(proc.exe()):
                    if any(sus in proc.name().lower() for sus in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES):
                        suspicious_running.append(proc.name())
            except:
                continue
        
        if suspicious_running:
            verification["passed"] = False
            verification["suspicious_running"] = suspicious_running
            log_event("INTEGRITY_FAIL", f"Suspicious processes still running: {suspicious_running}", "recovery")
        
        return verification
    
    def perform_recovery(self, auto_mode: bool = True) -> Dict:
        """
        Complete recovery process:
        1. Check all persistence mechanisms
        2. Clean up suspicious entries
        3. Verify system integrity
        """
        log_event("RECOVERY_START", "Starting recovery phase", "recovery")
        results = {
            "timestamp": datetime.now().isoformat(),
            "actions_taken": [],
            "startup_cleanup": [],
            "registry_cleanup": [],
            "service_verification": [],
            "integrity_check": None
        }
        
        startup_items = self.check_startup_entries()
        if startup_items:
            logger.warning(f"Found {len(startup_items)} suspicious startup entries")
            if auto_mode:
                cleaned = self.cleanup_startup(startup_items)
                results["startup_cleanup"] = cleaned
                results["actions_taken"].append(f"Cleaned {len(cleaned)} startup entries")
        
        registry_items = self.check_registry_run_keys()
        if registry_items:
            logger.warning(f"Found {len(registry_items)} suspicious registry entries")
            if auto_mode:
                cleaned = self.cleanup_registry(registry_items)
                results["registry_cleanup"] = cleaned
                results["actions_taken"].append(f"Cleaned {len(cleaned)} registry entries")
        
        service_items = self.check_services()
        if service_items:
            logger.warning(f"Found {len(service_items)} suspicious services (files missing)")
            results["service_verification"] = service_items
            results["actions_taken"].append(f"Found {len(service_items)} services with missing files")
        
        integrity = self.verify_system_integrity()
        results["integrity_check"] = integrity
        
        if integrity["passed"]:
            logger.info("System integrity verification PASSED")
            results["actions_taken"].append("System integrity verification passed")
        else:
            logger.warning("System integrity verification FAILED - manual review required")
            results["actions_taken"].append("System integrity verification FAILED")
        
        log_event("RECOVERY_COMPLETE", f"Recovery completed: {len(results['actions_taken'])} actions", "recovery")
        return results


# ====================================================
# PostmortemGenerator Class
# ====================================================

class PostmortemGenerator:
    """
    Professional postmortem generator with:
    - Timeline analysis
    - Root cause analysis
    - Attack path reconstruction
    - Lessons learned
    - Recommendations
    """
    
    def __init__(self):
        self.timeline_dir = TIMELINE_DIR
        logger.info("PostmortemGenerator initialized")
    
    def load_timeline(self) -> List[Dict]:
        """Load timeline from current session"""
        return TIMELINE
    
    def analyze_timeline(self, timeline: List[Dict]) -> Dict:
        """Analyze timeline to find patterns and key events"""
        analysis = {
            "first_event": None,
            "last_event": None,
            "event_count": len(timeline),
            "event_types": defaultdict(int),
            "critical_events": [],
            "suspicious_patterns": []
        }
        
        if not timeline:
            return analysis
        
        analysis["first_event"] = timeline[0]
        analysis["last_event"] = timeline[-1]
        
        for event in timeline:
            event_type = event.get("event_type", "UNKNOWN")
            analysis["event_types"][event_type] += 1
            
            if event_type in ["CRITICAL", "WARNING"]:
                analysis["critical_events"].append(event)
        
        processes = [e for e in timeline if e.get("event_type") == "PROCESS_DETECTED"]
        network = [e for e in timeline if e.get("event_type") == "NETWORK_CONNECTION"]
        
        if processes and network:
            for proc in processes:
                proc_name = proc.get("details", "")
                for net in network:
                    if proc_name in net.get("details", ""):
                        analysis["suspicious_patterns"].append({
                            "pattern": "process_with_network",
                            "process": proc,
                            "network": net
                        })
        
        return analysis
    
    def find_root_cause(self, timeline: List[Dict], incidents: List[Dict]) -> Dict:
        """Find root cause of incidents"""
        root_cause = {
            "initial_vector": None,
            "execution_time": None,
            "parent_process": None,
            "chain_of_events": []
        }
        
        if not incidents:
            return root_cause
        
        for event in timeline:
            if event.get("event_type") in ["PROCESS_DETECTED", "FILE_CREATED", "NETWORK_CONNECTION"]:
                if any(sus in event.get("details", "").lower() for sus in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES):
                    root_cause["initial_vector"] = event
                    root_cause["execution_time"] = event.get("timestamp")
                    break
        
        if root_cause["initial_vector"]:
            initial_time = root_cause["initial_vector"].get("timestamp")
            root_cause["chain_of_events"] = [
                e for e in timeline 
                if e.get("timestamp", "") > initial_time
            ][:10]
        
        return root_cause
    
    def generate_lessons_learned(self, incidents: List[Dict], recovery_results: Dict) -> List[str]:
        """Generate lessons learned from the incident"""
        lessons = []
        
        if not incidents:
            lessons.append("No incidents detected during this scan")
            return lessons
        
        incident_types = set(inc.get("type") for inc in incidents)
        
        if "Backdoor / C2 Activity" in incident_types:
            lessons.append("Network monitoring should be enhanced to detect C2 communications")
            lessons.append("Consider implementing DNS sinkholing for known malicious domains")
        
        if "Persistence Mechanism" in incident_types:
            lessons.append("Registry and startup monitoring should be continuous")
            lessons.append("Implement application whitelisting to prevent unauthorized persistence")
        
        if "Malicious Process" in incident_types:
            lessons.append("Process creation events should be logged and monitored")
            lessons.append("Consider implementing behavior-based detection for unknown malware")
        
        if recovery_results:
            if recovery_results.get("integrity_check", {}).get("passed"):
                lessons.append("Recovery procedures were effective - document for future incidents")
            else:
                lessons.append("Recovery was incomplete - need to improve cleanup procedures")
        
        return lessons
    
    def generate_recommendations(self, incidents: List[Dict], root_cause: Dict) -> List[str]:
        """Generate recommendations to prevent future incidents"""
        recommendations = []
        
        if not incidents:
            recommendations.append("Maintain current security posture")
            return recommendations
        
        critical_incidents = [i for i in incidents if i.get("severity") == "CRITICAL"]
        if critical_incidents:
            recommendations.append("IMMEDIATE: Isolate affected systems and conduct thorough investigation")
            recommendations.append("URGENT: Review and update firewall rules to block suspicious outbound connections")
            recommendations.append("CRITICAL: Implement application whitelisting to prevent unknown executables")
        
        high_incidents = [i for i in incidents if i.get("severity") == "HIGH"]
        if high_incidents:
            recommendations.append("HIGH: Enhance endpoint detection and response capabilities")
            recommendations.append("HIGH: Review user privileges and implement least-privilege principle")
        
        if root_cause.get("initial_vector"):
            vector = root_cause["initial_vector"].get("details", "")
            if "powershell" in vector.lower():
                recommendations.append("Restrict PowerShell execution to signed scripts only")
                recommendations.append("Enable PowerShell logging and script block logging")
            
            if any(ext in vector.lower() for ext in ['.exe', '.dll']):
                recommendations.append("Implement application control policies")
                recommendations.append("Enable Windows Defender Application Control (WDAC)")
        
        recommendations.append("Enable and centralize Windows Event Log collection")
        recommendations.append("Implement regular security awareness training")
        recommendations.append("Conduct periodic threat hunting exercises")
        
        return recommendations
    
    def generate_postmortem(self, incidents: List[Dict], recovery_results: Dict, scan_summary: Dict) -> Dict:
        """
        Generate complete postmortem report
        """
        logger.info("Generating postmortem report")
        log_event("POSTMORTEM_START", "Generating postmortem analysis", "postmortem")
        
        timeline = self.load_timeline()
        timeline_analysis = self.analyze_timeline(timeline)
        
        root_cause = self.find_root_cause(timeline, incidents)
        
        lessons = self.generate_lessons_learned(incidents, recovery_results)
        recommendations = self.generate_recommendations(incidents, root_cause)
        
        postmortem = {
            "postmortem_id": str(uuid.uuid4()),
            "generated_at": datetime.now().isoformat(),
            "scan_summary": scan_summary,
            "incidents": incidents,
            "timeline_analysis": timeline_analysis,
            "root_cause_analysis": root_cause,
            "recovery_summary": recovery_results,
            "lessons_learned": lessons,
            "recommendations": recommendations,
            "full_timeline": timeline[-50:]
        }
        
        postmortem_file = os.path.join(
            self.timeline_dir, 
            f"postmortem_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        try:
            with open(postmortem_file, 'w') as f:
                json.dump(postmortem, f, indent=4, default=str)
            logger.info(f"Postmortem saved to: {postmortem_file}")
            log_event("POSTMORTEM_SAVED", f"Postmortem saved: {postmortem_file}", "postmortem")
        except Exception as e:
            logger.error(f"Error saving postmortem: {str(e)}")
        
        return postmortem


class FileAnalyzer:
    """Analyze files for suspicious characteristics"""
    
    def __init__(self):
        self.suspicious_files = []
        self.whitelist_manager = WhitelistManager()
        logger.info("FileAnalyzer initialized")
        
    def calculate_file_hash(self, filepath, algorithm='sha256'):
        """Calculate hash of a file"""
        return calculate_file_hash(filepath, algorithm)
    
    def check_file_signatures(self, filepath):
        """Check file signature (magic bytes)"""
        signatures = {
            b'MZ': 'PE Executable',
            b'PK': 'ZIP Archive',
            b'\x50\x4B\x03\x04': 'ZIP Archive',
            b'\x1F\x8B': 'GZIP Archive',
            b'\x42\x5A\x68': 'BZIP2 Archive',
            b'\x7F\x45\x4C\x46': 'ELF Executable',
            b'\xCA\xFE\xBA\xBE': 'Mach-O Binary',
        }
        
        try:
            with open(filepath, 'rb') as f:
                header = f.read(4)
                for sig, file_type in signatures.items():
                    if header.startswith(sig):
                        return file_type
        except:
            pass
        return 'Unknown'
    
    def analyze_pe_file(self, filepath):
        """Analyze PE file characteristics"""
        try:
            with open(filepath, 'rb') as f:
                data = f.read(1024)
                
            suspicious_strings = [
                b'password', b'keylog', b'backdoor', b'rootkit',
                b'trojan', b'malware', b'virus', b'ransom',
                b'encrypt', b'decrypt', b'payload', b'shellcode',
                b'inject', b'privilege', b'escalate', b'bypass',
                b'antivirus', b'firewall', b'defender'
            ]
            
            found_strings = []
            for s in suspicious_strings:
                if s in data.lower():
                    found_strings.append(s.decode())
            
            if found_strings:
                logger.warning(f"Found suspicious strings in {filepath}: {found_strings}")
                log_event("SUSPICIOUS_STRINGS", f"{os.path.basename(filepath)}: {found_strings}", "file_analysis")
            
            return found_strings
        except:
            return []
    
    def scan_directory(self, directory, recursive=True, quick_mode=False):
        """Scan directory for suspicious files"""
        logger.info(f"Scanning directory: {directory}")
        ColorOutput.print_info(f"Scanning directory: {directory}")
        findings = []
        
        try:
            path = Path(directory)
            if not path.exists():
                logger.warning(f"Directory does not exist: {directory}")
                return findings
            
            max_files = 100 if quick_mode else None
            
            files = path.rglob('*') if recursive else path.glob('*')
            file_count = 0
            
            for file in files:
                if file.is_file():
                    file_count += 1
                    if max_files and file_count > max_files:
                        logger.info(f"Quick mode: Reached max files ({max_files}) in {directory}")
                        break
                        
                    try:
                        if file.suffix.lower() in SuspiciousIndicators.SUSPICIOUS_EXTENSIONS:
                            file_hash = self.calculate_file_hash(str(file))
                            file_type = self.check_file_signatures(str(file))
                            
                            is_whitelisted = False
                            if file_hash and self.whitelist_manager.is_hash_whitelisted(file_hash):
                                is_whitelisted = True
                            
                            risk_level = 'LOW'
                            
                            file_path_lower = str(file).lower()
                            in_suspicious_dir = any(
                                os.path.expandvars(sus_dir).lower() in file_path_lower
                                for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES
                            )
                            
                            in_system_path = is_system_path(str(file))
                            
                            if in_suspicious_dir:
                                risk_level = 'MEDIUM'
                            
                            if file.suffix.lower() in ['.exe', '.dll', '.sys']:
                                suspicious_strings = self.analyze_pe_file(str(file))
                                if suspicious_strings:
                                    risk_level = 'HIGH'
                            
                            if is_whitelisted:
                                risk_level = 'LOW'
                            
                            if in_system_path and risk_level == 'HIGH':
                                risk_level = 'MEDIUM'
                                logger.debug(f"Downgraded risk for system path file: {file}")
                            
                            finding = {
                                'path': str(file),
                                'name': file.name,
                                'size': file.stat().st_size,
                                'created': datetime.fromtimestamp(file.stat().st_ctime).isoformat(),
                                'modified': datetime.fromtimestamp(file.stat().st_mtime).isoformat(),
                                'hash': file_hash,
                                'type': file_type,
                                'extension': file.suffix,
                                'risk_level': risk_level,
                                'in_suspicious_directory': in_suspicious_dir,
                                'in_system_path': in_system_path,
                                'whitelisted': is_whitelisted
                            }
                            
                            if file.suffix.lower() in ['.exe', '.dll', '.sys'] and risk_level == 'HIGH':
                                finding['suspicious_strings'] = suspicious_strings
                            
                            if risk_level in ['MEDIUM', 'HIGH']:
                                self.suspicious_files.append(finding)
                                logger.warning(f"Suspicious file found: {file} (risk: {risk_level})")
                                log_event("SUSPICIOUS_FILE", f"{file.name} (risk: {risk_level})", "file_analysis")
                            
                            findings.append(finding)
                    except Exception as e:
                        logger.error(f"Error processing file {file}: {str(e)}")
                        continue
        except Exception as e:
            logger.error(f"Error scanning directory {directory}: {str(e)}")
            ColorOutput.print_error(f"Error scanning directory {directory}: {str(e)}")
        
        logger.info(f"Found {len(findings)} files in {directory}")
        return findings


class ProcessAnalyzer:
    """Analyze running processes for suspicious activity - SINGLE SOURCE OF TRUTH"""

    def __init__(self):
        self.suspicious_processes = []
        self.whitelist_manager = WhitelistManager()
        logger.info("ProcessAnalyzer initialized")

    def get_process_info(self, proc):
        """Collect raw process data (SCAN) with proper error handling"""
        try:
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                exe_path = ''
            
            try:
                cmdline = ' '.join(proc.cmdline()) if proc.cmdline() else ''
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                cmdline = ''
            
            try:
                username = proc.username()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                username = 'SYSTEM'
            
            try:
                create_time = datetime.fromtimestamp(proc.create_time()).isoformat()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                create_time = 'Unknown'
            
            try:
                proc.cpu_percent(interval=0.1)
                cpu = proc.cpu_percent(interval=0)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                cpu = 0
            
            try:
                memory = proc.memory_percent()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                memory = 0
            
            try:
                num_threads = proc.num_threads()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                num_threads = 0
            
            info = {
                'pid': proc.pid,
                'name': proc.name(),
                'exe': exe_path,
                'cmdline': cmdline,
                'status': proc.status(),
                'username': username,
                'create_time': create_time,
                'cpu_percent': cpu,
                'memory_percent': memory,
                'num_threads': num_threads,
                'num_handles': proc.num_handles() if hasattr(proc, 'num_handles') else 0,
            }
            log_event("PROCESS_DETECTED", f"{info['name']} (PID: {info['pid']})", "process_analysis")
            return info
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def check_process_suspicious(self, proc_info):
        """ANALYSIS: check suspicious indicators"""
        suspicion_score = 0
        reasons = []

        if not proc_info:
            return 0, []

        proc_name_lower = proc_info['name'].lower()
        for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
            if sus_name in proc_name_lower:
                suspicion_score += 50
                reasons.append(f"Suspicious process name: {sus_name}")

        exe_path = proc_info.get('exe', '').lower()
        for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES:
            if os.path.expandvars(sus_dir).lower() in exe_path:
                suspicion_score += 30
                reasons.append(f"Running from suspicious directory: {sus_dir}")

        cmdline = proc_info.get('cmdline', '').lower()
        suspicious_args = [
            'invoke-mimikatz', 'invoke-expression', 'downloadstring',
            'bypass', '-enc', '-encodedcommand', 'hidden',
            'nop', 'noprofile', 'noninteractive', 'windowstyle'
        ]
        for arg in suspicious_args:
            if arg in cmdline:
                suspicion_score += 20
                reasons.append(f"Suspicious command line argument: {arg}")

        # 🔥 Increased weight for high CPU usage
        if proc_info.get('cpu_percent', 0) > 80:
            suspicion_score += 20
            reasons.append("Very high CPU usage")
        elif proc_info.get('cpu_percent', 0) > 60:
            suspicion_score += 15
            reasons.append("High CPU usage")

        if proc_info.get('memory_percent', 0) > 50:
            suspicion_score += 15
            reasons.append("High memory usage")

        suspicion_score = max(0, suspicion_score)

        return suspicion_score, reasons

    def get_process_connections(self, pid):
        """Get network connections for a process"""
        try:
            proc = psutil.Process(pid)
            return proc.net_connections(kind='inet')
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            return []
        except Exception as e:
            logger.debug(f"Error getting connections for PID {pid}: {str(e)}")
            return []

    def analyze_all_processes(self):
        """
        SINGLE SOURCE OF TRUTH for process analysis
        This is the ONLY method that should be called for process analysis
        """
        logger.info("Starting process analysis")
        ColorOutput.print_info("Analyzing running processes...")
        results = []

        for proc in psutil.process_iter(['pid', 'name']):
            # 🔥 Skip system core processes
            if proc.pid < 10 or proc.name() in ["System Idle Process", "System"]:
                logger.debug(f"Skipping system process: {proc.name()} (PID: {proc.pid})")
                continue
                
            proc_info = self.get_process_info(proc)
            if not proc_info:
                continue

            suspicion_score, reasons = self.check_process_suspicious(proc_info)
            
            connections = self.get_process_connections(proc_info['pid'])
            
            has_external_connection = False
            for conn in connections:
                if conn.raddr and is_external_ip(conn.raddr.ip):
                    has_external_connection = True
                    break
            
            behavior_score = calculate_behavior_score(proc, has_external_connection)
            
            combined_score = suspicion_score + (behavior_score * 3)
            
            attack_chain = None
            if combined_score >= 30 or suspicion_score > 30:
                attack_chain = build_process_chain(proc)
                log_event("ATTACK_CHAIN", attack_chain, "process_analysis")
            
            risk_level = RiskClassifier.classify_by_score(
                combined_score, 
                file_path=proc_info.get('exe')
            )

            result = {
                **proc_info,
                'suspicion_score': suspicion_score,
                'behavior_score': behavior_score,
                'combined_score': combined_score,
                'suspicion_reasons': reasons,
                'connections_count': len(connections),
                'risk_level': risk_level,
                'attack_chain': attack_chain
            }

            results.append(result)

            if combined_score > 15 or risk_level in ['MEDIUM', 'HIGH']:
                self.suspicious_processes.append(result)
                logger.warning(f"Suspicious process: {proc_info['name']} (PID: {proc_info['pid']}, score: {combined_score}, risk: {risk_level})")
                
                if attack_chain:
                    logger.info(f"  Attack chain: {attack_chain}")
                
                log_event("SUSPICIOUS_PROCESS", f"{proc_info['name']} (PID: {proc_info['pid']}, risk: {risk_level})", "process_analysis")

        logger.info(f"Analyzed {len(results)} processes, found {len(self.suspicious_processes)} suspicious")
        ColorOutput.print_success(f"Analyzed {len(results)} processes")
        return results
    
    def analyze_process_behavior(self, processes):
        """Analyze process behavior patterns"""
        suspicious = []
        for proc in processes:
            if isinstance(proc, dict):
                if proc.get('combined_score', 0) > 15 or proc.get('behavior_score', 0) >= 8:
                    suspicious.append({
                        'name': proc.get('name'),
                        'pid': proc.get('pid'),
                        'combined_score': proc.get('combined_score'),
                        'behavior_score': proc.get('behavior_score'),
                        'reasons': proc.get('suspicion_reasons', []),
                        'risk_level': proc.get('risk_level', 'MEDIUM'),
                        'attack_chain': proc.get('attack_chain')
                    })
        return suspicious


class NetworkAnalyzer:
    """Analyze network connections and activity"""
    
    def __init__(self):
        self.suspicious_connections = []
        self.external_connections = {}
        self.SCAN_TIMEOUT = 10
        logger.info("NetworkAnalyzer initialized")
    
    def get_all_connections(self):
        """Get all network connections with timeout and graceful fallback"""
        logger.info("Starting network connections analysis")
        ColorOutput.print_info("Analyzing network connections...")
        connections = []
        collected_at = datetime.now().isoformat()
        self.external_connections = {}
        
        try:
            try:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(psutil.net_connections, kind='inet')
                    net_connections = future.result(timeout=self.SCAN_TIMEOUT)
            except TimeoutError:
                logger.warning("Network connections scan timed out, trying fallback method...")
                try:
                    net_connections = psutil.net_connections()
                except:
                    logger.error("Fallback network scan also failed")
                    ColorOutput.print_warning("Network connections scan failed - continuing with empty results")
                    return connections
            except Exception as e:
                logger.error(f"Network scan error: {str(e)}")
                ColorOutput.print_warning(f"Network scan error: {str(e)}")
                return connections
            
            for conn in net_connections:
                try:
                    is_external = False
                    remote_ip = None
                    if conn.raddr:
                        remote_ip = conn.raddr.ip
                        is_external = is_external_ip(remote_ip)
                        
                        if is_external and conn.pid:
                            self.external_connections[conn.pid] = remote_ip
                    
                    conn_info = {
                        'fd': conn.fd,
                        'family': str(conn.family),
                        'type': str(conn.type),
                        'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else 'N/A',
                        'remote_addr': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else 'N/A',
                        'status': conn.status,
                        'pid': conn.pid,
                        'is_external': is_external,
                        'risk_level': 'LOW',
                        'timestamp': collected_at,
                        'timestampType': 'collected_at',
                        'timeConfidence': 'medium',
                        'timestampNote': 'psutil does not return the original connection start time; this is the scan collection time.'
                    }
                    
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            conn_info['process'] = proc.name()
                            
                            if is_external:
                                log_event("EXTERNAL_CONNECTION", f"{proc.name()} (PID: {conn.pid}) -> {remote_ip}", "network_analysis")
                            
                            log_event("NETWORK_CONNECTION", f"{proc.name()} (PID: {conn.pid}) -> {conn_info['remote_addr']}", "network_analysis")
                        except:
                            conn_info['process'] = 'Unknown'
                    
                    connections.append(conn_info)
                    
                    if conn.laddr:
                        if conn.laddr.port in SuspiciousIndicators.SUSPICIOUS_PORTS:
                            conn_info['suspicious'] = True
                            conn_info['reason'] = f"Suspicious local port: {conn.laddr.port}"
                            conn_info['risk_level'] = "HIGH"
                            self.suspicious_connections.append(conn_info)
                            logger.warning(f"Suspicious connection on local port: {conn.laddr.port}")
                            log_event("SUSPICIOUS_NETWORK", f"Local port {conn.laddr.port} (PID: {conn.pid})", "network_analysis")
                    
                    if conn.raddr:
                        if conn.raddr.port in SuspiciousIndicators.SUSPICIOUS_PORTS:
                            conn_info['suspicious'] = True
                            conn_info['reason'] = f"Suspicious remote port: {conn.raddr.port}"
                            conn_info['risk_level'] = "HIGH"
                            self.suspicious_connections.append(conn_info)
                            logger.warning(f"Suspicious connection to remote port: {conn.raddr.port}")
                            log_event("SUSPICIOUS_NETWORK", f"Remote port {conn.raddr.port} (PID: {conn.pid})", "network_analysis")
                        
                        if is_external and conn.raddr.port in SuspiciousIndicators.SUSPICIOUS_PORTS:
                            conn_info['suspicious'] = True
                            conn_info['reason'] = f"External connection to suspicious port: {conn.raddr.port}"
                            conn_info['risk_level'] = "CRITICAL"
                            self.suspicious_connections.append(conn_info)
                            logger.critical(f"External connection to suspicious port: {conn.raddr.port} from {remote_ip}")
                            log_event("CRITICAL_NETWORK", f"External connection to port {conn.raddr.port} from {remote_ip}", "network_analysis")
                except:
                    continue
                    
        except Exception as e:
            logger.error(f"Error in network analysis: {str(e)}")
            ColorOutput.print_error(f"Error in network analysis: {str(e)}")
        
        logger.info(f"Found {len(connections)} connections, {len(self.suspicious_connections)} suspicious")
        logger.info(f"Found {len(self.external_connections)} processes with external connections")
        return connections
    
    def check_dns_cache(self):
        """Check DNS cache for suspicious entries"""
        logger.info("Checking DNS cache")
        ColorOutput.print_info("Checking DNS cache...")
        try:
            result = subprocess.run(
                ['ipconfig', '/displaydns'], 
                capture_output=True, 
                text=True, 
                timeout=10
            )
            
            suspicious_domains = [
                'pastebin', 'duckdns', 'no-ip', 'freeddns',
                'ngrok', 'serveo', 'localhost.run',
                'temp-mail', 'guerrillamail', 'onion'
            ]
            
            dns_entries = []
            for line in result.stdout.split('\n'):
                for domain in suspicious_domains:
                    if domain in line.lower():
                        dns_entries.append({
                            'entry': line.strip(),
                            'suspicious_domain': domain,
                            'risk_level': 'HIGH'
                        })
                        logger.warning(f"Suspicious DNS entry: {line.strip()}")
                        log_event("SUSPICIOUS_DNS", f"Domain: {domain}", "network_analysis")
            
            logger.info(f"Found {len(dns_entries)} suspicious DNS entries")
            return dns_entries
        except:
            logger.error("Error checking DNS cache")
            return []
    
    def get_listening_ports(self):
        """Get all listening ports"""
        logger.info("Checking listening ports")
        ColorOutput.print_info("Checking listening ports...")
        listening = []
        
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN':
                    try:
                        port_info = {
                            'port': conn.laddr.port,
                            'address': conn.laddr.ip,
                            'pid': conn.pid,
                            'risk_level': 'LOW'
                        }
                        
                        if conn.pid:
                            try:
                                proc = psutil.Process(conn.pid)
                                port_info['process'] = proc.name()
                                port_info['exe'] = proc.exe()
                                log_event("LISTENING_PORT", f"Port {conn.laddr.port} - {proc.name()}", "network_analysis")
                            except:
                                port_info['process'] = 'Unknown'
                        
                        if port_info['port'] in SuspiciousIndicators.SUSPICIOUS_PORTS:
                            port_info['suspicious'] = True
                            port_info['risk_level'] = 'HIGH'
                            logger.warning(f"Suspicious listening port: {port_info['port']}")
                            log_event("SUSPICIOUS_PORT", f"Port {port_info['port']} listening", "network_analysis")
                        
                        listening.append(port_info)
                    except:
                        continue
        except:
            pass
        
        logger.info(f"Found {len(listening)} listening ports")
        return listening


class RegistryAnalyzer:
    """Analyze Windows Registry for persistence mechanisms"""
    
    def __init__(self):
        self.suspicious_entries = []
        logger.info("RegistryAnalyzer initialized")
    
    def read_registry_key(self, hive, path):
        """Read registry key and return all values"""
        entries = []
        try:
            key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
            i = 0
            while True:
                try:
                    name, value, value_type = winreg.EnumValue(key, i)
                    
                    value_str = str(value).lower()
                    
                    is_executable = is_executable_file(value_str)
                    
                    is_suspicious = False
                    reasons = []
                    
                    if is_executable:
                        if is_system_path(value_str):
                            logger.debug(f"Skipping system path registry entry: {name}")
                            continue
                            
                        for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES:
                            if sus_dir.lower() in value_str:
                                is_suspicious = True
                                reasons.append(f"Points to suspicious directory: {sus_dir}")
                        
                        for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                            if sus_name in value_str:
                                is_suspicious = True
                                reasons.append(f"Contains suspicious name: {sus_name}")
                    else:
                        logger.debug(f"Skipping non-executable registry value: {name} = {value_str[:50]}...")
                    
                    risk_level = RiskClassifier.classify_boolean(
                        is_suspicious=is_suspicious,
                        critical=True,
                        file_path=value_str if os.path.exists(value_str) else None
                    )
                    
                    entry = {
                        'name': name,
                        'value': value,
                        'type': value_type,
                        'path': path,
                        'suspicious': is_suspicious,
                        'is_executable': is_executable,
                        'reasons': reasons,
                        'risk_level': risk_level
                    }
                    
                    if is_suspicious:
                        logger.warning(f"Suspicious registry entry: {name} -> {value_str[:100]}... (risk: {risk_level})")
                        log_event("SUSPICIOUS_REGISTRY", f"{name} in {path}", "registry_analysis")
                        self.suspicious_entries.append(entry)
                    
                    entries.append(entry)
                    i += 1
                except WindowsError:
                    break
            winreg.CloseKey(key)
        except:
            pass
        return entries
    
    def check_autorun_locations(self):
        """Check common autorun registry locations"""
        logger.info("Checking registry autorun locations")
        ColorOutput.print_info("Checking registry autorun locations...")
        findings = []
        
        for hive, path in SuspiciousIndicators.PERSISTENCE_REGISTRY_KEYS:
            entries = self.read_registry_key(hive, path)
            findings.extend(entries)
        
        logger.info(f"Found {len(findings)} autorun entries, {len(self.suspicious_entries)} suspicious")
        return findings
    
    def check_service_registry(self):
        """Check Windows services in registry"""
        logger.info("Checking service registry entries")
        ColorOutput.print_info("Checking service registry entries...")
        findings = []
        
        try:
            services_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"System\CurrentControlSet\Services",
                0,
                winreg.KEY_READ
            )
            
            i = 0
            while True:
                try:
                    service_name = winreg.EnumKey(services_key, i)
                    service_path = f"System\\CurrentControlSet\\Services\\{service_name}"
                    try:
                        service_key = winreg.OpenKey(
                            winreg.HKEY_LOCAL_MACHINE,
                            service_path,
                            0,
                            winreg.KEY_READ
                        )
                        try:
                            image_path, _ = winreg.QueryValueEx(service_key, "ImagePath")
                            display_name, _ = winreg.QueryValueEx(service_key, "DisplayName")
                            
                            is_suspicious = False
                            reasons = []
                            
                            image_path_lower = str(image_path).lower()
                            
                            if is_system_path(image_path_lower):
                                logger.debug(f"Skipping system path service: {service_name}")
                                continue
                            
                            for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES:
                                if sus_dir.lower() in image_path_lower:
                                    is_suspicious = True
                                    reasons.append(f"Service in suspicious directory: {sus_dir}")
                            
                            for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                                if sus_name in image_path_lower or sus_name in service_name.lower():
                                    is_suspicious = True
                                    reasons.append(f"Suspicious service name/path: {sus_name}")
                            
                            risk_level = RiskClassifier.classify_boolean(
                                is_suspicious=is_suspicious,
                                critical=True,
                                file_path=image_path_lower if os.path.exists(image_path_lower) else None
                            )
                            
                            service_info = {
                                'name': service_name,
                                'display_name': display_name,
                                'image_path': image_path,
                                'registry_path': service_path,
                                'suspicious': is_suspicious,
                                'reasons': reasons,
                                'risk_level': risk_level
                            }
                            
                            if is_suspicious:
                                logger.warning(f"Suspicious service: {service_name} (risk: {risk_level})")
                                log_event("SUSPICIOUS_SERVICE", f"{service_name} - {image_path}", "registry_analysis")
                                self.suspicious_entries.append(service_info)
                            
                            findings.append(service_info)
                        except:
                            pass
                        winreg.CloseKey(service_key)
                    except:
                        pass
                    
                    i += 1
                except WindowsError:
                    break
            
            winreg.CloseKey(services_key)
        except Exception as e:
            logger.error(f"Error checking service registry: {str(e)}")
            ColorOutput.print_error(f"Error checking service registry: {str(e)}")
        
        return findings


class ScheduledTaskAnalyzer:
    """Analyze Windows scheduled tasks"""
    
    def __init__(self):
        self.suspicious_tasks = []
        self.SCAN_TIMEOUT = 45
        logger.info("ScheduledTaskAnalyzer initialized")
    
    def get_scheduled_tasks(self):
        """Get all scheduled tasks with timeout"""
        logger.info("Analyzing scheduled tasks")
        ColorOutput.print_info("Analyzing scheduled tasks...")
        tasks = []
        
        try:
            ps_command = """
            Get-ScheduledTask | ForEach-Object {
                $task = $_
                $info = $null
                try { $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue } catch { $info = $null }
                [PSCustomObject]@{
                    TaskName = $task.TaskName
                    TaskPath = $task.TaskPath
                    State = $task.State
                    Description = $task.Description
                    Actions = if ($task.Actions) { ($task.Actions | ForEach-Object { $_.Execute + " " + $_.Arguments }) -join " | " } else { "N/A" }
                    Principal = if ($task.Principal) { $task.Principal.UserId } else { "N/A" }
                    LastRunTime = if ($info) { $info.LastRunTime } else { $null }
                    NextRunTime = if ($info) { $info.NextRunTime } else { $null }
                    LastTaskResult = if ($info) { $info.LastTaskResult } else { $null }
                    NumberOfMissedRuns = if ($info) { $info.NumberOfMissedRuns } else { $null }
                    CollectedAt = (Get-Date).ToString("o")
                }
            } | ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=self.SCAN_TIMEOUT
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        tasks = [data]
                    else:
                        tasks = data
                    logger.info(f"Successfully retrieved {len(tasks)} tasks via PowerShell")
                    ColorOutput.print_success(f"Successfully retrieved {len(tasks)} tasks via PowerShell")
                    return tasks
                except json.JSONDecodeError as e:
                    logger.warning(f"PowerShell JSON parse error: {e}")
                    ColorOutput.print_warning(f"PowerShell JSON parse error: {e}")
            else:
                logger.warning("PowerShell method failed, trying schtasks...")
                ColorOutput.print_warning("PowerShell method failed, trying schtasks...")
            
            result = subprocess.run(
                ['schtasks', '/query', '/fo', 'CSV', '/v'],
                capture_output=True,
                text=True,
                timeout=self.SCAN_TIMEOUT
            )
            
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')
                if len(lines) > 1:
                    headers = lines[0].replace('"', '').split(',')
                    
                    for line in lines[1:]:
                        if line.strip():
                            try:
                                values = self._parse_csv_line(line)
                                if len(values) >= len(headers):
                                    task_dict = dict(zip(headers, values))
                                    tasks.append(task_dict)
                            except:
                                continue
                    logger.info(f"Successfully retrieved {len(tasks)} tasks via schtasks")
                    ColorOutput.print_success(f"Successfully retrieved {len(tasks)} tasks via schtasks")
        except subprocess.TimeoutExpired:
            logger.error("Scheduled tasks query timed out")
            ColorOutput.print_error("Scheduled tasks query timed out")
        except Exception as e:
            logger.error(f"Error getting scheduled tasks: {str(e)}")
            ColorOutput.print_error(f"Error getting scheduled tasks: {str(e)}")
        
        return tasks
    
    def _parse_csv_line(self, line):
        """Parse CSV line handling quoted values"""
        values = []
        current_value = ""
        in_quotes = False
        
        for char in line:
            if char == '"':
                in_quotes = not in_quotes
            elif char == ',' and not in_quotes:
                values.append(current_value)
                current_value = ""
            else:
                current_value += char
        
        values.append(current_value)
        return values
    
    def analyze_tasks(self, tasks):
        """Analyze tasks for suspicious characteristics"""
        suspicious_tasks = []
        
        for task in tasks:
            try:
                if isinstance(task, dict):
                    task_name = task.get('TaskName', '').lower()
                    task_path = task.get('TaskPath', '')
                    task_actions = task.get('Actions', '')
                else:
                    task_name = task.get('TaskName', '').lower()
                    task_path = task.get('TaskPath', '')
                    task_actions = task.get('Task To Run', '').lower()
                
                is_suspicious = False
                reasons = []
                
                for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                    if sus_name in task_name or (task_actions and sus_name in str(task_actions).lower()):
                        is_suspicious = True
                        reasons.append(f"Suspicious name pattern: {sus_name}")
                
                if task_actions and 'powershell' in str(task_actions).lower():
                    action_str = str(task_actions).lower()
                    if any(arg in action_str for arg in ['-enc', '-e ', 'encodedcommand', 'hidden', 'bypass']):
                        is_suspicious = True
                        reasons.append("PowerShell with suspicious arguments")
                
                if task_actions:
                    action_str = str(task_actions).lower()
                    for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES:
                        if sus_dir.lower() in action_str:
                            is_suspicious = True
                            reasons.append(f"Running from suspicious directory: {sus_dir}")
                
                if task_actions and is_suspicious:
                    action_str = str(task_actions).lower()
                    for ext in ['.vbs', '.js', '.bat', '.cmd', '.ps1']:
                        if ext in action_str:
                            reasons.append(f"Executes script file: {ext}")
                
                if is_suspicious:
                    task['suspicious'] = True
                    task['reasons'] = reasons
                    task['risk_level'] = RiskClassifier.classify_boolean(
                        is_suspicious=True,
                        critical=any(
                            kw in " ".join(reasons).lower()
                            for kw in ['powershell', 'encoded', 'bypass']
                        )
                    )
                    add_evidence_time(task)
                    
                    suspicious_tasks.append(task)
                    self.suspicious_tasks.append(task)
                    logger.warning(f"Suspicious task detected: {task.get('TaskName')} (risk: {task['risk_level']})")
                    log_event("SUSPICIOUS_TASK", f"{task.get('TaskName')} - {task.get('Actions', '')}", "task_analysis")
            except Exception as e:
                logger.debug(f"Error analyzing task {task.get('TaskName', 'Unknown')}: {str(e)}")
                continue
        
        return suspicious_tasks


class ServiceAnalyzer:
    """
    Analyze Windows services for suspicious activity
    """
    
    SUSPICIOUS_KEYWORDS = [
        "backdoor", "malware", "hack", "payload", "inject", 
        "remote", "crypto", "miner", "ransom", "keylog", 
        "steal", "dump", "bypass", "exploit", "shell"
    ]

    SAFE_MICROSOFT_PATHS = SYSTEM_SAFE_PATHS

    def __init__(self):
        self.suspicious_services = []
        logger.info("ServiceAnalyzer initialized")

    def is_system_path(self, path):
        """Check if path is in system location"""
        if not path:
            return False
        try:
            path_lower = path.lower()
            return any(path_lower.startswith(safe) for safe in self.SAFE_MICROSOFT_PATHS)
        except:
            return False

    def analyze_services(self):
        """Analyze all Windows services for suspicious characteristics"""
        logger.info("Starting service analysis")
        ColorOutput.print_info("Analyzing Windows services...")
        
        suspicious_services = []
        
        try:
            for service in psutil.win_service_iter():
                try:
                    svc = service.as_dict()
                    name = svc.get("name", "").lower()
                    display = svc.get("display_name", "").lower()
                    binpath = svc.get("binpath", "")

                    if not binpath:
                        continue

                    if self.is_system_path(binpath):
                        logger.debug(f"Skipping system path service: {name}")
                        continue

                    is_suspicious = False
                    reasons = []

                    if any(keyword in name for keyword in self.SUSPICIOUS_KEYWORDS):
                        is_suspicious = True
                        reasons.append(f"Suspicious keyword in service name: {name}")

                    if any(keyword in display for keyword in self.SUSPICIOUS_KEYWORDS):
                        is_suspicious = True
                        reasons.append(f"Suspicious keyword in display name: {display}")

                    binpath_lower = binpath.lower()
                    for sus_dir in SuspiciousIndicators.SUSPICIOUS_DIRECTORIES:
                        if sus_dir.lower() in binpath_lower:
                            is_suspicious = True
                            reasons.append(f"Binary in suspicious directory: {sus_dir}")

                    if is_suspicious:
                        risk_level = RiskClassifier.classify_boolean(
                            is_suspicious=True,
                            critical=any(kw in name for kw in ['backdoor', 'payload', 'exploit']),
                            file_path=binpath if os.path.exists(binpath) else None
                        )

                        service_info = {
                            "type": "Suspicious Service",
                            "severity": risk_level,
                            "service_name": svc.get("name"),
                            "display_name": svc.get("display_name"),
                            "file_path": binpath,
                            "reasons": reasons,
                            "risk_level": risk_level,
                            "timestamp": datetime.now().isoformat(),
                            "timestampType": "collected_at",
                            "timeConfidence": "medium"
                        }
                        
                        suspicious_services.append(service_info)
                        self.suspicious_services.append(service_info)
                        logger.warning(f"Suspicious service detected: {svc.get('name')} (risk: {risk_level})")
                        log_event("SUSPICIOUS_SERVICE", f"{svc.get('name')} - {binpath}", "service_analysis")

                except Exception as e:
                    logger.debug(f"Error analyzing service: {str(e)}")
                    continue

        except Exception as e:
            logger.error(f"Error in service analysis: {str(e)}")
            ColorOutput.print_error(f"Error in service analysis: {str(e)}")

        logger.info(f"Found {len(suspicious_services)} suspicious services")
        return suspicious_services


class StartupAnalyzer:
    """Analyze startup items"""
    
    def __init__(self):
        self.suspicious_startups = []
        logger.info("StartupAnalyzer initialized")
    
    def get_startup_folders(self):
        """Get items from startup folders"""
        logger.info("Checking startup folders")
        ColorOutput.print_info("Checking startup folders...")
        startup_items = []
        
        startup_paths = [
            os.path.join(os.environ.get('APPDATA', ''), r'Microsoft\Windows\Start Menu\Programs\Startup'),
            r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup',
        ]
        
        for startup_path in startup_paths:
            try:
                if os.path.exists(startup_path):
                    for item in os.listdir(startup_path):
                        full_path = os.path.join(startup_path, item)
                        
                        if is_system_path(full_path):
                            logger.debug(f"Skipping system path startup: {item}")
                            continue
                        
                        startup_info = {
                            'name': item,
                            'path': full_path,
                            'location': startup_path,
                            'is_file': os.path.isfile(full_path),
                            'risk_level': 'LOW'
                        }
                        
                        if os.path.isfile(full_path):
                            startup_info['size'] = os.path.getsize(full_path)
                            startup_info['modified'] = datetime.fromtimestamp(
                                os.path.getmtime(full_path)
                            ).isoformat()
                        
                        startup_items.append(startup_info)
                        log_event("STARTUP_ITEM", f"{item} in {startup_path}", "startup_analysis")
            except Exception as e:
                logger.error(f"Error reading startup folder {startup_path}: {str(e)}")
                ColorOutput.print_error(f"Error reading startup folder {startup_path}: {str(e)}")
        
        logger.info(f"Found {len(startup_items)} startup items")
        return startup_items

    def analyze_startup_items(self, items):
        """Analyze startup items for suspicious characteristics"""
        suspicious = []
        
        for item in items:
            try:
                name_lower = item['name'].lower()
                path_lower = item['path'].lower()
                
                is_suspicious = False
                reasons = []
                
                for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                    if sus_name in name_lower:
                        is_suspicious = True
                        reasons.append(f"Suspicious name: {sus_name}")
                
                for ext in SuspiciousIndicators.SUSPICIOUS_EXTENSIONS:
                    if name_lower.endswith(ext):
                        is_suspicious = True
                        reasons.append(f"Suspicious file extension: {ext}")
                
                if is_suspicious:
                    item['suspicious'] = True
                    item['reasons'] = reasons
                    item['risk_level'] = RiskClassifier.classify_boolean(
                        is_suspicious=True,
                        critical=True,
                        file_path=item.get('path')
                    )
                    
                    suspicious.append(item)
                    self.suspicious_startups.append(item)
                    logger.warning(f"Suspicious startup item: {item['name']} (risk: {item['risk_level']})")
                    log_event("SUSPICIOUS_STARTUP", f"{item['name']} in {item['location']}", "startup_analysis")
            except:
                continue
        
        return suspicious


class EventLogAnalyzer:
    """Analyze Windows Event Logs for suspicious activity"""
    
    def __init__(self):
        self.suspicious_events = []
        self.SCAN_TIMEOUT = 30
        logger.info("EventLogAnalyzer initialized")
    
    def check_recent_security_events(self, hours=24):
        """Check recent security events"""
        logger.info(f"Checking security events from last {hours} hours")
        ColorOutput.print_info(f"Checking security events from last {hours} hours...")
        suspicious_events = []
        
        try:
            suspicious_event_ids = {
                4624: 'Successful Logon',
                4625: 'Failed Logon',
                4672: 'Special Privileges Assigned',
                4688: 'Process Creation',
                4697: 'Service Installation',
                4698: 'Scheduled Task Created',
                4699: 'Scheduled Task Deleted',
                4700: 'Scheduled Task Enabled',
                4701: 'Scheduled Task Disabled',
                4702: 'Scheduled Task Updated',
                7045: 'Service Installed',
                1102: 'Audit Log Cleared',
            }
            
            for event_id, description in suspicious_event_ids.items():
                try:
                    ps_command = f"""
                    Get-WinEvent -FilterHashtable @{{
                        LogName='Security';
                        ID={event_id};
                        StartTime=(Get-Date).AddHours(-{hours})
                    }} -MaxEvents 50 -ErrorAction SilentlyContinue | 
                    Select-Object TimeCreated, Id, Message | 
                    ConvertTo-Json
                    """
                    
                    result = subprocess.run(
                        ['powershell', '-Command', ps_command],
                        capture_output=True,
                        text=True,
                        timeout=self.SCAN_TIMEOUT
                    )
                    
                    if result.returncode == 0 and result.stdout.strip():
                        try:
                            events = json.loads(result.stdout)
                            if isinstance(events, dict):
                                events = [events]
                            
                            for event in events:
                                event['Description'] = description
                                event['risk_level'] = 'HIGH' if event_id in [4688, 4697, 4698, 7045] else 'MEDIUM'
                                suspicious_events.append(event)
                                logger.warning(f"Suspicious event: {event_id} - {description}")
                                log_event("SUSPICIOUS_EVENT", f"Event ID {event_id}: {description}", "event_analysis")
                        except json.JSONDecodeError:
                            pass
                except subprocess.TimeoutExpired:
                    continue
                except:
                    continue
        except Exception as e:
            logger.error(f"Error checking event logs: {str(e)}")
            ColorOutput.print_error(f"Error checking event logs: {str(e)}")
        
        logger.info(f"Found {len(suspicious_events)} suspicious events")
        return suspicious_events
    
    def check_powershell_logs(self):
        """Check PowerShell execution logs"""
        logger.info("Checking PowerShell execution logs")
        ColorOutput.print_info("Checking PowerShell execution logs...")
        powershell_events = []
        
        try:
            ps_command = """
            Get-WinEvent -FilterHashtable @{
                LogName='Microsoft-Windows-PowerShell/Operational';
                ID=4104
            } -MaxEvents 50 -ErrorAction SilentlyContinue |
            Select-Object TimeCreated, Message |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=self.SCAN_TIMEOUT
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    events = json.loads(result.stdout)
                    if isinstance(events, dict):
                        events = [events]
                    
                    for event in events:
                        message = event.get('Message', '').lower()
                        
                        suspicious_patterns = [
                            'invoke-expression', 'downloadstring', 'invoke-mimikatz',
                            'invoke-shellcode', 'bypass', '-enc', 'encodedcommand',
                            'hidden', 'downloadfile', 'webclient', 'invoke-webrequest'
                        ]
                        
                        for pattern in suspicious_patterns:
                            if pattern in message:
                                event['suspicious'] = True
                                event['pattern'] = pattern
                                event['risk_level'] = "HIGH"
                                powershell_events.append(event)
                                logger.warning(f"Suspicious PowerShell: {pattern}")
                                log_event("SUSPICIOUS_POWERSHELL", f"Pattern: {pattern}", "event_analysis")
                                break
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error checking PowerShell logs: {str(e)}")
            ColorOutput.print_error(f"Error checking PowerShell logs: {str(e)}")
        
        return powershell_events


class WMIAnalyzer:
    """Analyze WMI for persistence and suspicious activity"""
    
    def __init__(self):
        self.suspicious_wmi = []
        logger.info("WMIAnalyzer initialized")
    
    def check_wmi_event_consumers(self):
        """Check for WMI Event Consumers (persistence mechanism)"""
        logger.info("Checking WMI Event Consumers")
        ColorOutput.print_info("Checking WMI Event Consumers...")
        consumers = []
        
        try:
            ps_command = """
            Get-WMIObject -Namespace root\\Subscription -Class __EventConsumer |
            Select-Object Name, @{Name='ConsumerType';Expression={$_.PSObject.TypeNames[0]}} |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        data = [data]
                    
                    for consumer in data:
                        consumer['risk_level'] = 'HIGH'
                        consumers.append(consumer)
                        logger.warning(f"WMI Consumer detected: {consumer.get('Name')}")
                        log_event("WMI_CONSUMER", f"{consumer.get('Name')} - {consumer.get('ConsumerType')}", "wmi_analysis")
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error checking WMI consumers: {str(e)}")
            ColorOutput.print_error(f"Error checking WMI consumers: {str(e)}")
        
        return consumers
    
    def check_wmi_filters(self):
        """Check for WMI Event Filters"""
        logger.info("Checking WMI Event Filters")
        ColorOutput.print_info("Checking WMI Event Filters...")
        filters = []
        
        try:
            ps_command = """
            Get-WMIObject -Namespace root\\Subscription -Class __EventFilter |
            Select-Object Name, Query, EventNamespace |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        data = [data]
                    
                    for filter_item in data:
                        filter_item['risk_level'] = 'HIGH'
                        filters.append(filter_item)
                        logger.warning(f"WMI Filter detected: {filter_item.get('Name')}")
                        log_event("WMI_FILTER", f"{filter_item.get('Name')} - {filter_item.get('Query')[:100]}", "wmi_analysis")
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error checking WMI filters: {str(e)}")
            ColorOutput.print_error(f"Error checking WMI filters: {str(e)}")
        
        return filters


class BrowserAnalyzer:
    """Analyze browser extensions and history for suspicious activity"""
    
    def __init__(self):
        self.suspicious_extensions = []
        logger.info("BrowserAnalyzer initialized")
    
    def check_chrome_extensions(self):
        """Check Chrome extensions"""
        logger.info("Checking Chrome extensions")
        ColorOutput.print_info("Checking Chrome extensions...")
        extensions = []
        
        chrome_extension_paths = [
            os.path.join(os.environ.get('LOCALAPPDATA', ''), 
                        r'Google\Chrome\User Data\Default\Extensions'),
        ]
        
        for ext_path in chrome_extension_paths:
            if os.path.exists(ext_path):
                try:
                    for ext_id in os.listdir(ext_path):
                        ext_dir = os.path.join(ext_path, ext_id)
                        if os.path.isdir(ext_dir):
                            for version in os.listdir(ext_dir):
                                manifest_path = os.path.join(ext_dir, version, 'manifest.json')
                                if os.path.exists(manifest_path):
                                    try:
                                        with open(manifest_path, 'r', encoding='utf-8') as f:
                                            manifest = json.load(f)
                                            
                                        ext_info = {
                                            'id': ext_id,
                                            'name': manifest.get('name', 'Unknown'),
                                            'version': manifest.get('version', 'Unknown'),
                                            'permissions': manifest.get('permissions', []),
                                            'path': ext_dir,
                                            'risk_level': 'LOW'
                                        }
                                        
                                        suspicious_perms = ['<all_urls>', 'webRequest', 'webRequestBlocking', 
                                                          'cookies', 'proxy', 'debugger']
                                        
                                        found_suspicious = [p for p in ext_info['permissions'] 
                                                          if any(sp in str(p) for sp in suspicious_perms)]
                                        
                                        if found_suspicious:
                                            ext_info['suspicious_permissions'] = found_suspicious
                                            ext_info['risk_level'] = 'HIGH'
                                            logger.warning(f"Suspicious Chrome extension: {ext_info['name']} - permissions: {found_suspicious}")
                                            log_event("SUSPICIOUS_EXTENSION", f"{ext_info['name']} - {found_suspicious}", "browser_analysis")
                                        
                                        extensions.append(ext_info)
                                    except:
                                        pass
                except Exception as e:
                    logger.error(f"Error checking Chrome extensions: {str(e)}")
                    ColorOutput.print_error(f"Error checking Chrome extensions: {str(e)}")
        
        logger.info(f"Found {len(extensions)} Chrome extensions")
        return extensions


class PrefetchAnalyzer:
    """Analyze Windows Prefetch files"""
    
    def __init__(self):
        self.prefetch_files = []
        logger.info("PrefetchAnalyzer initialized")
    
    def analyze_prefetch(self):
        """Analyze prefetch directory"""
        logger.info("Analyzing Prefetch files")
        ColorOutput.print_info("Analyzing Prefetch files...")
        prefetch_data = []
        
        prefetch_path = r'C:\Windows\Prefetch'
        
        if os.path.exists(prefetch_path):
            try:
                for file in os.listdir(prefetch_path):
                    if file.endswith('.pf'):
                        full_path = os.path.join(prefetch_path, file)
                        
                        exe_name = file.rsplit('-', 1)[0]
                        
                        prefetch_info = {
                            'filename': file,
                            'executable': exe_name,
                            'path': full_path,
                            'size': os.path.getsize(full_path),
                            'created': datetime.fromtimestamp(
                                os.path.getctime(full_path)
                            ).isoformat(),
                            'modified': datetime.fromtimestamp(
                                os.path.getmtime(full_path)
                            ).isoformat(),
                            'risk_level': 'LOW'
                        }
                        
                        exe_lower = exe_name.lower()
                        is_suspicious = False
                        reasons = []
                        
                        for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                            if sus_name in exe_lower:
                                is_suspicious = True
                                reasons.append(f"Suspicious executable name: {sus_name}")
                        
                        if is_suspicious:
                            prefetch_info['suspicious'] = True
                            prefetch_info['reasons'] = reasons
                            prefetch_info['risk_level'] = 'HIGH'
                            logger.warning(f"Suspicious prefetch: {exe_name}")
                            log_event("SUSPICIOUS_PREFETCH", f"{exe_name}", "prefetch_analysis")
                        
                        prefetch_data.append(prefetch_info)
            except Exception as e:
                logger.error(f"Error analyzing prefetch: {str(e)}")
                ColorOutput.print_error(f"Error analyzing prefetch: {str(e)}")
        
        logger.info(f"Found {len(prefetch_data)} prefetch files")
        return prefetch_data


class HostsFileAnalyzer:
    """Analyze hosts file for suspicious entries"""
    
    def __init__(self):
        self.suspicious_entries = []
        logger.info("HostsFileAnalyzer initialized")
    
    def analyze_hosts_file(self):
        """Analyze Windows hosts file"""
        logger.info("Analyzing hosts file")
        ColorOutput.print_info("Analyzing hosts file...")
        hosts_path = r'C:\Windows\System32\drivers\etc\hosts'
        entries = []
        
        try:
            with open(hosts_path, 'r') as f:
                lines = f.readlines()
                
            for line_num, line in enumerate(lines, 1):
                line = line.strip()
                
                if line and not line.startswith('#'):
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[0]
                        hostname = parts[1]
                        
                        entry = {
                            'line_number': line_num,
                            'ip': ip,
                            'hostname': hostname,
                            'full_line': line,
                            'risk_level': 'LOW'
                        }
                        
                        suspicious_domains = [
                            'microsoft.com', 'windows.com', 'update.microsoft.com',
                            'windowsupdate.com', 'antivirus', 'symantec.com',
                            'mcafee.com', 'kaspersky.com', 'avg.com', 'avast.com',
                            'eset.com', 'bitdefender.com', 'malwarebytes.com'
                        ]
                        
                        is_suspicious = False
                        reasons = []
                        
                        for sus_domain in suspicious_domains:
                            if sus_domain in hostname.lower():
                                is_suspicious = True
                                reasons.append(f"Redirecting legitimate domain: {sus_domain}")
                        
                        if ip in ['127.0.0.1', '0.0.0.0'] and any(d in hostname.lower() for d in suspicious_domains):
                            is_suspicious = True
                            reasons.append("Blocking security/update domains")
                        
                        if is_suspicious:
                            entry['suspicious'] = True
                            entry['reasons'] = reasons
                            entry['risk_level'] = "HIGH"
                            self.suspicious_entries.append(entry)
                            logger.warning(f"Suspicious hosts entry: {hostname} -> {ip}")
                            log_event("SUSPICIOUS_HOSTS", f"{hostname} -> {ip}", "hosts_analysis")
                        
                        entries.append(entry)
        except Exception as e:
            logger.error(f"Error analyzing hosts file: {str(e)}")
            ColorOutput.print_error(f"Error analyzing hosts file: {str(e)}")
        
        logger.info(f"Found {len(entries)} hosts entries, {len(self.suspicious_entries)} suspicious")
        return entries


class FirewallAnalyzer:
    """Analyze Windows Firewall rules"""
    
    def __init__(self):
        self.suspicious_rules = []
        logger.info("FirewallAnalyzer initialized")
    
    def get_firewall_rules(self):
        """Get Windows Firewall rules"""
        logger.info("Analyzing firewall rules")
        ColorOutput.print_info("Analyzing firewall rules...")
        rules = []
        
        try:
            ps_command = """
            Get-NetFirewallRule | Where-Object {$_.Enabled -eq 'True'} |
            Select-Object Name, DisplayName, Direction, Action, Enabled |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        data = [data]
                    
                    for rule in data:
                        rule['risk_level'] = 'LOW'
                        
                        if rule.get('Direction') == 'Outbound' and rule.get('Action') == 'Allow':
                            if rule.get('DisplayName', '').lower() in ['', 'default']:
                                rule['risk_level'] = 'MEDIUM'
                                rule['suspicious'] = True
                                rule['reason'] = 'Permissive outbound rule'
                                self.suspicious_rules.append(rule)
                                logger.warning(f"Suspicious firewall rule: {rule.get('Name')}")
                                log_event("SUSPICIOUS_FIREWALL", f"{rule.get('Name')} - {rule.get('Direction')}", "firewall_analysis")
                        
                        rules.append(rule)
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error getting firewall rules: {str(e)}")
            ColorOutput.print_error(f"Error getting firewall rules: {str(e)}")
        
        logger.info(f"Found {len(rules)} firewall rules, {len(self.suspicious_rules)} suspicious")
        return rules
    
    def check_firewall_status(self):
        """Check if Windows Firewall is enabled"""
        logger.info("Checking firewall status")
        ColorOutput.print_info("Checking firewall status...")
        
        try:
            result = subprocess.run(
                ['netsh', 'advfirewall', 'show', 'allprofiles'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode == 0:
                output = result.stdout
                
                profiles = ['Domain', 'Private', 'Public']
                status = {}
                
                for profile in profiles:
                    if f'{profile} Profile' in output:
                        for line in output.split('\n'):
                            if 'State' in line and profile.lower() in output.lower():
                                if 'OFF' in line:
                                    status[profile] = {'status': 'Disabled', 'risk_level': 'HIGH'}
                                    logger.warning(f"Firewall {profile} profile is disabled")
                                    log_event("FIREWALL_DISABLED", f"{profile} profile disabled", "firewall_analysis")
                                else:
                                    status[profile] = {'status': 'Enabled', 'risk_level': 'LOW'}
                                    logger.info(f"Firewall {profile} profile is enabled")
                
                return status
        except Exception as e:
            logger.error(f"Error checking firewall status: {str(e)}")
            ColorOutput.print_error(f"Error checking firewall status: {str(e)}")
        
        return {}


class UserAccountAnalyzer:
    """Analyze user accounts for suspicious activity"""
    
    def __init__(self):
        self.suspicious_accounts = []
        logger.info("UserAccountAnalyzer initialized")
    
    def get_local_users(self):
        """Get local user accounts"""
        logger.info("Analyzing local user accounts")
        ColorOutput.print_info("Analyzing local user accounts...")
        users = []
        
        try:
            ps_command = """
            Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, 
            PasswordExpires, UserMayChangePassword, PasswordRequired, Description |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        data = [data]
                    
                    for user in data:
                        user['risk_level'] = 'LOW'
                        
                        is_suspicious = False
                        reasons = []
                        
                        if not user.get('PasswordRequired', True):
                            is_suspicious = True
                            reasons.append("No password required")
                            user['risk_level'] = 'HIGH'
                        
                        username = user.get('Name', '').lower()
                        suspicious_names = ['admin$', 'support', 'test', 'temp', 'guest']
                        
                        for sus_name in suspicious_names:
                            if sus_name in username:
                                is_suspicious = True
                                reasons.append(f"Suspicious username pattern: {sus_name}")
                                user['risk_level'] = 'MEDIUM'
                        
                        last_logon = user.get('LastLogon')
                        if last_logon:
                            if 'null' in str(last_logon).lower() or not last_logon:
                                is_suspicious = True
                                reasons.append("Account never used")
                                user['risk_level'] = 'MEDIUM'
                        
                        if is_suspicious:
                            user['suspicious'] = True
                            user['reasons'] = reasons
                            self.suspicious_accounts.append(user)
                            logger.warning(f"Suspicious user account: {user.get('Name')} - {reasons}")
                            log_event("SUSPICIOUS_USER", f"{user.get('Name')} - {reasons}", "user_analysis")
                        
                        users.append(user)
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error getting local users: {str(e)}")
            ColorOutput.print_error(f"Error getting local users: {str(e)}")
        
        logger.info(f"Found {len(users)} local users, {len(self.suspicious_accounts)} suspicious")
        return users
    
    def get_admin_users(self):
        """Get users in Administrators group"""
        logger.info("Checking administrator accounts")
        ColorOutput.print_info("Checking administrator accounts...")
        admins = []
        
        try:
            ps_command = """
            Get-LocalGroupMember -Group "Administrators" |
            Select-Object Name, ObjectClass, PrincipalSource |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, dict):
                        data = [data]
                    
                    for admin in data:
                        admin['risk_level'] = 'LOW'
                        admins.append(admin)
                        logger.info(f"Admin account: {admin.get('Name')}")
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error getting admin users: {str(e)}")
            ColorOutput.print_error(f"Error getting admin users: {str(e)}")
        
        return admins


class DLLHijackAnalyzer:
    """Analyze for potential DLL hijacking"""
    
    def __init__(self):
        self.suspicious_dlls = []
        self.whitelist_manager = WhitelistManager()
        logger.info("DLLHijackAnalyzer initialized")
    
    def check_system32_dlls(self):
        """Check for suspicious DLLs in System32"""
        logger.info("Checking System32 for suspicious DLLs")
        ColorOutput.print_info("Checking System32 for suspicious DLLs...")
        suspicious = []
        
        system32_path = r'C:\Windows\System32'
        
        try:
            dlls = [f for f in os.listdir(system32_path) if f.lower().endswith('.dll')]
            
            recent_threshold = datetime.now() - timedelta(days=30)
            
            for dll in dlls[:100]:
                try:
                    dll_path = os.path.join(system32_path, dll)
                    mod_time = datetime.fromtimestamp(os.path.getmtime(dll_path))
                    
                    dll_info = {
                        'name': dll,
                        'path': dll_path,
                        'modified': mod_time.isoformat(),
                        'size': os.path.getsize(dll_path),
                        'risk_level': 'LOW'
                    }
                    
                    dll_lower = dll.lower()
                    for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES:
                        if sus_name in dll_lower:
                            dll_info['suspicious'] = True
                            dll_info['reason'] = f"Suspicious name: {sus_name}"
                            dll_info['risk_level'] = "HIGH"
                            suspicious.append(dll_info)
                            logger.warning(f"Suspicious DLL: {dll}")
                            log_event("SUSPICIOUS_DLL", f"{dll} - Suspicious name", "dll_analysis")
                            break
                            
                    if mod_time > recent_threshold:
                        if 'suspicious' not in dll_info:
                            dll_info['suspicious'] = True
                            dll_info['reason'] = "Recently modified system DLL"
                            dll_info['risk_level'] = "HIGH"
                            suspicious.append(dll_info)
                            logger.warning(f"Recently modified DLL: {dll}")
                            log_event("SUSPICIOUS_DLL", f"{dll} - Recently modified", "dll_analysis")
                except:
                    continue
        except Exception as e:
            logger.error(f"Error checking System32 DLLs: {str(e)}")
            ColorOutput.print_error(f"Error checking System32 DLLs: {str(e)}")
        
        return suspicious


class AntivirusAnalyzer:
    """Check antivirus status"""
    
    def __init__(self):
        self.av_status = {}
        logger.info("AntivirusAnalyzer initialized")
    
    def check_windows_defender(self):
        """Check Windows Defender status"""
        logger.info("Checking Windows Defender status")
        ColorOutput.print_info("Checking Windows Defender status...")
        
        try:
            ps_command = """
            Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled,
            IoavProtectionEnabled, BehaviorMonitorEnabled, AntivirusSignatureLastUpdated |
            ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    status = json.loads(result.stdout)
                    if not status.get('RealTimeProtectionEnabled', False):
                        status['risk_level'] = 'HIGH'
                        logger.warning("Windows Defender Real-Time Protection is disabled")
                        log_event("DEFENDER_DISABLED", "Real-Time Protection disabled", "antivirus_analysis")
                    elif not status.get('AntivirusEnabled', False):
                        status['risk_level'] = 'MEDIUM'
                        logger.warning("Windows Defender Antivirus is disabled")
                    else:
                        status['risk_level'] = 'LOW'
                        logger.info("Windows Defender is enabled")
                    return status
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error checking Windows Defender: {str(e)}")
            ColorOutput.print_error(f"Error checking Windows Defender: {str(e)}")
        
        return {}
    
    def get_defender_exclusions(self):
        """Get Windows Defender exclusions"""
        logger.info("Checking Windows Defender exclusions")
        ColorOutput.print_info("Checking Windows Defender exclusions...")
        
        try:
            ps_command = """
            Get-MpPreference | Select-Object ExclusionPath, ExclusionExtension, 
            ExclusionProcess | ConvertTo-Json
            """
            
            result = subprocess.run(
                ['powershell', '-Command', ps_command],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    exclusions = json.loads(result.stdout)
                    exclusions['risk_level'] = 'MEDIUM' if any([
                        exclusions.get('ExclusionPath'),
                        exclusions.get('ExclusionExtension'),
                        exclusions.get('ExclusionProcess')
                    ]) else 'LOW'
                    
                    if exclusions.get('ExclusionPath'):
                        logger.warning(f"Defender exclusions found: {exclusions.get('ExclusionPath')}")
                        log_event("DEFENDER_EXCLUSIONS", f"Paths: {exclusions.get('ExclusionPath')}", "antivirus_analysis")
                    
                    return exclusions
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.error(f"Error getting Defender exclusions: {str(e)}")
            ColorOutput.print_error(f"Error getting Defender exclusions: {str(e)}")
        
        return {}


class ParentProcessAnalyzer:
    """Analyze parent-child process relationships for suspicious activity"""
    
    def __init__(self):
        self.suspicious_relationships = []
        logger.info("ParentProcessAnalyzer initialized")
    
    def analyze_process_relationships(self, processes_data):
        """Analyze process parent-child relationships"""
        logger.info("Analyzing process relationships")
        ColorOutput.print_info("Analyzing process relationships...")
        suspicious = []
        
        try:
            if not isinstance(processes_data, list):
                processes_data = []
            
            pid_map = {}
            for proc in processes_data:
                if 'pid' in proc:
                    pid_map[proc['pid']] = proc
            
            for proc in processes_data:
                parent_pid = proc.get('ppid') or proc.get('parent_pid')
                
                if parent_pid:
                    parent_proc = pid_map.get(parent_pid)
                    
                    is_suspicious = False
                    reasons = []
                    
                    if not parent_proc and parent_pid != 0:
                        is_suspicious = True
                        reasons.append("Orphan process - parent not found")
                    
                    if parent_proc:
                        parent_name = parent_proc.get('name', '').lower()
                        child_name = proc.get('name', '').lower()
                        
                        if parent_name in ['services.exe', 'svchost.exe', 'winlogon.exe']:
                            if any(sus_name in child_name for sus_name in SuspiciousIndicators.SUSPICIOUS_PROCESS_NAMES):
                                is_suspicious = True
                                reasons.append(f"System process {parent_name} spawning suspicious child {child_name}")
                        
                        if parent_name == 'explorer.exe' and any(cmd in child_name for cmd in ['cmd.exe', 'powershell.exe', 'wscript.exe']):
                            is_suspicious = True
                            reasons.append("Explorer spawning command line tool - potential user execution")
                    
                    if is_suspicious:
                        relationship_info = {
                            'child_pid': proc.get('pid'),
                            'child_name': proc.get('name'),
                            'parent_pid': parent_pid,
                            'parent_name': parent_proc.get('name') if parent_proc else 'Unknown',
                            'reasons': reasons,
                            'risk_level': 'HIGH'
                        }
                        suspicious.append(relationship_info)
                        self.suspicious_relationships.append(relationship_info)
                        logger.warning(f"Suspicious process relationship: {parent_proc.get('name')} -> {proc.get('name')}")
                        log_event("SUSPICIOUS_RELATIONSHIP", f"{parent_proc.get('name')} -> {proc.get('name')}", "relationship_analysis")
            
            return suspicious
        except Exception as e:
            logger.error(f"Error analyzing process relationships: {str(e)}")
            ColorOutput.print_error(f"Error analyzing process relationships: {str(e)}")
            return []


class EvidenceHashAnalyzer:
    """Analyze file hashes for suspicious files"""
    
    def __init__(self):
        self.suspicious_hashes = []
        self.whitelist_manager = WhitelistManager()
        logger.info("EvidenceHashAnalyzer initialized")
    
    def analyze_file_hashes(self, evidence_hashes):
        """Analyze file hashes from evidence collection"""
        logger.info("Analyzing file hashes")
        ColorOutput.print_info("Analyzing file hashes...")
        suspicious = []
        
        try:
            if not isinstance(evidence_hashes, list):
                evidence_hashes = []
            
            for file_info in evidence_hashes:
                file_path = file_info.get('path', '')
                file_hash = file_info.get('sha256', '')
                file_name = file_info.get('name', '')
                
                if not file_name and file_path:
                    file_name = os.path.basename(file_path)
                
                if file_hash and self.whitelist_manager.is_hash_whitelisted(file_hash):
                    continue
                
                is_suspicious = False
                reasons = []
                
                file_path_lower = str(file_path).lower()
                suspicious_dirs = [
                    'temp', 'tmp', 'appdata', 'programdata', 
                    'windows\\tasks', 'windows\\temp'
                ]
                
                for sus_dir in suspicious_dirs:
                    if sus_dir in file_path_lower:
                        is_suspicious = True
                        reasons.append(f"File in suspicious directory: {sus_dir}")
                        break
                
                suspicious_names = [
                    'update.exe', 'installer.exe', 'setup.exe', 'runtime.exe',
                    'svchost.exe', 'lsass.exe', 'csrss.exe'
                ]
                
                file_name_lower = file_name.lower()
                for sus_name in suspicious_names:
                    if sus_name == file_name_lower:
                        is_suspicious = True
                        reasons.append(f"Suspicious file name: {sus_name}")
                        break
                
                if is_suspicious:
                    hash_info = {
                        'file_path': file_path,
                        'file_name': file_name,
                        'sha256': file_hash,
                        'reasons': reasons,
                        'risk_level': 'HIGH',
                        'virustotal_check': 'Required - API key needed'
                    }
                    suspicious.append(hash_info)
                    self.suspicious_hashes.append(hash_info)
                    logger.warning(f"Suspicious hash: {file_name} - {reasons}")
                    log_event("SUSPICIOUS_HASH", f"{file_name} - {reasons}", "hash_analysis")
            
            return suspicious
        except Exception as e:
            logger.error(f"Error analyzing file hashes: {str(e)}")
            ColorOutput.print_error(f"Error analyzing file hashes: {str(e)}")
            return []


class EvidenceNormalizer:
    """Normalize all evidence into a unified format"""

    @staticmethod
    def normalize(
        evidence_type: str,
        source: str,
        data: dict,
        risk_level: str
    ):
        """Normalize evidence into standard format with event time when available."""
        collected_at = datetime.now().isoformat()
        data = add_evidence_time(data if isinstance(data, dict) else {}, collected_at)
        event_time = data.get("timestamp") or collected_at
        return {
            "evidence_id": str(uuid.uuid4()),
            "type": evidence_type,
            "source": source,
            "timestamp": event_time,
            "timestampType": data.get("timestampType", "collected_at"),
            "timeConfidence": data.get("timeConfidence", "medium"),
            "collectedAt": collected_at,
            "risk_level": risk_level,
            "data": data
        }

    @staticmethod
    def normalize_process(proc_info):
        """Normalize process evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="process",
            source="ProcessAnalyzer",
            data=proc_info,
            risk_level=proc_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_network(conn_info):
        """Normalize network evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="network",
            source="NetworkAnalyzer",
            data=conn_info,
            risk_level=conn_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_registry(reg_info):
        """Normalize registry evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="registry",
            source="RegistryAnalyzer",
            data=reg_info,
            risk_level=reg_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_task(task_info):
        """Normalize scheduled task evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="scheduled_task",
            source="ScheduledTaskAnalyzer",
            data=task_info,
            risk_level=task_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_service(service_info):
        """Normalize service evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="service",
            source="ServiceAnalyzer",
            data=service_info,
            risk_level=service_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_startup(startup_info):
        """Normalize startup evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="startup",
            source="StartupAnalyzer",
            data=startup_info,
            risk_level=startup_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_file(file_info):
        """Normalize file evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="file",
            source="FileAnalyzer",
            data=file_info,
            risk_level=file_info.get('risk_level', 'LOW')
        )

    @staticmethod
    def normalize_hash(hash_info):
        """Normalize hash evidence"""
        return EvidenceNormalizer.normalize(
            evidence_type="file_hash",
            source="EvidenceHashAnalyzer",
            data=hash_info,
            risk_level=hash_info.get('risk_level', 'LOW')
        )


class SimpleIncidentBuilder:
    """Build simple incidents from correlated evidence"""

    @staticmethod
    def build(evidences):
        """Build incidents from normalized evidence"""
        incidents_by_key = defaultdict(list)
        
        for ev in evidences:
            if isinstance(ev, dict) and ev.get("risk_level") in ["HIGH", "MEDIUM"]:
                key = SimpleIncidentBuilder._extract_correlation_key(ev)
                if key:
                    incidents_by_key[key].append(ev)
        
        incidents = []
        incident_id = 1
        
        for key, evidence_list in incidents_by_key.items():
            if len(evidence_list) >= 2:
                incident = {
                    "incident_id": f"INC-{incident_id:03}",
                    "type": SimpleIncidentBuilder._determine_incident_type(evidence_list),
                    "severity": SimpleIncidentBuilder._determine_severity(evidence_list),
                    "evidence_count": len(evidence_list),
                    "related_to": key,
                    "evidences": evidence_list[:10],
                    "timestamp": datetime.now().isoformat(),
                    "file_paths": SimpleIncidentBuilder._extract_file_paths(evidence_list)
                }
                incidents.append(incident)
                incident_id += 1
        
        logger.info(f"SimpleIncidentBuilder built {len(incidents)} incidents")
        return incidents
    
    @staticmethod
    def _extract_correlation_key(evidence):
        """Extract correlation key from evidence"""
        data = evidence.get("data", {})
        evidence_type = evidence.get("type", "")
        
        if evidence_type == "process":
            return data.get("name") or data.get("exe", "").split("\\")[-1]
        elif evidence_type == "network":
            return data.get("local_addr", "").split(":")[-1] if ":" in data.get("local_addr", "") else ""
        elif evidence_type == "file":
            return data.get("name", "")
        elif evidence_type == "scheduled_task":
            return data.get("TaskName", "")
        elif evidence_type == "service":
            return data.get("service_name", "")
        elif evidence_type == "registry":
            return data.get("path", "")
        elif evidence_type == "startup":
            return data.get("name", "")
        
        return None
    
    @staticmethod
    def _extract_file_paths(evidence_list):
        """Extract file paths from evidence list"""
        file_paths = []
        for ev in evidence_list:
            data = ev.get("data", {})
            if "exe" in data and data["exe"]:
                file_paths.append(data["exe"])
            elif "path" in data and data["path"]:
                file_paths.append(data["path"])
            elif "file_path" in data and data["file_path"]:
                file_paths.append(data["file_path"])
        return list(set(file_paths))
    
    @staticmethod
    def _determine_incident_type(evidence_list):
        """Determine incident type from evidence"""
        types = set()
        for ev in evidence_list:
            types.add(ev.get("type", ""))
        
        if len(types) > 1:
            return "Multi-Vector Attack"
        elif "process" in types:
            return "Malicious Process"
        elif "network" in types:
            return "Suspicious Network Activity"
        elif "registry" in types:
            return "Persistence Mechanism"
        elif "scheduled_task" in types:
            return "Scheduled Task Attack"
        elif "service" in types:
            return "Malicious Service"
        elif "file" in types:
            return "Malicious File"
        elif "startup" in types:
            return "Startup Persistence"
        
        return "Suspicious Activity"
    
    @staticmethod
    def _determine_severity(evidence_list):
        """Determine incident severity from evidence"""
        high_count = sum(1 for ev in evidence_list if ev.get("risk_level") == "HIGH")
        medium_count = sum(1 for ev in evidence_list if ev.get("risk_level") == "MEDIUM")
        
        if high_count >= 2:
            return "CRITICAL"
        elif high_count >= 1 or medium_count >= 3:
            return "HIGH"
        elif medium_count >= 2:
            return "MEDIUM"
        return "LOW"


class ReasoningEngine:
    """Provide explanations for evidence and incidents"""

    @staticmethod
    def explain_evidence(evidence):
        """Generate explanation for individual evidence"""
        explanations = []
        data = evidence.get("data", {})
        evidence_type = evidence.get("type", "")
        
        risk_level = evidence.get("risk_level", "LOW")
        if risk_level == "HIGH":
            explanations.append("This finding has HIGH risk level indicating potential security threat")
        elif risk_level == "MEDIUM":
            explanations.append("This finding requires attention and further investigation")
        
        if evidence_type == "process":
            reasons = data.get("suspicion_reasons", [])
            if reasons:
                explanations.append(f"Process flagged because: {', '.join(reasons[:3])}")
            
            if data.get("connections_count", 0) > 0:
                explanations.append("Process has network activity - check for C2 communication")
            
            if data.get("cpu_percent", 0) > 80:
                explanations.append("High CPU usage may indicate malicious activity")
                
        elif evidence_type == "network":
            if data.get("suspicious", False):
                explanations.append(f"Suspicious connection: {data.get('reason', 'Unknown')}")
            
            if "LISTEN" in data.get("status", ""):
                explanations.append("Port is listening - check if legitimate service")
                
        elif evidence_type == "registry":
            if data.get("suspicious", False):
                reasons = data.get("reasons", [])
                if reasons:
                    explanations.append(f"Suspicious registry entry: {', '.join(reasons[:2])}")
                explanations.append("Registry persistence mechanisms can survive reboot")
                
        elif evidence_type == "scheduled_task":
            if data.get("suspicious", False):
                reasons = data.get("reasons", [])
                if reasons:
                    explanations.append(f"Suspicious task: {', '.join(reasons[:2])}")
                explanations.append("Scheduled tasks can maintain persistence")
                
        elif evidence_type == "service":
            if data.get("suspicious", False):
                reasons = data.get("reasons", [])
                if reasons:
                    explanations.append(f"Suspicious service: {', '.join(reasons[:2])}")
                explanations.append("Malicious services run with SYSTEM privileges")
                
        elif evidence_type == "file":
            if "suspicious_strings" in data:
                explanations.append("File contains suspicious strings indicating malware")
            if data.get("risk_level") == "HIGH":
                explanations.append("File in suspicious location or with malicious characteristics")
                
        elif evidence_type == "file_hash":
            reasons = data.get("reasons", [])
            if reasons:
                explanations.append(f"Suspicious file: {', '.join(reasons[:2])}")
            explanations.append("Hash should be checked against threat intelligence feeds")
        
        if risk_level in ["HIGH", "CRITICAL"]:
            explanations.append("RECOMMENDATION: Immediate investigation required")
            explanations.append("RECOMMENDATION: Consider quarantining related files")
        elif risk_level == "MEDIUM":
            explanations.append("RECOMMENDATION: Review and monitor")
        
        return explanations[:5]
    
    @staticmethod
    def explain_incident(incident):
        """Generate explanation for incident"""
        explanations = []
        
        incident_type = incident.get("type", "")
        severity = incident.get("severity", "")
        evidence_count = incident.get("evidence_count", 0)
        
        explanations.append(f"Incident Type: {incident_type}")
        explanations.append(f"Severity: {severity}")
        explanations.append(f"Correlated Evidence: {evidence_count} items")
        
        if "Persistence" in incident_type:
            explanations.append("This incident involves persistence mechanisms")
            explanations.append("Attacker maintains access across reboots")
            explanations.append("Check all persistence locations: Registry, Tasks, Services, Startup")
            
        elif "Malicious Process" in incident_type:
            explanations.append("This incident involves suspicious processes")
            explanations.append("Check process memory, network connections, and parent relationships")
            explanations.append("Consider terminating and quarantining the process executable")
            
        elif "Network Activity" in incident_type:
            explanations.append("This incident involves suspicious network communication")
            explanations.append("Check firewall logs and network captures")
            explanations.append("Look for C2 (Command & Control) patterns")
            
        elif "Multi-Vector" in incident_type:
            explanations.append("This is a complex multi-vector attack")
            explanations.append("Multiple attack techniques detected")
            explanations.append("Comprehensive investigation required")
        
        if severity in ["CRITICAL", "HIGH"]:
            explanations.append("IMMEDIATE ACTION REQUIRED:")
            explanations.append("1. Isolate system from network")
            explanations.append("2. Terminate malicious processes")
            explanations.append("3. Quarantine associated files")
            explanations.append("4. Preserve memory and disk evidence")
            explanations.append("5. Contact security team immediately")
        elif severity == "MEDIUM":
            explanations.append("INVESTIGATION REQUIRED:")
            explanations.append("1. Review all correlated evidence")
            explanations.append("2. Check system logs")
            explanations.append("3. Monitor for further activity")
        
        return explanations
    
    @staticmethod
    def add_explanations_to_findings(all_findings):
        """Add explanations to all findings"""
        for key, findings in all_findings.items():
            if isinstance(findings, list):
                for i, finding in enumerate(findings):
                    if isinstance(finding, dict):
                        if "type" in finding:
                            finding["explanations"] = ReasoningEngine.explain_evidence(finding)
                        elif "incident_id" in finding:
                            finding["explanations"] = ReasoningEngine.explain_incident(finding)
                        elif "suspicion_score" in finding:
                            finding["explanations"] = ReasoningEngine.explain_evidence({
                                "type": "process",
                                "risk_level": finding.get("risk_level", "LOW"),
                                "data": finding
                            })
        
        return all_findings


class IncidentCorrelator:
    """
    Correlate multiple suspicious findings into security incidents
    """

    def __init__(self):
        logger.info("IncidentCorrelator initialized")

    def correlate(self, findings: dict):
        incidents = []
        incident_id = 1

        processes = findings.get("suspicious_processes", [])
        network = findings.get("suspicious_connections", [])
        tasks = findings.get("suspicious_tasks", [])
        powershell = findings.get("powershell_events", [])
        startup = findings.get("suspicious_startups", [])
        registry = findings.get("suspicious_registry", [])
        services = findings.get("suspicious_services", [])

        logger.info(f"Starting correlation with {len(processes)} processes, {len(network)} network connections, {len(tasks)} tasks")

        for proc in processes:
            if proc.get("risk_level") == "HIGH" and "powershell" in proc.get("name", "").lower():
                related_conns = [
                    c for c in network
                    if c.get("pid") == proc.get("pid")
                ]

                if related_conns:
                    incident = {
                        "incident_id": f"INC-{incident_id:03}",
                        "severity": "CRITICAL",
                        "type": "Backdoor / C2 Activity",
                        "description": "Suspicious PowerShell process with network communication",
                        "evidence": {
                            "process": {
                                "name": proc.get("name"),
                                "pid": proc.get("pid"),
                                "reasons": proc.get("suspicion_reasons"),
                                "attack_chain": proc.get("attack_chain")
                            },
                            "network": related_conns
                        },
                        "file_paths": [proc.get("exe")] if proc.get("exe") else []
                    }
                    incidents.append(incident)
                    logger.critical(f"Incident created: {incident['incident_id']} - {incident['type']}")
                    log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")
                    incident_id += 1

        for task in tasks:
            if task.get("risk_level") == "HIGH":
                file_paths = []
                if task.get("Actions"):
                    import re
                    paths = re.findall(r'[a-zA-Z]:\\[^\s]+', str(task.get("Actions")))
                    file_paths.extend(paths)
                
                incident = {
                    "incident_id": f"INC-{incident_id:03}",
                    "severity": "HIGH",
                    "type": "Persistence Mechanism",
                    "description": "Suspicious scheduled task detected",
                    "evidence": {
                        "scheduled_task": task
                    },
                    "file_paths": file_paths
                }
                incidents.append(incident)
                logger.warning(f"Incident created: {incident['incident_id']} - {incident['type']}")
                log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")
                incident_id += 1

        for item in startup:
            if item.get("risk_level") == "HIGH":
                incident = {
                    "incident_id": f"INC-{incident_id:03}",
                    "severity": "HIGH",
                    "type": "Startup Persistence",
                    "description": "Suspicious startup entry detected",
                    "evidence": {
                        "startup_item": item
                    },
                    "file_paths": [item.get("path")] if item.get("path") else []
                }
                incidents.append(incident)
                logger.warning(f"Incident created: {incident['incident_id']} - {incident['type']}")
                log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")
                incident_id += 1

        for reg_entry in registry:
            if reg_entry.get("risk_level") == "HIGH":
                file_paths = []
                if reg_entry.get("value") and os.path.exists(str(reg_entry.get("value"))):
                    file_paths.append(reg_entry.get("value"))
                
                incident = {
                    "incident_id": f"INC-{incident_id:03}",
                    "severity": "HIGH",
                    "type": "Registry Persistence",
                    "description": "Suspicious registry autorun entry",
                    "evidence": {
                        "registry_entry": reg_entry
                    },
                    "file_paths": file_paths
                }
                incidents.append(incident)
                logger.warning(f"Incident created: {incident['incident_id']} - {incident['type']}")
                log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")
                incident_id += 1

        for service in services:
            if service.get("risk_level") == "HIGH":
                file_paths = [service.get("file_path")] if service.get("file_path") else []
                incident = {
                    "incident_id": f"INC-{incident_id:03}",
                    "severity": "HIGH",
                    "type": "Suspicious Service",
                    "description": "Suspicious Windows service detected",
                    "evidence": {
                        "service": service
                    },
                    "file_paths": file_paths
                }
                incidents.append(incident)
                logger.warning(f"Incident created: {incident['incident_id']} - {incident['type']}")
                log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")
                incident_id += 1

        medium_risks = [
            p for p in processes if p.get("risk_level") == "MEDIUM"
        ]

        if len(medium_risks) >= 3:
            incident = {
                "incident_id": f"INC-{incident_id:03}",
                "severity": "MEDIUM",
                "type": "Suspicious Activity Cluster",
                "description": "Multiple medium-risk indicators detected",
                "evidence": medium_risks[:5],
                "file_paths": [p.get("exe") for p in medium_risks if p.get("exe")]
            }
            incidents.append(incident)
            logger.info(f"Incident created: {incident['incident_id']} - {incident['type']}")
            log_event("INCIDENT_CREATED", f"{incident['incident_id']} - {incident['type']}", "correlation")

        logger.info(f"Correlation complete: Created {len(incidents)} incidents")
        return incidents


class ReportGenerator:
    """Generate comprehensive DFIR report"""
    
    def __init__(self, output_dir=r"C:\ForensicNexus\reports"):
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        self.output_dir = os.path.join(output_dir, f"analysis_{self.timestamp}")
        
        os.makedirs(self.output_dir, exist_ok=True)
        logger.info(f"ReportGenerator initialized. Output directory: {self.output_dir}")
    
    def generate_json_report(self, data, filename):
        """Generate JSON report"""
        filepath = os.path.join(self.output_dir, f"{filename}_{self.timestamp}.json")
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4, default=str)
            logger.info(f"JSON report saved: {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Error generating JSON report: {str(e)}")
            ColorOutput.print_error(f"Error generating JSON report: {str(e)}")
            return None
    
    def generate_text_report(self, findings, filename):
        """Generate text summary report"""
        filepath = os.path.join(self.output_dir, f"{filename}_{self.timestamp}.txt")
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("=" * 80 + "\n")
                f.write("WINDOWS DFIR SECURITY SCAN REPORT\n")
                f.write("=" * 80 + "\n\n")
                f.write(f"Scan Date: {datetime.now().isoformat()}\n")
                f.write(f"Hostname: {socket.gethostname()}\n")
                f.write(f"Username: {os.getenv('USERNAME')}\n")
                f.write("\n" + "=" * 80 + "\n\n")
                
                for category, items in findings.items():
                    f.write(f"\n{'='*80}\n")
                    f.write(f"{category.upper()}\n")
                    f.write(f"{'='*80}\n\n")
                    
                    if isinstance(items, list):
                        f.write(f"Total items found: {len(items)}\n\n")
                        
                        for item in items:
                            if isinstance(item, dict):
                                for key, value in item.items():
                                    f.write(f"{key}: {value}\n")
                                f.write("\n" + "-" * 40 + "\n\n")
                    else:
                        f.write(f"{items}\n\n")
            
            logger.info(f"Text report saved: {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Error generating text report: {str(e)}")
            ColorOutput.print_error(f"Error generating text report: {str(e)}")
            return None
    
    def generate_summary(self, all_findings):
        """Generate executive summary"""
        summary = {
            'scan_date': datetime.now().isoformat(),
            'hostname': socket.gethostname(),
            'total_findings': 0,
            'critical_findings': 0,
            'warning_findings': 0,
            'info_findings': 0,
            'categories': {}
        }
        
        for category, findings in all_findings.items():
            if isinstance(findings, list):
                count = len(findings)
                summary['total_findings'] += count
                summary['categories'][category] = count
                
                high_risk = sum(
                    1 for item in findings
                    if isinstance(item, dict) and item.get('risk_level') == 'HIGH'
                )
                medium_risk = sum(
                    1 for item in findings
                    if isinstance(item, dict) and item.get('risk_level') == 'MEDIUM'
                )
                low_risk = sum(
                    1 for item in findings
                    if isinstance(item, dict) and item.get('risk_level') == 'LOW'
                )
                
                summary['critical_findings'] += high_risk
                summary['warning_findings'] += medium_risk
                summary['info_findings'] += low_risk
        
        logger.info(f"Summary generated: {summary['total_findings']} total findings, {summary['critical_findings']} critical")
        
        summary['summary_counts'] = {
            'high': summary['critical_findings'],
            'medium': summary['warning_findings'],
            'low': summary['info_findings'],
            'total': summary['total_findings']
        }
        
        return summary


class WindowsDFIRScanner:
    """Main DFIR scanner class"""
    
    def __init__(self, scan_mode="quick"):
        """
        scan_mode: "quick" or "full"
        Default is "quick" for better performance
        """
        self.scan_mode = scan_mode
        self.analyzers = {
            'file': FileAnalyzer(),
            'process': ProcessAnalyzer(),
            'network': NetworkAnalyzer(),
            'registry': RegistryAnalyzer(),
            'scheduled_task': ScheduledTaskAnalyzer(),
            'service': ServiceAnalyzer(),
            'startup': StartupAnalyzer(),
            'event_log': EventLogAnalyzer(),
            'wmi': WMIAnalyzer(),
            'browser': BrowserAnalyzer(),
            'prefetch': PrefetchAnalyzer(),
            'hosts': HostsFileAnalyzer(),
            'firewall': FirewallAnalyzer(),
            'user': UserAccountAnalyzer(),
            'dll': DLLHijackAnalyzer(),
            'antivirus': AntivirusAnalyzer(),
            'parent_process': ParentProcessAnalyzer(),
            'evidence_hash': EvidenceHashAnalyzer()
        }
        
        self.quarantine_manager = QuarantineManager()
        self.recovery_manager = RecoveryManager()
        self.postmortem_generator = PostmortemGenerator()
        self.normalizer = EvidenceNormalizer()
        self.simple_incident_builder = SimpleIncidentBuilder()
        self.reasoning_engine = ReasoningEngine()
        self.correlator = IncidentCorrelator()
        
        self.report_generator = ReportGenerator()
        self.all_findings = {}
        self.normalized_evidence = []
        
        logger.info(f"WindowsDFIRScanner initialized (mode: {scan_mode})")
        log_event("SCANNER_INIT", f"Scanner initialized in {scan_mode} mode", "system")
    
    def print_banner(self):
        """Print tool banner"""
        banner = """
        ╔════════════════════════════════════════════════════════════════╗
        ║                                                                ║
        ║          Windows DFIR Security Scanner v4.3                    ║
        ║          Professional Edition - Production Ready               ║
        ║          Quarantine + Recovery + Postmortem + AI Engine        ║
        ║                                                                ║
        ╚════════════════════════════════════════════════════════════════╝
        """
        print(ColorOutput.CYAN + banner + ColorOutput.RESET)
        print(ColorOutput.CYAN + f"Scan Mode: {self.scan_mode.upper()}" + ColorOutput.RESET)
        log_event("BANNER", f"Scanner started in {self.scan_mode} mode", "system")
    
    def run_process_behavior_analysis(self):
        """Analyze process behavior based on collected raw process data"""
        ColorOutput.print_header("PROCESS BEHAVIOR ANALYSIS")
        
        try:
            processes = self.all_findings.get("processes", [])
            
            if not processes:
                ColorOutput.print_warning("No process data found")
                return []
            
            suspicious = self.analyzers['process'].analyze_process_behavior(processes)
            
            self.all_findings["process_behavior_analysis"] = suspicious
            
            ColorOutput.print_success(f"Analyzed {len(processes)} processes behavior")
            
            if suspicious:
                ColorOutput.print_critical(
                    f"Found {len(suspicious)} suspicious process behaviors!"
                )
                
                for proc in suspicious[:5]:
                    ColorOutput.print_warning(
                        f"  - {proc.get('name')} (PID: {proc.get('pid')})"
                    )
                    for reason in proc.get("reasons", [])[:3]:
                        print(f"      • {reason}")
                    
                    if proc.get('attack_chain'):
                        ColorOutput.print_info(f"      Attack chain: {proc.get('attack_chain')}")
            else:
                ColorOutput.print_success("No suspicious process behavior detected")
            
            return suspicious
                
        except Exception as e:
            logger.error(f"Error during process behavior analysis: {str(e)}")
            ColorOutput.print_error(
                f"Error during process behavior analysis: {str(e)}"
            )
            return []
    
    def run_hash_threat_analysis(self):
        """Analyze collected file hashes for threat intelligence"""
        ColorOutput.print_header("HASH THREAT ANALYSIS")
        
        try:
            hashes = self.all_findings.get("evidence_hashes", [])
            
            if not hashes:
                ColorOutput.print_warning("No file hashes found")
                return []
            
            suspicious = self.analyzers["evidence_hash"].analyze_file_hashes(hashes)
            
            self.all_findings["hash_threat_analysis"] = suspicious
            
            ColorOutput.print_success(f"Analyzed {len(hashes)} file hashes")
            
            if suspicious:
                ColorOutput.print_critical(
                    f"Found {len(suspicious)} suspicious hashes!"
                )
                
                for item in suspicious[:5]:
                    ColorOutput.print_warning(
                        f"  - {item.get('file_name', 'Unknown')}"
                    )
                    ColorOutput.print_info(
                        f"    Path: {item.get('file_path', 'Unknown')}"
                    )
                    for reason in item.get("reasons", [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No malicious hashes detected")
            
            return suspicious
                
        except Exception as e:
            logger.error(f"Error during hash threat analysis: {str(e)}")
            ColorOutput.print_error(
                f"Error during hash threat analysis: {str(e)}"
            )
            return []
    
    def run_threat_correlation(self):
        """Run Threat Correlation Engine"""
        ColorOutput.print_header("THREAT CORRELATION ENGINE")
        
        try:
            incidents = self.correlator.correlate(self.all_findings)
            self.all_findings["incidents"] = incidents
            
            if incidents:
                ColorOutput.print_critical(f"Detected {len(incidents)} security incidents!")
                
                for inc in incidents[:5]:
                    ColorOutput.print_warning(
                        f"  {inc['incident_id']} | {inc['severity']} | {inc['type']}"
                    )
                    ColorOutput.print_info(f"    Description: {inc['description']}")
                    
                    evidence = inc.get('evidence', {})
                    for key, value in evidence.items():
                        if isinstance(value, dict):
                            if 'name' in value:
                                print(f"      • {key}: {value['name']}")
                            elif 'TaskName' in value:
                                print(f"      • {key}: {value['TaskName']}")
                            if 'attack_chain' in value and value['attack_chain']:
                                print(f"      • Attack chain: {value['attack_chain']}")
                        elif isinstance(value, list):
                            print(f"      • {key}: {len(value)} items")
                    
                    file_paths = inc.get('file_paths', [])
                    if file_paths:
                        print(f"      • File paths: {', '.join(file_paths[:3])}")
                
                severity_counts = {}
                for inc in incidents:
                    severity = inc.get('severity', 'UNKNOWN')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                print("\nIncident Severity Summary:")
                for severity, count in severity_counts.items():
                    if severity == "CRITICAL":
                        ColorOutput.print_critical(f"  {severity}: {count}")
                    elif severity == "HIGH":
                        ColorOutput.print_warning(f"  {severity}: {count}")
                    else:
                        ColorOutput.print_info(f"  {severity}: {count}")
            else:
                ColorOutput.print_success("No correlated incidents detected")
            
            return incidents
                
        except Exception as e:
            logger.error(f"Error during threat correlation: {str(e)}")
            ColorOutput.print_error(f"Error during threat correlation: {str(e)}")
            return []
    
    def run_evidence_normalization_phase(self):
        """Run evidence normalization phase"""
        ColorOutput.print_header("EVIDENCE NORMALIZATION PHASE")
        
        try:
            all_raw_findings = []
            
            processes = self.all_findings.get("processes", [])
            for proc in processes:
                normalized = self.normalizer.normalize_process(proc)
                all_raw_findings.append(normalized)
            
            network_conns = self.all_findings.get("network_connections", [])
            for conn in network_conns:
                normalized = self.normalizer.normalize_network(conn)
                all_raw_findings.append(normalized)
            
            registry_entries = self.all_findings.get("suspicious_registry", [])
            for reg in registry_entries:
                normalized = self.normalizer.normalize_registry(reg)
                all_raw_findings.append(normalized)
            
            tasks = self.all_findings.get("suspicious_tasks", [])
            for task in tasks:
                normalized = self.normalizer.normalize_task(task)
                all_raw_findings.append(normalized)
            
            services = self.all_findings.get("suspicious_services", [])
            for svc in services:
                normalized = self.normalizer.normalize_service(svc)
                all_raw_findings.append(normalized)
            
            startups = self.all_findings.get("suspicious_startups", [])
            for startup in startups:
                normalized = self.normalizer.normalize_startup(startup)
                all_raw_findings.append(normalized)
            
            files = self.all_findings.get("suspicious_files", [])
            for file in files:
                normalized = self.normalizer.normalize_file(file)
                all_raw_findings.append(normalized)
            
            self.normalized_evidence = all_raw_findings
            self.all_findings["normalized_evidence"] = all_raw_findings
            
            ColorOutput.print_success(f"Normalized {len(all_raw_findings)} evidence items")
            
            high_risk = sum(1 for ev in all_raw_findings if ev.get("risk_level") == "HIGH")
            medium_risk = sum(1 for ev in all_raw_findings if ev.get("risk_level") == "MEDIUM")
            low_risk = sum(1 for ev in all_raw_findings if ev.get("risk_level") == "LOW")
            
            ColorOutput.print_info(f"High risk: {high_risk}, Medium risk: {medium_risk}, Low risk: {low_risk}")
            
            return all_raw_findings
                
        except Exception as e:
            logger.error(f"Error during evidence normalization: {str(e)}")
            ColorOutput.print_error(f"Error during evidence normalization: {str(e)}")
            return []
    
    def run_simple_incident_detection(self):
        """Run simple incident detection"""
        ColorOutput.print_header("SIMPLE INCIDENT DETECTION")
        
        try:
            incidents = self.simple_incident_builder.build(self.normalized_evidence)
            self.all_findings["simple_incidents"] = incidents
            
            if incidents:
                ColorOutput.print_critical(f"Detected {len(incidents)} simple incidents!")
                
                for inc in incidents[:5]:
                    ColorOutput.print_warning(
                        f"  {inc['incident_id']} | {inc['severity']} | {inc['type']}"
                    )
                    ColorOutput.print_info(f"    Related to: {inc['related_to']}")
                    ColorOutput.print_info(f"    Evidence items: {inc['evidence_count']}")
                    
                    if inc['evidences']:
                        first_ev = inc['evidences'][0]
                        data = first_ev.get("data", {})
                        ColorOutput.print_info(f"    First evidence: {data.get('name', 'Unknown')}")
                    
                    file_paths = inc.get('file_paths', [])
                    if file_paths:
                        print(f"      • File paths: {', '.join(file_paths[:3])}")
                
                severity_counts = {}
                for inc in incidents:
                    severity = inc.get('severity', 'UNKNOWN')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                print("\nSimple Incident Severity Summary:")
                for severity, count in severity_counts.items():
                    if severity == "CRITICAL":
                        ColorOutput.print_critical(f"  {severity}: {count}")
                    elif severity == "HIGH":
                        ColorOutput.print_warning(f"  {severity}: {count}")
                    elif severity == "MEDIUM":
                        ColorOutput.print_info(f"  {severity}: {count}")
                    else:
                        ColorOutput.print_info(f"  {severity}: {count}")
            else:
                ColorOutput.print_success("No simple incidents detected")
            
            return incidents
                
        except Exception as e:
            logger.error(f"Error during simple incident detection: {str(e)}")
            ColorOutput.print_error(f"Error during simple incident detection: {str(e)}")
            return []
    
    def run_investigator_explanations(self):
        """Add investigator explanations to findings"""
        ColorOutput.print_header("INVESTIGATOR EXPLANATIONS")
        
        try:
            self.all_findings = self.reasoning_engine.add_explanations_to_findings(self.all_findings)
            
            for ev in self.normalized_evidence:
                ev["explanations"] = self.reasoning_engine.explain_evidence(ev)
            
            ColorOutput.print_success("Added investigator explanations to all findings")
            
            high_risk_items = [ev for ev in self.normalized_evidence if ev.get("risk_level") == "HIGH"]
            if high_risk_items:
                ColorOutput.print_info("Example explanations for high-risk items:")
                for i, item in enumerate(high_risk_items[:3]):
                    data = item.get("data", {})
                    ColorOutput.print_warning(f"  {i+1}. {data.get('name', 'Unknown')} ({item.get('type')})")
                    explanations = item.get("explanations", [])
                    for exp in explanations[:2]:
                        print(f"      • {exp}")
            
            return self.all_findings
                
        except Exception as e:
            logger.error(f"Error adding investigator explanations: {str(e)}")
            ColorOutput.print_error(f"Error adding investigator explanations: {str(e)}")
            return self.all_findings
    
    def run_quarantine_phase(self, auto_mode: bool = True) -> List[Dict]:
        """
        Quarantine phase - automatically quarantine HIGH risk files
        Kill Process → Quarantine → Update Report
        """
        logger.info(f"Starting quarantine phase (auto_mode={auto_mode})")
        ColorOutput.print_header("AUTOMATED QUARANTINE PHASE")
        
        try:
            quarantine_candidates = []
            
            suspicious_files = self.all_findings.get("suspicious_files", [])
            for file_info in suspicious_files:
                if file_info.get("risk_level") == "HIGH" and file_info.get("path"):
                    if is_system_path(file_info.get("path")):
                        logger.debug(f"Skipping system path file: {file_info.get('path')}")
                        continue
                    quarantine_candidates.append({
                        'path': file_info.get('path'),
                        'reason': f"Suspicious file in {file_info.get('path', 'unknown')}",
                        'source': 'file_scan',
                        'risk_level': 'HIGH'
                    })
            
            suspicious_procs = self.all_findings.get("suspicious_processes", [])
            for proc_info in suspicious_procs:
                if proc_info.get("risk_level") == "HIGH" and proc_info.get("exe"):
                    if os.path.exists(proc_info.get("exe", "")):
                        if is_system_path(proc_info.get("exe")):
                            logger.debug(f"Skipping system path process: {proc_info.get('exe')}")
                            continue
                        quarantine_candidates.append({
                            'path': proc_info.get('exe'),
                            'reason': f"Suspicious process: {proc_info.get('name', 'unknown')}",
                            'source': 'process',
                            'pid': proc_info.get('pid'),
                            'risk_level': 'HIGH'
                        })
            
            suspicious_startups = self.all_findings.get("suspicious_startups", [])
            for startup_info in suspicious_startups:
                if startup_info.get("risk_level") == "HIGH" and startup_info.get("path"):
                    if os.path.exists(startup_info.get("path", "")):
                        if is_system_path(startup_info.get("path")):
                            logger.debug(f"Skipping system path startup: {startup_info.get('path')}")
                            continue
                        quarantine_candidates.append({
                            'path': startup_info.get('path'),
                            'reason': f"Suspicious startup item: {startup_info.get('name', 'unknown')}",
                            'source': 'startup',
                            'risk_level': 'HIGH'
                        })
            
            suspicious_services = self.all_findings.get("suspicious_services", [])
            for service_info in suspicious_services:
                if service_info.get("risk_level") == "HIGH" and service_info.get("file_path"):
                    if os.path.exists(service_info.get("file_path", "")):
                        if is_system_path(service_info.get("file_path")):
                            logger.debug(f"Skipping system path service: {service_info.get('file_path')}")
                            continue
                        quarantine_candidates.append({
                            'path': service_info.get('file_path'),
                            'reason': f"Suspicious service: {service_info.get('service_name', 'unknown')}",
                            'source': 'service',
                            'risk_level': 'HIGH'
                        })
            
            incidents = self.all_findings.get("incidents", [])
            for incident in incidents:
                if incident.get("severity") in ["CRITICAL", "HIGH"]:
                    file_paths = incident.get("file_paths", [])
                    for file_path in file_paths:
                        if file_path and os.path.exists(file_path):
                            if is_system_path(file_path):
                                logger.debug(f"Skipping system path from incident: {file_path}")
                                continue
                            quarantine_candidates.append({
                                'path': file_path,
                                'reason': f"From incident {incident.get('incident_id')}: {incident.get('type')}",
                                'source': 'incident',
                                'incident_id': incident.get('incident_id'),
                                'risk_level': 'HIGH'
                            })
            
            unique_candidates = {}
            for candidate in quarantine_candidates:
                path = candidate['path']
                if path not in unique_candidates:
                    unique_candidates[path] = candidate
            
            candidates_list = list(unique_candidates.values())
            
            if not candidates_list:
                logger.info("No HIGH risk files found to quarantine")
                ColorOutput.print_success("No HIGH risk files found to quarantine")
                return []
            
            logger.warning(f"Found {len(candidates_list)} HIGH risk files to quarantine")
            ColorOutput.print_warning(f"Found {len(candidates_list)} HIGH risk files to quarantine")
            
            proceed = auto_mode
            
            if not auto_mode:
                print()
                ColorOutput.print_warning("The following files will be quarantined:")
                for i, candidate in enumerate(candidates_list[:10]):
                    print(f"  {i+1}. {candidate['path']}")
                    print(f"     Reason: {candidate['reason']}")
                
                if len(candidates_list) > 10:
                    print(f"     ... and {len(candidates_list) - 10} more")
                print()
                print("Proceeding with quarantine in 3 seconds...")
                time.sleep(3)
                proceed = True
            
            if not proceed:
                logger.info("Quarantine cancelled")
                ColorOutput.print_info("Quarantine cancelled")
                return []
            
            quarantine_results = []
            for candidate in candidates_list:
                incident_id = candidate.get('incident_id', '')
                if not incident_id:
                    for inc in self.all_findings.get("incidents", []):
                        if inc.get("severity") in ["CRITICAL", "HIGH"]:
                            incident_id = inc.get("incident_id", "")
                            break
                
                result = self.quarantine_manager.quarantine_file(
                    file_path=candidate['path'],
                    reason=candidate['reason'],
                    risk_level=candidate.get('risk_level', 'HIGH')
                )
                
                quarantine_results.append(result)
                
                if result.get("status") == "success":
                    self._mark_as_quarantined(candidate['path'], result)
            
            self.all_findings["quarantine_results"] = quarantine_results
            self.all_findings["quarantined_files"] = self.quarantine_manager.get_quarantine_list()
            
            success_count = sum(1 for r in quarantine_results if r.get("status") == "success")
            error_count = sum(1 for r in quarantine_results if r.get("status") == "error")
            blocked_count = sum(1 for r in quarantine_results if r.get("status") == "blocked")
            
            logger.info(f"Quarantine complete: Success={success_count}, Error={error_count}, Blocked={blocked_count}")
            print()
            ColorOutput.print_header("QUARANTINE SUMMARY")
            ColorOutput.print_success(f"Successfully quarantined: {success_count}")
            if error_count > 0:
                ColorOutput.print_error(f"Failed: {error_count}")
            if blocked_count > 0:
                ColorOutput.print_warning(f"Blocked (system files/whitelist): {blocked_count}")
            
            return quarantine_results
            
        except Exception as e:
            logger.error(f"Error during quarantine phase: {str(e)}")
            ColorOutput.print_error(f"Error during quarantine phase: {str(e)}")
            return []
    
    def _mark_as_quarantined(self, file_path, quarantine_result):
        """Mark a finding as quarantined in the all_findings structure"""
        for finding in self.all_findings.get("suspicious_files", []):
            if finding.get("path") == file_path:
                finding["quarantined"] = True
                finding["quarantine_path"] = quarantine_result.get("quarantine_path")
                break
        
        for finding in self.all_findings.get("suspicious_processes", []):
            if finding.get("exe") == file_path:
                finding["quarantined"] = True
                finding["quarantine_path"] = quarantine_result.get("quarantine_path")
                break
        
        for finding in self.all_findings.get("suspicious_startups", []):
            if finding.get("path") == file_path:
                finding["quarantined"] = True
                finding["quarantine_path"] = quarantine_result.get("quarantine_path")
                break
        
        for finding in self.all_findings.get("suspicious_services", []):
            if finding.get("file_path") == file_path:
                finding["quarantined"] = True
                finding["quarantine_path"] = quarantine_result.get("quarantine_path")
                break
    
    def run_recovery_phase(self) -> Dict:
        """Run recovery phase to clean up persistence and verify system"""
        logger.info("Starting recovery phase")
        ColorOutput.print_header("SYSTEM RECOVERY PHASE")
        
        try:
            recovery_results = self.recovery_manager.perform_recovery(auto_mode=True)
            
            registry_persistence = check_registry_run_keys()
            startup_persistence = check_startup_folder()
            
            if registry_persistence:
                ColorOutput.print_warning(f"Found {len(registry_persistence)} registry persistence entries")
                for item in registry_persistence[:3]:
                    print(f"  • {item['name']} -> {item['value']}")
                
                recovery_results["registry_persistence"] = registry_persistence
            
            if startup_persistence:
                ColorOutput.print_warning(f"Found {len(startup_persistence)} startup persistence entries")
                for item in startup_persistence[:3]:
                    print(f"  • {item['name']} in {item['location']}")
                
                recovery_results["startup_persistence"] = startup_persistence
            
            self.all_findings["recovery_results"] = recovery_results
            
            ColorOutput.print_success(f"Recovery completed with {len(recovery_results.get('actions_taken', []))} actions")
            
            if recovery_results.get("startup_cleanup"):
                ColorOutput.print_info(f"Cleaned {len(recovery_results['startup_cleanup'])} startup entries")
            
            if recovery_results.get("registry_cleanup"):
                ColorOutput.print_info(f"Cleaned {len(recovery_results['registry_cleanup'])} registry entries")
            
            integrity = recovery_results.get("integrity_check", {})
            if integrity.get("passed"):
                ColorOutput.print_success("System integrity verification PASSED")
            else:
                ColorOutput.print_warning("System integrity verification FAILED - manual review required")
                if integrity.get("suspicious_running"):
                    ColorOutput.print_warning(f"Suspicious processes still running: {integrity['suspicious_running']}")
            
            return recovery_results
            
        except Exception as e:
            logger.error(f"Error during recovery phase: {str(e)}")
            ColorOutput.print_error(f"Error during recovery phase: {str(e)}")
            return {}
    
    def run_postmortem_phase(self) -> Dict:
        """Run postmortem phase to generate final report"""
        logger.info("Starting postmortem phase")
        ColorOutput.print_header("POSTMORTEM GENERATION PHASE")
        
        try:
            summary = self.report_generator.generate_summary(self.all_findings)
            
            incidents = self.all_findings.get("incidents", [])
            recovery_results = self.all_findings.get("recovery_results", {})
            
            postmortem = self.postmortem_generator.generate_postmortem(
                incidents=incidents,
                recovery_results=recovery_results,
                scan_summary=summary
            )
            
            incident_summary = generate_incident_summary(incidents, recovery_results, summary)
            self.all_findings["incident_summary"] = incident_summary
            
            self.all_findings["postmortem"] = postmortem
            
            ColorOutput.print_success("Postmortem report generated")
            print()
            ColorOutput.print_header("POSTMORTEM SUMMARY")
            print(f"Incidents: {len(incidents)}")
            print(f"Timeline events: {postmortem['timeline_analysis']['event_count']}")
            print()
            
            ColorOutput.print_header("AI INCIDENT SUMMARY")
            print(incident_summary.get("summary", ""))
            print()
            
            ColorOutput.print_info("LESSONS LEARNED:")
            for lesson in postmortem.get("lessons_learned", [])[:3]:
                print(f"  • {lesson}")
            
            ColorOutput.print_warning("RECOMMENDATIONS:")
            for rec in postmortem.get("recommendations", [])[:3]:
                print(f"  • {rec}")
            
            if postmortem.get("root_cause_analysis", {}).get("initial_vector"):
                root = postmortem["root_cause_analysis"]["initial_vector"]
                ColorOutput.print_critical(f"Root cause: {root.get('details', 'Unknown')}")
                
                if postmortem.get("root_cause_analysis", {}).get("chain_of_events"):
                    chain = postmortem["root_cause_analysis"]["chain_of_events"]
                    if chain:
                        ColorOutput.print_info("Attack chain (first 5 events):")
                        for i, event in enumerate(chain[:5]):
                            print(f"  {i+1}. {event.get('details', 'Unknown')}")
            
            return postmortem
            
        except Exception as e:
            logger.error(f"Error during postmortem phase: {str(e)}")
            ColorOutput.print_error(f"Error during postmortem phase: {str(e)}")
            return {}
    
    def check_privileges(self):
        """Check if running with admin privileges"""
        if not is_admin():
            ColorOutput.print_warning("Not running as Administrator!")
            ColorOutput.print_warning("Some checks may be limited. Run as Administrator for full analysis.")
            ColorOutput.print_warning("Quarantine feature requires Administrator privileges!")
            print()
            log_event("PRIVILEGE_WARNING", "Not running as administrator", "system")
    
    def run_process_scan_only(self):
        """Collect raw process data only - uses the SINGLE ProcessAnalyzer instance"""
        processes = self.analyzers['process'].analyze_all_processes()
        self.all_findings['running_processes_raw'] = processes
        self.all_findings['processes'] = processes

    def run_file_hash_scan(self):
        """Collect file hashes"""
        hashes = []
        dirs_to_scan = SuspiciousIndicators.SUSPICIOUS_DIRECTORIES[:2] if self.scan_mode == "quick" else SuspiciousIndicators.SUSPICIOUS_DIRECTORIES[:3]
        
        for sus_dir in dirs_to_scan:
            expanded_dir = os.path.expandvars(sus_dir)
            if os.path.exists(expanded_dir):
                hashes.extend(self.analyzers['file'].scan_directory(expanded_dir, recursive=False, quick_mode=(self.scan_mode=="quick")))
        self.all_findings['evidence_hashes'] = hashes
    
    def run_process_analysis(self):
        """
        This now just references the already collected process data
        No duplicate analysis happens here
        """
        ColorOutput.print_header("PROCESS ANALYSIS")
        
        try:
            processes = self.all_findings.get("processes", [])
            suspicious_procs = self.analyzers['process'].suspicious_processes
            
            self.all_findings['suspicious_processes'] = suspicious_procs
            
            ColorOutput.print_success(f"Analyzed {len(processes)} processes")
            
            if suspicious_procs:
                ColorOutput.print_critical(f"Found {len(suspicious_procs)} suspicious processes!")
                for proc in suspicious_procs[:5]:
                    ColorOutput.print_warning(f"  - {proc['name']} (PID: {proc['pid']}) - Score: {proc['combined_score']}")
                    
                    if proc.get('attack_chain'):
                        ColorOutput.print_info(f"      Attack chain: {proc['attack_chain']}")
                    
                    for reason in proc['suspicion_reasons'][:3]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious processes detected")
        except Exception as e:
            logger.error(f"Error during process analysis: {str(e)}")
            ColorOutput.print_error(f"Error during process analysis: {str(e)}")
    
    def run_network_analysis(self):
        """Run network analysis"""
        ColorOutput.print_header("NETWORK ANALYSIS")
        
        try:
            connections = self.analyzers['network'].get_all_connections()
            listening_ports = self.analyzers['network'].get_listening_ports()
            dns_cache = self.analyzers['network'].check_dns_cache() if self.scan_mode == "full" else []
            suspicious_conns = self.analyzers['network'].suspicious_connections
            external_connections = self.analyzers['network'].external_connections
            
            self.all_findings['network_connections'] = connections
            self.all_findings['listening_ports'] = listening_ports
            self.all_findings['dns_cache'] = dns_cache
            self.all_findings['suspicious_connections'] = suspicious_conns
            self.all_findings['external_connections'] = external_connections
            
            ColorOutput.print_success(f"Found {len(connections)} network connections")
            ColorOutput.print_success(f"Found {len(listening_ports)} listening ports")
            
            if external_connections:
                ColorOutput.print_warning(f"Found {len(external_connections)} processes with external connections!")
                for pid, ip in list(external_connections.items())[:5]:
                    try:
                        proc = psutil.Process(pid)
                        ColorOutput.print_info(f"  - PID {pid} ({proc.name()}) -> {ip}")
                    except:
                        ColorOutput.print_info(f"  - PID {pid} -> {ip}")
            
            if suspicious_conns:
                ColorOutput.print_critical(f"Found {len(suspicious_conns)} suspicious connections!")
                for conn in suspicious_conns[:5]:
                    ColorOutput.print_warning(f"  - {conn.get('reason', 'Unknown reason')}")
                    ColorOutput.print_warning(f"    Local: {conn.get('local_addr')}, Remote: {conn.get('remote_addr')}")
            else:
                ColorOutput.print_success("No suspicious network connections detected")
        except Exception as e:
            logger.error(f"Error during network analysis: {str(e)}")
            ColorOutput.print_error(f"Error during network analysis: {str(e)}")
    
    def run_registry_analysis(self):
        """Run registry analysis - only in full mode for performance"""
        if self.scan_mode != "full":
            logger.info("Skipping registry analysis in quick mode")
            return
            
        ColorOutput.print_header("REGISTRY ANALYSIS")
        
        try:
            autorun_entries = self.analyzers['registry'].check_autorun_locations()
            service_entries = self.analyzers['registry'].check_service_registry()
            suspicious_reg = self.analyzers['registry'].suspicious_entries
            
            self.all_findings['registry_autoruns'] = autorun_entries
            self.all_findings['registry_services'] = service_entries
            self.all_findings['suspicious_registry'] = suspicious_reg
            
            ColorOutput.print_success(f"Checked {len(autorun_entries)} autorun entries")
            if service_entries:
                ColorOutput.print_success(f"Checked {len(service_entries)} service entries")
            
            if suspicious_reg:
                ColorOutput.print_critical(f"Found {len(suspicious_reg)} suspicious registry entries!")
                for entry in suspicious_reg[:5]:
                    ColorOutput.print_warning(f"  - {entry.get('name', 'Unknown')}")
                    for reason in entry.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious registry entries detected")
        except Exception as e:
            logger.error(f"Error during registry analysis: {str(e)}")
            ColorOutput.print_error(f"Error during registry analysis: {str(e)}")
    
    def run_scheduled_task_analysis(self):
        """Run scheduled task analysis"""
        ColorOutput.print_header("SCHEDULED TASK ANALYSIS")
        
        try:
            tasks = self.analyzers['scheduled_task'].get_scheduled_tasks()
            suspicious_tasks = self.analyzers['scheduled_task'].analyze_tasks(tasks)
            
            self.all_findings['scheduled_tasks'] = tasks
            self.all_findings['suspicious_tasks'] = suspicious_tasks
            
            ColorOutput.print_success(f"Analyzed {len(tasks)} scheduled tasks")
            
            if suspicious_tasks:
                ColorOutput.print_critical(f"Found {len(suspicious_tasks)} suspicious scheduled tasks!")
                for task in suspicious_tasks[:5]:
                    ColorOutput.print_warning(f"  - {task.get('TaskName', 'Unknown')}")
                    for reason in task.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious scheduled tasks detected")
        except Exception as e:
            logger.error(f"Error during scheduled task analysis: {str(e)}")
            ColorOutput.print_error(f"Error during scheduled task analysis: {str(e)}")
    
    def run_service_analysis(self):
        """Run service analysis"""
        ColorOutput.print_header("SERVICE ANALYSIS")
        
        try:
            suspicious_services = self.analyzers['service'].analyze_services()
            self.all_findings['suspicious_services'] = suspicious_services
            
            ColorOutput.print_success(f"Analyzed services, found {len(suspicious_services)} suspicious")
            
            if suspicious_services:
                ColorOutput.print_critical(f"Found {len(suspicious_services)} suspicious services!")
                for service in suspicious_services[:5]:
                    ColorOutput.print_warning(f"  - {service.get('service_name', 'Unknown')}")
                    for reason in service.get('reasons', [])[:2]:
                        print(f"      • {reason}")
        except Exception as e:
            logger.error(f"Error during service analysis: {str(e)}")
            ColorOutput.print_error(f"Error during service analysis: {str(e)}")
    
    def run_startup_analysis(self):
        """Run startup analysis"""
        ColorOutput.print_header("STARTUP ANALYSIS")
        
        try:
            startup_items = self.analyzers['startup'].get_startup_folders()
            suspicious_startups = self.analyzers['startup'].analyze_startup_items(startup_items)
            
            self.all_findings['startup_items'] = startup_items
            self.all_findings['suspicious_startups'] = suspicious_startups
            
            ColorOutput.print_success(f"Analyzed {len(startup_items)} startup items")
            
            if suspicious_startups:
                ColorOutput.print_critical(f"Found {len(suspicious_startups)} suspicious startup items!")
                for item in suspicious_startups[:5]:
                    ColorOutput.print_warning(f"  - {item.get('name', 'Unknown')}")
                    for reason in item.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious startup items detected")
        except Exception as e:
            logger.error(f"Error during startup analysis: {str(e)}")
            ColorOutput.print_error(f"Error during startup analysis: {str(e)}")
    
    def run_file_analysis(self):
        """Run file analysis"""
        ColorOutput.print_header("FILE SYSTEM ANALYSIS")
        
        try:
            suspicious_files = []
            
            dirs_to_scan = SuspiciousIndicators.SUSPICIOUS_DIRECTORIES[:3] if self.scan_mode == "quick" else SuspiciousIndicators.SUSPICIOUS_DIRECTORIES[:5]
            
            for sus_dir in dirs_to_scan:
                expanded_dir = os.path.expandvars(sus_dir)
                if os.path.exists(expanded_dir):
                    ColorOutput.print_info(f"Scanning {expanded_dir}...")
                    files = self.analyzers['file'].scan_directory(expanded_dir, recursive=False, quick_mode=(self.scan_mode=="quick"))
                    suspicious_files.extend(files)
            
            self.all_findings['suspicious_files'] = suspicious_files
            
            ColorOutput.print_success(f"Found {len(suspicious_files)} files in suspicious locations")
            
            if suspicious_files:
                ColorOutput.print_warning(f"Files requiring review: {len(suspicious_files)}")
                for file in suspicious_files[:5]:
                    ColorOutput.print_warning(f"  - {file.get('name', 'Unknown')} ({file.get('extension', '')})")
                    ColorOutput.print_info(f"    Path: {file.get('path', 'Unknown')}")
        except Exception as e:
            logger.error(f"Error during file analysis: {str(e)}")
            ColorOutput.print_error(f"Error during file analysis: {str(e)}")
    
    def run_event_log_analysis(self):
        """Run event log analysis - only in full mode for performance"""
        if self.scan_mode != "full":
            logger.info("Skipping event log analysis in quick mode")
            return
            
        ColorOutput.print_header("EVENT LOG ANALYSIS")
        
        try:
            security_events = self.analyzers['event_log'].check_recent_security_events(hours=24)
            powershell_events = self.analyzers['event_log'].check_powershell_logs()
            
            self.all_findings['security_events'] = security_events
            self.all_findings['powershell_events'] = powershell_events
            
            ColorOutput.print_success(f"Analyzed {len(security_events)} security events")
            if powershell_events:
                ColorOutput.print_success(f"Analyzed {len(powershell_events)} PowerShell events")
            
            if powershell_events:
                ColorOutput.print_warning(f"Found {len(powershell_events)} suspicious PowerShell executions!")
                for event in powershell_events[:3]:
                    ColorOutput.print_warning(f"  - Pattern: {event.get('pattern', 'Unknown')}")
            else:
                ColorOutput.print_success("No suspicious PowerShell activity detected")
        except Exception as e:
            logger.error(f"Error during event log analysis: {str(e)}")
            ColorOutput.print_error(f"Error during event log analysis: {str(e)}")
    
    def run_wmi_analysis(self):
        """Run WMI analysis - only in full mode"""
        if self.scan_mode != "full":
            return
            
        ColorOutput.print_header("WMI ANALYSIS")
        
        try:
            consumers = self.analyzers['wmi'].check_wmi_event_consumers()
            filters = self.analyzers['wmi'].check_wmi_filters()
            
            self.all_findings['wmi_consumers'] = consumers
            self.all_findings['wmi_filters'] = filters
            
            ColorOutput.print_success(f"Found {len(consumers)} WMI event consumers")
            ColorOutput.print_success(f"Found {len(filters)} WMI event filters")
            
            if consumers:
                ColorOutput.print_warning(f"WMI persistence mechanisms detected: {len(consumers)}")
                for consumer in consumers[:3]:
                    ColorOutput.print_warning(f"  - {consumer.get('Name', 'Unknown')}")
        except Exception as e:
            logger.error(f"Error during WMI analysis: {str(e)}")
            ColorOutput.print_error(f"Error during WMI analysis: {str(e)}")
    
    def run_browser_analysis(self):
        """Run browser analysis - only in full mode"""
        if self.scan_mode != "full":
            return
            
        ColorOutput.print_header("BROWSER ANALYSIS")
        
        try:
            chrome_extensions = self.analyzers['browser'].check_chrome_extensions()
            
            self.all_findings['chrome_extensions'] = chrome_extensions
            
            ColorOutput.print_success(f"Found {len(chrome_extensions)} Chrome extensions")
            
            suspicious_ext = [ext for ext in chrome_extensions 
                            if 'suspicious_permissions' in ext]
            
            if suspicious_ext:
                ColorOutput.print_warning(f"Found {len(suspicious_ext)} extensions with suspicious permissions")
                for ext in suspicious_ext[:3]:
                    ColorOutput.print_warning(f"  - {ext.get('name', 'Unknown')}")
                    ColorOutput.print_info(f"    Permissions: {', '.join(ext.get('suspicious_permissions', []))}")
        except Exception as e:
            logger.error(f"Error during browser analysis: {str(e)}")
            ColorOutput.print_error(f"Error during browser analysis: {str(e)}")
    
    def run_prefetch_analysis(self):
        """Run prefetch analysis - only in full mode"""
        if self.scan_mode != "full":
            return
            
        ColorOutput.print_header("PREFETCH ANALYSIS")
        
        try:
            prefetch_data = self.analyzers['prefetch'].analyze_prefetch()
            suspicious_prefetch = [p for p in prefetch_data if p.get('suspicious', False)]
            
            self.all_findings['prefetch_files'] = prefetch_data
            self.all_findings['suspicious_prefetch'] = suspicious_prefetch
            
            ColorOutput.print_success(f"Analyzed {len(prefetch_data)} prefetch files")
            
            if suspicious_prefetch:
                ColorOutput.print_warning(f"Found {len(suspicious_prefetch)} suspicious prefetch entries")
                for pf in suspicious_prefetch[:5]:
                    ColorOutput.print_warning(f"  - {pf.get('executable', 'Unknown')}")
        except Exception as e:
            logger.error(f"Error during prefetch analysis: {str(e)}")
            ColorOutput.print_error(f"Error during prefetch analysis: {str(e)}")
    
    def run_hosts_file_analysis(self):
        """Run hosts file analysis"""
        ColorOutput.print_header("HOSTS FILE ANALYSIS")
        
        try:
            hosts_entries = self.analyzers['hosts'].analyze_hosts_file()
            suspicious_hosts = self.analyzers['hosts'].suspicious_entries
            
            self.all_findings['hosts_entries'] = hosts_entries
            self.all_findings['suspicious_hosts'] = suspicious_hosts
            
            ColorOutput.print_success(f"Analyzed {len(hosts_entries)} hosts file entries")
            
            if suspicious_hosts:
                ColorOutput.print_critical(f"Found {len(suspicious_hosts)} suspicious hosts file entries!")
                for entry in suspicious_hosts[:5]:
                    ColorOutput.print_warning(f"  - {entry.get('hostname', 'Unknown')} -> {entry.get('ip', 'Unknown')}")
                    for reason in entry.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious hosts file entries detected")
        except Exception as e:
            logger.error(f"Error during hosts file analysis: {str(e)}")
            ColorOutput.print_error(f"Error during hosts file analysis: {str(e)}")
    
    def run_firewall_analysis(self):
        """Run firewall analysis"""
        ColorOutput.print_header("FIREWALL ANALYSIS")
        
        try:
            firewall_rules = self.analyzers['firewall'].get_firewall_rules()
            firewall_status = self.analyzers['firewall'].check_firewall_status()
            
            self.all_findings['firewall_rules'] = firewall_rules
            self.all_findings['firewall_status'] = firewall_status
            
            ColorOutput.print_success(f"Analyzed {len(firewall_rules)} firewall rules")
            
            for profile, status_info in firewall_status.items():
                if status_info.get('status') == 'Disabled':
                    ColorOutput.print_critical(f"Firewall {profile} profile is DISABLED!")
                else:
                    ColorOutput.print_success(f"Firewall {profile} profile is enabled")
        except Exception as e:
            logger.error(f"Error during firewall analysis: {str(e)}")
            ColorOutput.print_error(f"Error during firewall analysis: {str(e)}")
    
    def run_user_analysis(self):
        """Run user account analysis"""
        ColorOutput.print_header("USER ACCOUNT ANALYSIS")
        
        try:
            local_users = self.analyzers['user'].get_local_users()
            admin_users = self.analyzers['user'].get_admin_users()
            suspicious_users = self.analyzers['user'].suspicious_accounts
            
            self.all_findings['local_users'] = local_users
            self.all_findings['admin_users'] = admin_users
            self.all_findings['suspicious_users'] = suspicious_users
            
            ColorOutput.print_success(f"Analyzed {len(local_users)} local users")
            ColorOutput.print_success(f"Found {len(admin_users)} administrator accounts")
            
            if suspicious_users:
                ColorOutput.print_critical(f"Found {len(suspicious_users)} suspicious user accounts!")
                for user in suspicious_users[:5]:
                    ColorOutput.print_warning(f"  - {user.get('Name', 'Unknown')}")
                    for reason in user.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious user accounts detected")
        except Exception as e:
            logger.error(f"Error during user analysis: {str(e)}")
            ColorOutput.print_error(f"Error during user analysis: {str(e)}")
    
    def run_dll_analysis(self):
        """Run DLL analysis - only in full mode"""
        if self.scan_mode != "full":
            return
            
        ColorOutput.print_header("DLL HIJACKING CHECK")
        
        try:
            suspicious_dlls = self.analyzers['dll'].check_system32_dlls()
            
            self.all_findings['suspicious_dlls'] = suspicious_dlls
            
            if suspicious_dlls:
                ColorOutput.print_warning(f"Found {len(suspicious_dlls)} recently modified/suspicious DLLs")
                for dll in suspicious_dlls[:5]:
                    ColorOutput.print_warning(f"  - {dll.get('name', 'Unknown')}")
                    ColorOutput.print_info(f"    Modified: {dll.get('modified', 'Unknown')}")
            else:
                ColorOutput.print_success("No suspicious DLLs detected")
        except Exception as e:
            logger.error(f"Error during DLL analysis: {str(e)}")
            ColorOutput.print_error(f"Error during DLL analysis: {str(e)}")
    
    def run_antivirus_analysis(self):
        """Run antivirus analysis"""
        ColorOutput.print_header("ANTIVIRUS STATUS CHECK")
        
        try:
            defender_status = self.analyzers['antivirus'].check_windows_defender()
            defender_exclusions = self.analyzers['antivirus'].get_defender_exclusions()
            
            self.all_findings['defender_status'] = defender_status
            self.all_findings['defender_exclusions'] = defender_exclusions
            
            if defender_status:
                if not defender_status.get('RealTimeProtectionEnabled', False):
                    ColorOutput.print_critical("Windows Defender Real-Time Protection is DISABLED!")
                else:
                    ColorOutput.print_success("Windows Defender Real-Time Protection is enabled")
                
                if not defender_status.get('AntivirusEnabled', False):
                    ColorOutput.print_critical("Windows Defender Antivirus is DISABLED!")
                else:
                    ColorOutput.print_success("Windows Defender Antivirus is enabled")
            
            if defender_exclusions:
                exclusion_paths = defender_exclusions.get('ExclusionPath', [])
                if exclusion_paths:
                    ColorOutput.print_warning(f"Found {len(exclusion_paths)} exclusion paths")
                    for path in exclusion_paths[:5]:
                        ColorOutput.print_info(f"  - {path}")
        except Exception as e:
            logger.error(f"Error during antivirus analysis: {str(e)}")
            ColorOutput.print_error(f"Error during antivirus analysis: {str(e)}")
    
    def run_parent_process_analysis(self):
        """Run parent-child process analysis"""
        ColorOutput.print_header("PARENT-CHILD PROCESS ANALYSIS")
        
        try:
            processes_data = self.all_findings.get('processes', [])
            suspicious_relationships = self.analyzers['parent_process'].analyze_process_relationships(processes_data)
            
            self.all_findings['parent_child_relationships'] = suspicious_relationships
            
            ColorOutput.print_success(f"Analyzed process relationships")
            
            if suspicious_relationships:
                ColorOutput.print_critical(f"Found {len(suspicious_relationships)} suspicious process relationships!")
                for rel in suspicious_relationships[:5]:
                    ColorOutput.print_warning(f"  - Parent: {rel.get('parent_name')} -> Child: {rel.get('child_name')}")
                    for reason in rel.get('reasons', [])[:2]:
                        print(f"      • {reason}")
            else:
                ColorOutput.print_success("No suspicious process relationships detected")
        except Exception as e:
            logger.error(f"Error during parent process analysis: {str(e)}")
            ColorOutput.print_error(f"Error during parent process analysis: {str(e)}")
    
    def generate_reports(self):
        """Generate all reports"""
        ColorOutput.print_header("GENERATING REPORTS")
        
        try:
            summary = self.report_generator.generate_summary(self.all_findings)
            
            if "incident_summary" not in self.all_findings:
                incidents = self.all_findings.get("incidents", [])
                recovery_results = self.all_findings.get("recovery_results", {})
                incident_summary = generate_incident_summary(incidents, recovery_results, summary)
                self.all_findings["incident_summary"] = incident_summary
            
            json_path = self.report_generator.generate_json_report(
                self.all_findings, 
                'dfir_full_report'
            )
            
            if json_path:
                ColorOutput.print_success(f"JSON report saved: {json_path}")
            
            summary_path = self.report_generator.generate_json_report(
                summary,
                'dfir_summary'
            )
            
            if summary_path:
                ColorOutput.print_success(f"Summary report saved: {summary_path}")
            
            text_path = self.report_generator.generate_text_report(
                self.all_findings,
                'dfir_report'
            )
            
            if text_path:
                ColorOutput.print_success(f"Text report saved: {text_path}")
            
            print()
            ColorOutput.print_header("SCAN SUMMARY")
            
            print(f"\n{ColorOutput.BOLD}FINAL SCORING SUMMARY:{ColorOutput.RESET}")
            print(f"  {ColorOutput.RED}HIGH Risk: {summary['critical_findings']}{ColorOutput.RESET}")
            print(f"  {ColorOutput.YELLOW}MEDIUM Risk: {summary['warning_findings']}{ColorOutput.RESET}")
            print(f"  {ColorOutput.GREEN}LOW Risk: {summary['info_findings']}{ColorOutput.RESET}")
            print(f"  {ColorOutput.BLUE}Total Findings: {summary['total_findings']}{ColorOutput.RESET}")
            
            if 'normalized_evidence' in self.all_findings:
                normalized = self.all_findings['normalized_evidence']
                if normalized:
                    print()
                    ColorOutput.print_header("NORMALIZED EVIDENCE SUMMARY")
                    ColorOutput.print_info(f"Total normalized evidence items: {len(normalized)}")
                    
                    types_count = {}
                    for ev in normalized:
                        ev_type = ev.get("type", "unknown")
                        types_count[ev_type] = types_count.get(ev_type, 0) + 1
                    
                    print("Evidence by type:")
                    for ev_type, count in types_count.items():
                        print(f"  - {ev_type}: {count}")
            
            if 'simple_incidents' in self.all_findings:
                simple_incidents = self.all_findings['simple_incidents']
                if simple_incidents:
                    print()
                    ColorOutput.print_header("SIMPLE INCIDENTS SUMMARY")
                    ColorOutput.print_critical(f"Total simple incidents: {len(simple_incidents)}")
                    
                    severity_counts = {}
                    for inc in simple_incidents:
                        severity = inc.get('severity', 'UNKNOWN')
                        severity_counts[severity] = severity_counts.get(severity, 0) + 1
                    
                    print("Simple incidents by severity:")
                    for severity, count in severity_counts.items():
                        if severity == "CRITICAL":
                            ColorOutput.print_critical(f"  {severity}: {count}")
                        elif severity == "HIGH":
                            ColorOutput.print_warning(f"  {severity}: {count}")
                        elif severity == "MEDIUM":
                            ColorOutput.print_info(f"  {severity}: {count}")
                        else:
                            ColorOutput.print_info(f"  {severity}: {count}")
            
            if 'incidents' in self.all_findings:
                incidents = self.all_findings['incidents']
                if incidents:
                    print()
                    ColorOutput.print_header("INCIDENTS SUMMARY")
                    ColorOutput.print_critical(f"Total security incidents: {len(incidents)}")
                    
                    critical_incidents = sum(1 for inc in incidents if inc.get('severity') == 'CRITICAL')
                    high_incidents = sum(1 for inc in incidents if inc.get('severity') == 'HIGH')
                    medium_incidents = sum(1 for inc in incidents if inc.get('severity') == 'MEDIUM')
                    
                    if critical_incidents > 0:
                        ColorOutput.print_critical(f"CRITICAL incidents: {critical_incidents}")
                    if high_incidents > 0:
                        ColorOutput.print_warning(f"HIGH incidents: {high_incidents}")
                    if medium_incidents > 0:
                        ColorOutput.print_info(f"MEDIUM incidents: {medium_incidents}")
            
            if 'quarantined_files' in self.all_findings:
                quarantined = self.all_findings['quarantined_files']
                if quarantined:
                    print()
                    ColorOutput.print_header("QUARANTINE SUMMARY")
                    ColorOutput.print_success(f"Total quarantined files: {len(quarantined)}")
                    
                    for qf in quarantined[:5]:
                        ColorOutput.print_info(f"  - {os.path.basename(qf.get('original_path', 'unknown'))}")
                        if qf.get('terminated_processes'):
                            ColorOutput.print_info(f"    Terminated {len(qf.get('terminated_processes'))} processes")
            
            if 'recovery_results' in self.all_findings:
                recovery = self.all_findings['recovery_results']
                print()
                ColorOutput.print_header("RECOVERY SUMMARY")
                ColorOutput.print_success(f"Recovery actions: {len(recovery.get('actions_taken', []))}")
                ColorOutput.print_info(f"Startup cleanup: {len(recovery.get('startup_cleanup', []))}")
                ColorOutput.print_info(f"Registry cleanup: {len(recovery.get('registry_cleanup', []))}")
                
                if recovery.get('registry_persistence'):
                    ColorOutput.print_warning(f"Registry persistence entries: {len(recovery.get('registry_persistence', []))}")
                if recovery.get('startup_persistence'):
                    ColorOutput.print_warning(f"Startup persistence entries: {len(recovery.get('startup_persistence', []))}")
                
                integrity = recovery.get('integrity_check', {})
                if integrity.get('passed'):
                    ColorOutput.print_success("System integrity: PASSED")
                else:
                    ColorOutput.print_warning("System integrity: FAILED")
            
            if 'postmortem' in self.all_findings:
                pm = self.all_findings['postmortem']
                print()
                ColorOutput.print_header("POSTMORTEM SUMMARY")
                ColorOutput.print_info(f"Lessons learned: {len(pm.get('lessons_learned', []))}")
                ColorOutput.print_info(f"Recommendations: {len(pm.get('recommendations', []))}")
                if pm.get('root_cause_analysis', {}).get('initial_vector'):
                    ColorOutput.print_critical("Root cause identified")
            
            print("\nFindings by category:")
            for category, count in summary['categories'].items():
                print(f"  - {category}: {count}")
            
        except Exception as e:
            logger.error(f"Error generating reports: {str(e)}")
            ColorOutput.print_error(f"Error generating reports: {str(e)}")
    
    def run_full_scan(self, auto_quarantine=False, read_only=True, auto_recovery=False):
        """
        Run complete DFIR scan with quarantine, recovery, and postmortem
        
        Args:
            auto_quarantine: If True, run quarantine without user confirmation (for API use)
        
        Returns:
            dict: Complete scan results with all phases
        """
        self.print_banner()
        self.check_privileges()
        
        logger.info(f"Starting full scan (mode: {self.scan_mode}, auto_quarantine={auto_quarantine}, read_only={read_only}, auto_recovery={auto_recovery})")
        ColorOutput.print_info("Starting comprehensive Windows DFIR scan with quarantine, recovery, and postmortem...")
        ColorOutput.print_info(f"Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print()
        
        start_time = datetime.now()
        device_info = collect_device_info(scan_mode=self.scan_mode, started_at=start_time, read_only=read_only)
        log_event("SCAN_START", f"Scan started in {self.scan_mode} mode", "system")
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 1: DATA COLLECTION")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 1: Data Collection started")
        
        self.run_process_scan_only()
        self.run_file_hash_scan()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 2: BASIC ANALYSIS")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 2: Basic Analysis started")
        
        self.run_process_analysis()
        self.run_network_analysis()
        self.run_registry_analysis()
        self.run_scheduled_task_analysis()
        self.run_service_analysis()
        self.run_startup_analysis()
        self.run_file_analysis()
        self.run_event_log_analysis()
        self.run_wmi_analysis()
        self.run_browser_analysis()
        self.run_prefetch_analysis()
        self.run_hosts_file_analysis()
        self.run_firewall_analysis()
        self.run_user_analysis()
        self.run_dll_analysis()
        self.run_antivirus_analysis()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 3: ADVANCED ANALYSIS")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 3: Advanced Analysis started")
        
        self.run_parent_process_analysis()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 4: BEHAVIOR & THREAT ANALYSIS")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 4: Behavior & Threat Analysis started")
        
        self.run_process_behavior_analysis()
        self.run_hash_threat_analysis()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 5: EVIDENCE NORMALIZATION")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 5: Evidence Normalization started")
        
        self.run_evidence_normalization_phase()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 6: SIMPLE INCIDENT DETECTION")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 6: Simple Incident Detection started")
        
        self.run_simple_incident_detection()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 7: INVESTIGATOR EXPLANATIONS")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 7: Investigator Explanations started")
        
        self.run_investigator_explanations()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 8: THREAT CORRELATION ENGINE")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 8: Threat Correlation Engine started")
        
        self.run_threat_correlation()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 9: AUTOMATED QUARANTINE")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 9: Automated Quarantine started")
        
        if read_only or not auto_quarantine:
            quarantine_mode = {
                "status": "skipped",
                "reason": "Read-only mode is enabled" if read_only else "Quarantine was not requested",
                "readOnlyMode": bool(read_only),
                "autoQuarantine": bool(auto_quarantine),
                "requiresUserAction": True,
                "message": "Run /quarantine/run with confirm=true from the dashboard to isolate selected suspicious files."
            }
            self.all_findings["quarantine"] = quarantine_mode
            self.all_findings["quarantine_results"] = []
            self.all_findings["quarantined_files"] = self.quarantine_manager.get_quarantine_list()
            ColorOutput.print_warning(quarantine_mode["reason"])
        else:
            self.run_quarantine_phase(auto_mode=True)
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 10: SYSTEM RECOVERY")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 10: System Recovery started")
        
        if read_only or not auto_recovery:
            self.all_findings["recovery_results"] = {
                "status": "skipped",
                "reason": "Read-only mode is enabled" if read_only else "Automatic recovery was not requested",
                "readOnlyMode": bool(read_only),
                "actions_taken": [],
                "integrity_check": {"passed": None, "message": "No cleanup performed during this scan."}
            }
            ColorOutput.print_warning(self.all_findings["recovery_results"]["reason"])
        else:
            self.run_recovery_phase()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 11: POSTMORTEM GENERATION")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 11: Postmortem Generation started")
        
        self.run_postmortem_phase()
        
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        ColorOutput.print_header("PHASE 12: REPORT GENERATION")
        print(ColorOutput.YELLOW + "="*60 + ColorOutput.RESET)
        logger.info("Phase 12: Report Generation started")
        
        self.generate_reports()
        
        end_time = datetime.now()
        duration = end_time - start_time
        device_info["completedAt"] = end_time.isoformat()
        device_info["durationSeconds"] = round(duration.total_seconds(), 2)
        device_info["durationText"] = f"{duration.total_seconds():.2f} seconds"
        
        logger.info(f"Scan completed in {duration.total_seconds():.2f} seconds")
        log_event("SCAN_COMPLETE", f"Scan completed in {duration.total_seconds():.2f} seconds", "system")
        
        ColorOutput.print_header("SCAN COMPLETE")
        ColorOutput.print_success(f"Scan completed in {duration.total_seconds():.2f} seconds")
        ColorOutput.print_info(f"Reports saved in: {self.report_generator.output_dir}")
        
        if 'simple_incidents' in self.all_findings and self.all_findings['simple_incidents']:
            simple_incidents = self.all_findings['simple_incidents']
            critical_simple = sum(1 for inc in simple_incidents if inc.get('severity') == 'CRITICAL')
            
            if critical_simple > 0:
                logger.critical(f"{critical_simple} CRITICAL simple incidents detected!")
                ColorOutput.print_critical(f"⚠️  {critical_simple} CRITICAL simple incidents detected!")
        
        if 'incidents' in self.all_findings and self.all_findings['incidents']:
            incidents = self.all_findings['incidents']
            critical_incidents = sum(1 for inc in incidents if inc.get('severity') == 'CRITICAL')
            
            if critical_incidents > 0:
                logger.critical(f"{critical_incidents} CRITICAL security incidents require immediate attention!")
                ColorOutput.print_critical(f"⚠️  {critical_incidents} CRITICAL security incidents require IMMEDIATE attention!")
                print()
                ColorOutput.print_critical("RECOMMENDED ACTIONS:")
                ColorOutput.print_warning("  1. Review postmortem report for root cause analysis")
                ColorOutput.print_warning("  2. Check quarantine directory for isolated files")
                ColorOutput.print_warning("  3. Implement recommendations from postmortem")
                ColorOutput.print_warning("  4. Contact security team immediately")
        
        print()
        ColorOutput.print_info(f"Postmortem directory: {TIMELINE_DIR}")
        print()
        
        self.all_findings = stamp_all_findings_timestamps(self.all_findings, scan_collected_at=start_time.isoformat())
        
        return {
            "device_info": device_info,
            "raw_data": {
                "processes_raw": self.all_findings.get("running_processes_raw", []),
                "evidence_hashes": self.all_findings.get("evidence_hashes", [])
            },
            "findings": {
                "processes": self.all_findings.get("processes", []),
                "suspicious_processes": self.all_findings.get("suspicious_processes", []),
                "network_connections": self.all_findings.get("network_connections", []),
                "suspicious_connections": self.all_findings.get("suspicious_connections", []),
                "listening_ports": self.all_findings.get("listening_ports", []),
                "dns_cache": self.all_findings.get("dns_cache", []),
                "registry_autoruns": self.all_findings.get("registry_autoruns", []),
                "registry_services": self.all_findings.get("registry_services", []),
                "suspicious_registry": self.all_findings.get("suspicious_registry", []),
                "scheduled_tasks": self.all_findings.get("scheduled_tasks", []),
                "suspicious_tasks": self.all_findings.get("suspicious_tasks", []),
                "suspicious_services": self.all_findings.get("suspicious_services", []),
                "startup_items": self.all_findings.get("startup_items", []),
                "suspicious_startups": self.all_findings.get("suspicious_startups", []),
                "suspicious_files": self.all_findings.get("suspicious_files", []),
                "security_events": self.all_findings.get("security_events", []),
                "powershell_events": self.all_findings.get("powershell_events", []),
                "wmi_consumers": self.all_findings.get("wmi_consumers", []),
                "wmi_filters": self.all_findings.get("wmi_filters", []),
                "chrome_extensions": self.all_findings.get("chrome_extensions", []),
                "prefetch_files": self.all_findings.get("prefetch_files", []),
                "suspicious_prefetch": self.all_findings.get("suspicious_prefetch", []),
                "hosts_entries": self.all_findings.get("hosts_entries", []),
                "suspicious_hosts": self.all_findings.get("suspicious_hosts", []),
                "firewall_rules": self.all_findings.get("firewall_rules", []),
                "firewall_status": self.all_findings.get("firewall_status", {}),
                "local_users": self.all_findings.get("local_users", []),
                "admin_users": self.all_findings.get("admin_users", []),
                "suspicious_users": self.all_findings.get("suspicious_users", []),
                "suspicious_dlls": self.all_findings.get("suspicious_dlls", []),
                "defender_status": self.all_findings.get("defender_status", {}),
                "defender_exclusions": self.all_findings.get("defender_exclusions", {}),
                "parent_child_relationships": self.all_findings.get("parent_child_relationships", []),
                "hash_threat_analysis": self.all_findings.get("hash_threat_analysis", [])
            },
            "normalized_evidence": self.all_findings.get("normalized_evidence", []),
            "simple_incidents": self.all_findings.get("simple_incidents", []),
            "incidents": self.all_findings.get("incidents", []),
            "incident_summary": self.all_findings.get("incident_summary", {}),
            "quarantine_results": self.all_findings.get("quarantine_results", []),
            "quarantined_files": self.all_findings.get("quarantined_files", []),
            "recovery_results": self.all_findings.get("recovery_results", {}),
            "postmortem": self.all_findings.get("postmortem", {}),
            "report_location": self.report_generator.output_dir
        }


def main():
    """Main entry point"""
    try:
        if os.name != 'nt':
            print("Error: This tool is designed for Windows systems only.")
            sys.exit(1)
        
        import argparse
        parser = argparse.ArgumentParser(description='Windows DFIR Security Scanner - Professional Edition')
        parser.add_argument('--mode', choices=['quick', 'full'], default='quick',
                          help='Scan mode: quick (faster) or full (more thorough) (default: quick)')
        parser.add_argument('--auto-quarantine', action='store_true', default=False,
                          help='Run quarantine without confirmation (requires --disable-read-only)')
        parser.add_argument('--disable-read-only', action='store_true', default=False,
                          help='Allow real quarantine/recovery actions. Use only in admin mode on a test machine.')
        parser.add_argument('--auto-recovery', action='store_true', default=False,
                          help='Run recovery cleanup after quarantine (requires --disable-read-only)')
        parser.add_argument('--api', action='store_true',
                          help='Run as API server')
        parser.add_argument('--port', type=int, default=8000,
                          help='Port for API server (default: 8000)')
        parser.add_argument('--create-baseline', action='store_true',
                          help='Create baseline of normal system processes (run first time)')
        
        args = parser.parse_args()
        
        if args.create-baseline:
            print("Creating system baseline...")
            create_baseline()
            print("Baseline created. Run again for detection.")
            print(f"{ColorOutput.YELLOW}[!] IMPORTANT: Verify baseline contains only trusted processes!{ColorOutput.RESET}")
            return
        
        if not os.path.exists(BASELINE_FILE):
            print(f"{ColorOutput.YELLOW}[!] No baseline found. Creating baseline for first run...{ColorOutput.RESET}")
            create_baseline()
            print(f"{ColorOutput.YELLOW}[!] Baseline created. Please verify it contains only trusted processes.{ColorOutput.RESET}")
            print(f"{ColorOutput.YELLOW}[!] Then run again for detection.{ColorOutput.RESET}")
            return
        
        if args.api:
            import uvicorn
            logger.info(f"Starting ForensicNexus API Server on port {args.port}")
            print(f"Starting ForensicNexus API Server on port {args.port}...")
            uvicorn.run(app, host="0.0.0.0", port=args.port)
        else:
            scanner = WindowsDFIRScanner(scan_mode=args.mode)
            results = scanner.run_full_scan(auto_quarantine=args.auto_quarantine, read_only=not args.disable_read_only, auto_recovery=args.auto_recovery)
            print("\n" + "="*80)
            print("SCAN COMPLETE")
            print("="*80)
            print(f"Total incidents: {len(results['incidents'])}")
            print(f"Quarantined files: {len(results['quarantined_files'])}")
            print(f"Recovery actions: {len(results.get('recovery_results', {}).get('actions_taken', []))}")
            print(f"Postmortem generated: {'Yes' if results.get('postmortem') else 'No'}")
            print(f"Report saved to: {results['report_location']}")
        
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        print("\n\nScan interrupted by user.")
        sys.exit(0)
    except Exception as e:
        logger.critical(f"Fatal error: {str(e)}", exc_info=True)
        ColorOutput.print_error(f"Fatal error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


# =========================
# FastAPI Setup
# =========================

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional
import uvicorn

app = FastAPI(
    title="ForensicNexus DFIR API",
    description="Windows DFIR Agent API - Professional Edition with Quarantine, Recovery & Postmortem",
    version="4.3"
)


class ScanRequest(BaseModel):
    mode: str = "quick"
    # Safe default: scan only. Set enable_quarantine=true and read_only=false for real isolation.
    auto_quarantine: bool = False
    enable_quarantine: bool = False
    read_only: bool = True
    auto_recovery: bool = False

class QuarantineRunRequest(BaseModel):
    scanId: Optional[str] = None
    paths: Optional[List[str]] = None
    confirm: bool = False
    reason: str = "Dashboard requested quarantine"


@app.get("/health")
def health_check():
    logger.info("Health check requested")
    return {
        "status": "ok",
        "service": "ForensicNexus Agent v4.3 Professional",
        "timestamp": datetime.now().isoformat()
    }




@app.get("/device/info")
def device_info_check():
    """Return live device information so the frontend can verify the agent is updated."""
    info = collect_device_info(scan_mode="api-check", started_at=datetime.now(), read_only=True)
    info["agentBuild"] = "quarantine-enabled-v1"
    return {
        "status": "ok",
        "deviceInfo": info,
        "timestamp": datetime.now().isoformat(),
    }


@app.post("/scan")
def run_full_pipeline(request: ScanRequest):
    """
    COMPLETE DFIR PIPELINE - PROFESSIONAL EDITION
    
    This single endpoint performs the entire DFIR workflow:
    
    1. Data Collection
    2. Analysis
    3. Evidence Normalization
    4. Simple Incident Detection
    5. Threat Correlation
    6. Automated Quarantine
    7. System Recovery
    8. Postmortem Generation
    9. AI Incident Summary
    """
    logger.info(f"DFIR pipeline requested (mode: {request.mode}, auto_quarantine: {request.auto_quarantine}, enable_quarantine: {request.enable_quarantine}, read_only: {request.read_only})")
    
    try:
        scanner = WindowsDFIRScanner(scan_mode=request.mode)
        results = scanner.run_full_scan(auto_quarantine=(request.enable_quarantine or request.auto_quarantine), read_only=request.read_only, auto_recovery=request.auto_recovery)
        
        summary = scanner.report_generator.generate_summary(scanner.all_findings)
        
        return {
            "status": "success",
            "scan_completed": True,
            "deviceInfo": results.get("device_info", {}),
            "summary": summary,
            "pipeline": {
                "1_data_collection": {
                    **results.get("raw_data", {}),
                    "deviceInfo": results.get("device_info", {}),
                },
                "2_analysis": results.get("findings", {}),
                "3_normalization": {
                    "count": len(results.get("normalized_evidence", [])),
                    "items": results.get("normalized_evidence", [])[:10]
                },
                "4_simple_incidents": {
                    "count": len(results.get("simple_incidents", [])),
                    "items": results.get("simple_incidents", [])
                },
                "5_correlation": {
                    "count": len(results.get("incidents", [])),
                    "items": results.get("incidents", [])
                },
                "6_quarantine": {
                    "count": len(results.get("quarantine_results", [])),
                    "items": results.get("quarantine_results", [])
                },
                "7_recovery": {
                    "actions": results.get("recovery_results", {}).get("actions_taken", []),
                    "startup_cleanup": len(results.get("recovery_results", {}).get("startup_cleanup", [])),
                    "registry_cleanup": len(results.get("recovery_results", {}).get("registry_cleanup", [])),
                    "integrity_passed": results.get("recovery_results", {}).get("integrity_check", {}).get("passed")
                },
                "8_postmortem": {
                    "lessons_learned": results.get("postmortem", {}).get("lessons_learned", []),
                    "recommendations": results.get("postmortem", {}).get("recommendations", [])[:5],
                    "root_cause": results.get("postmortem", {}).get("root_cause_analysis", {})
                },
                "9_ai_summary": results.get("incident_summary", {})
            },
            "report_location": results.get("report_location"),
            "quarantine_directory": QUARANTINE_DIR,
            "isAdmin": is_admin(),
            "readOnlyMode": request.read_only,
            "quarantineEnabled": bool(request.enable_quarantine or request.auto_quarantine) and not request.read_only,
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error(f"Error in DFIR pipeline: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))

SCAN_CACHE = {}


def _candidate_path_from_record(record):
    if not isinstance(record, dict):
        return None
    for key in ["path", "file_path", "filePath", "exe", "executable", "image_path", "imagePath", "original_path", "originalPath", "binary_path", "binaryPath"]:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().strip('"').strip("'")
    for key in ["Actions", "action", "command", "commandLine", "cmdline", "value"]:
        value = record.get(key)
        if isinstance(value, str):
            match = re.search(r"[A-Za-z]:\\[^\s\"']+", value)
            if match:
                return match.group(0).strip().strip('"').strip("'")
    return None


def _collect_quarantine_candidates_from_result(result):
    candidates = []
    if not isinstance(result, dict):
        return candidates

    pipeline = result.get("pipeline", {}) if isinstance(result.get("pipeline"), dict) else {}
    analysis = pipeline.get("2_analysis", {}) if isinstance(pipeline.get("2_analysis"), dict) else {}
    correlation = pipeline.get("5_correlation", {}) if isinstance(pipeline.get("5_correlation"), dict) else {}
    raw = result.get("raw", {}) if isinstance(result.get("raw"), dict) else {}
    advanced = result.get("advancedCyberFindings", {}) if isinstance(result.get("advancedCyberFindings"), dict) else {}

    groups = [
        ("suspicious_file", analysis.get("suspicious_files") or advanced.get("suspiciousFiles") or raw.get("suspicious_files") or []),
        ("suspicious_hash", analysis.get("hash_threat_analysis") or advanced.get("hashThreatAnalysis") or []),
        ("suspicious_task", analysis.get("suspicious_tasks") or advanced.get("suspiciousTasks") or []),
        ("suspicious_startup", analysis.get("suspicious_startups") or advanced.get("suspiciousStartups") or []),
        ("suspicious_service", analysis.get("suspicious_services") or advanced.get("suspiciousServices") or []),
        ("suspicious_process", analysis.get("suspicious_processes") or advanced.get("suspiciousProcesses") or []),
    ]

    for source, rows in groups:
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            continue
        for row in rows:
            path = _candidate_path_from_record(row)
            if not path:
                continue
            if path not in [c.get("path") for c in candidates]:
                candidates.append({
                    "path": path,
                    "source": source,
                    "reason": f"{source.replace('_', ' ').title()} returned by scanner",
                    "risk_level": str(row.get("risk_level") or row.get("severity") or "HIGH").upper(),
                    "record": row,
                })

    incidents = correlation.get("items") or correlation.get("incidents") or advanced.get("topIncidents") or result.get("topIncidents") or []
    if isinstance(incidents, dict):
        incidents = [incidents]
    for incident in incidents if isinstance(incidents, list) else []:
        if not isinstance(incident, dict):
            continue
        for path in incident.get("file_paths") or incident.get("filePaths") or []:
            if isinstance(path, str) and path not in [c.get("path") for c in candidates]:
                candidates.append({
                    "path": path,
                    "source": "incident",
                    "reason": f"Referenced by incident {incident.get('incident_id') or incident.get('incidentId') or ''}".strip(),
                    "risk_level": str(incident.get("severity") or "HIGH").upper(),
                    "record": incident,
                })
    return candidates


def _run_quarantine_for_paths(paths, reason="Dashboard requested quarantine"):
    manager = QuarantineManager()
    results = []
    for path in paths:
        if not path:
            continue
        clean_path = str(path).strip().strip('"').strip("'")
        result = manager.quarantine_file(clean_path, reason=reason, risk_level="HIGH")
        if isinstance(result, dict) and result.get("status") == "error" and "denied" in str(result.get("message", "")).lower():
            result["requiresAdmin"] = True
        results.append(result)
    return results, manager.get_quarantine_list()


@app.post("/quarantine/run")
def quarantine_run(request: QuarantineRunRequest):
    """Run real quarantine from the dashboard. Requires confirm=true and administrator privileges."""
    if not request.confirm:
        raise HTTPException(status_code=400, detail="confirm=true is required before running quarantine")

    if not is_admin():
        return {
            "status": "requires_admin",
            "requiresAdmin": True,
            "message": "Run the DFIR API server as Administrator to isolate files.",
            "items": [],
            "quarantinedFiles": []
        }

    paths = list(request.paths or [])
    if not paths and request.scanId:
        cache_item = SCAN_CACHE.get(request.scanId, {})
        result = cache_item.get("result", {})
        candidates = _collect_quarantine_candidates_from_result(result)
        paths = [candidate["path"] for candidate in candidates if candidate.get("path")]

    paths = list(dict.fromkeys([p for p in paths if isinstance(p, str) and p.strip()]))
    if not paths:
        return {
            "status": "no_candidates",
            "message": "No file paths were returned by the scan for quarantine.",
            "items": [],
            "quarantinedFiles": []
        }

    items, quarantined = _run_quarantine_for_paths(paths, reason=request.reason)

    if request.scanId and request.scanId in SCAN_CACHE:
        result = SCAN_CACHE[request.scanId].setdefault("result", {})
        pipeline = result.setdefault("pipeline", {})
        pipeline["6_quarantine"] = {
            "count": len(items),
            "items": items,
            "quarantinedFiles": quarantined,
            "status": "completed",
            "trigger": "dashboard"
        }
        result["quarantine_directory"] = QUARANTINE_DIR
        SCAN_CACHE[request.scanId]["updatedAt"] = datetime.now().isoformat()

    return {
        "status": "completed",
        "count": len(items),
        "items": items,
        "quarantinedFiles": quarantined,
        "quarantineDirectory": QUARANTINE_DIR,
        "timestamp": datetime.now().isoformat()
    }


@app.get("/quarantine/status")
def quarantine_status():
    manager = QuarantineManager()
    return {
        "status": "ok",
        "isAdmin": is_admin(),
        "quarantineDirectory": QUARANTINE_DIR,
        "items": manager.get_quarantine_list(),
        "timestamp": datetime.now().isoformat()
    }

@app.post("/scan/start")
def scan_start_compatible(request: ScanRequest):
    scan_id = str(uuid.uuid4())
    started_at = datetime.now()
    initial_device_info = collect_device_info(scan_mode=request.mode, started_at=started_at, read_only=request.read_only)
    initial_device_info["agentBuild"] = "quarantine-enabled-v1"

    try:
        result = run_full_pipeline(request)
        final_device_info = {}
        if isinstance(result, dict):
            final_device_info = (
                result.get("deviceInfo")
                or result.get("device_info")
                or result.get("pipeline", {}).get("1_data_collection", {}).get("deviceInfo")
                or {}
            )

        device_info = {**initial_device_info, **final_device_info}
        if not device_info.get("scanMode") or device_info.get("scanMode") == "Not returned":
            device_info["scanMode"] = request.mode
        device_info["agentBuild"] = "quarantine-enabled-v1"

        SCAN_CACHE[scan_id] = {
            "scanId": scan_id,
            "status": "completed",
            "progress": 100,
            "phase": "completed",
            "deviceInfo": device_info,
            "result": result,
            "updatedAt": datetime.now().isoformat(),
        }

        return {
            "scanId": scan_id,
            "status": "completed",
            "progress": 100,
            "phase": "completed",
            "deviceInfo": device_info,
        }

    except Exception as e:
        SCAN_CACHE[scan_id] = {
            "scanId": scan_id,
            "status": "failed",
            "progress": 0,
            "phase": "error",
            "deviceInfo": initial_device_info,
            "error": str(e),
            "updatedAt": datetime.now().isoformat(),
        }

        return {
            "scanId": scan_id,
            "status": "failed",
            "progress": 0,
            "phase": "error",
            "deviceInfo": initial_device_info,
            "error": str(e),
        }


@app.get("/scan/status/{scanId}")
def scan_status_compatible(scanId: str):
    scan_id = scanId
    if scan_id not in SCAN_CACHE:
        return {
            "scanId": scan_id,
            "status": "running",
            "progress": 50,
            "phase": "running"
        }

    item = SCAN_CACHE[scan_id]

    return {
        "scanId": scan_id,
        "status": item.get("status", "completed"),
        "progress": item.get("progress", 100),
        "phase": item.get("phase", "completed"),
        "deviceInfo": item.get("deviceInfo", {})
    }


@app.get("/scan/summary/{scanId}")
def scan_summary_compatible(scanId: str):
    scan_id = scanId

    if scan_id not in SCAN_CACHE:
        return {
            "scanId": scan_id,
            "status": "running",
            "summary": {},
            "topSuspiciousProcesses": [],
            "topExternalConnections": [],
            "topSuspiciousFiles": [],
            "topIncidents": [],
            "advancedCyberFindings": {},
            "deviceInfo": {},
            "raw": {},
            "modelInputText": "Scan is still running."
        }

    result = SCAN_CACHE[scan_id].get("result", {})

    pipeline = result.get("pipeline", {}) if isinstance(result, dict) else {}
    data_collection = pipeline.get("1_data_collection", {}) if isinstance(pipeline, dict) else {}
    device_info = (
        result.get("deviceInfo")
        or result.get("device_info")
        or SCAN_CACHE[scan_id].get("deviceInfo")
        or data_collection.get("deviceInfo", {})
        or {}
    )

    analysis = pipeline.get("2_analysis", {}) if isinstance(pipeline, dict) else {}
    normalization = pipeline.get("3_normalization", {}) if isinstance(pipeline, dict) else {}
    simple_incidents = pipeline.get("4_simple_incidents", {}) if isinstance(pipeline, dict) else {}
    correlation = pipeline.get("5_correlation", {}) if isinstance(pipeline, dict) else {}
    quarantine = pipeline.get("6_quarantine", {}) if isinstance(pipeline, dict) else {}
    recovery = pipeline.get("7_recovery", {}) if isinstance(pipeline, dict) else {}
    postmortem = pipeline.get("8_postmortem", {}) if isinstance(pipeline, dict) else {}
    ai_summary = pipeline.get("9_ai_summary", {}) if isinstance(pipeline, dict) else {}

    processes = (
        analysis.get("processes")
        or analysis.get("processes_raw")
        or data_collection.get("processes_raw")
        or []
    )

    network_connections = (
        analysis.get("network_connections")
        or analysis.get("connections")
        or []
    )

    suspicious_processes = analysis.get("suspicious_processes") or []
    suspicious_connections = analysis.get("suspicious_connections") or []
    suspicious_files = analysis.get("suspicious_files") or []

    incidents = (
        correlation.get("incidents")
        or correlation.get("correlated_incidents")
        or simple_incidents.get("incidents")
        or result.get("incidents")
        or []
    )

    external_connections = []
    for conn in network_connections:
        if not isinstance(conn, dict):
            continue

        if conn.get("is_external") or conn.get("isExternal"):
            external_connections.append(conn)
        elif conn.get("remote_addr") and conn.get("remote_addr") != "N/A":
            external_connections.append(conn)
        elif conn.get("remoteAddress") and conn.get("remoteAddress") != "N/A":
            external_connections.append(conn)

    risk_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for incident in incidents:
        if not isinstance(incident, dict):
            continue

        risk = (
            incident.get("severity")
            or incident.get("risk")
            or incident.get("risk_level")
            or "low"
        )

        risk = str(risk).lower()

        if risk in risk_counts:
            risk_counts[risk] += 1

    advancedCyberFindings = {
        "deviceInfo": device_info,
        "dataCollection": data_collection,

        "processes": processes,
        "suspiciousProcesses": suspicious_processes,

        "networkConnections": network_connections,
        "externalConnections": external_connections,
        "suspiciousConnections": suspicious_connections,
        "listeningPorts": analysis.get("listening_ports", []),
        "dnsCache": analysis.get("dns_cache", []),

        "registryAutoruns": analysis.get("registry_autoruns", []),
        "registryServices": analysis.get("registry_services", []),
        "suspiciousRegistry": analysis.get("suspicious_registry", []),

        "scheduledTasks": analysis.get("scheduled_tasks", []),
        "suspiciousTasks": analysis.get("suspicious_tasks", []),

        "services": analysis.get("services", []),
        "suspiciousServices": analysis.get("suspicious_services", []),

        "startupItems": analysis.get("startup_items", []),
        "suspiciousStartups": analysis.get("suspicious_startups", []),

        "securityEvents": analysis.get("security_events", []),
        "powershellEvents": analysis.get("powershell_events", []),

        "wmiConsumers": analysis.get("wmi_consumers", []),
        "wmiFilters": analysis.get("wmi_filters", []),

        "chromeExtensions": analysis.get("chrome_extensions", []),

        "prefetchFiles": analysis.get("prefetch_files", []),
        "suspiciousPrefetch": analysis.get("suspicious_prefetch", []),

        "hostsEntries": analysis.get("hosts_entries", []),
        "suspiciousHosts": analysis.get("suspicious_hosts", []),

        "firewallStatus": analysis.get("firewall_status", {}),
        "firewallRules": analysis.get("firewall_rules", []),

        "localUsers": analysis.get("local_users", []),
        "adminUsers": analysis.get("admin_users", []),
        "suspiciousUsers": analysis.get("suspicious_users", []),

        "suspiciousDlls": analysis.get("suspicious_dlls", []),

        "defenderStatus": analysis.get("defender_status", {}),
        "defenderExclusions": analysis.get("defender_exclusions", {}),

        "parentChildRelationships": analysis.get("parent_child_relationships", []),
        "hashThreatAnalysis": analysis.get("hash_threat_analysis", []),

        "normalization": normalization,
        "simpleIncidents": simple_incidents,
        "correlation": correlation,
        "quarantine": quarantine,
        "recovery": recovery,
        "postmortem": postmortem,
        "aiSummary": ai_summary
    }

    summary = {
        "processCount": len(processes),
        "networkConnectionCount": len(network_connections),
        "externalConnectionCount": len(external_connections),
        "suspiciousProcessCount": len(suspicious_processes),
        "suspiciousConnectionCount": len(suspicious_connections),
        "suspiciousFileCount": len(suspicious_files),
        "incidentCount": len(incidents),
        "incidentRiskCounts": risk_counts,

        "registryAutorunCount": len(advancedCyberFindings["registryAutoruns"]),
        "scheduledTaskCount": len(advancedCyberFindings["scheduledTasks"]),
        "serviceCount": len(advancedCyberFindings["services"]),
        "startupItemCount": len(advancedCyberFindings["startupItems"]),
        "wmiConsumerCount": len(advancedCyberFindings["wmiConsumers"]),
        "firewallRuleCount": len(advancedCyberFindings["firewallRules"]),
        "localUserCount": len(advancedCyberFindings["localUsers"]),
        "suspiciousUserCount": len(advancedCyberFindings["suspiciousUsers"]),
        "suspiciousDllCount": len(advancedCyberFindings["suspiciousDlls"])
    }

    result = stamp_evidence_collection(result, device_info.get("startedAt") if isinstance(device_info, dict) else None)

    compact = {
        "scanId": scan_id,
        "status": "completed",
        "readOnlyMode": device_info.get("readOnlyMode", True),
        "deviceInfo": device_info,
        "summary": summary,

        "topSuspiciousProcesses": suspicious_processes[:10],
        "topExternalConnections": external_connections[:10],
        "topSuspiciousFiles": suspicious_files[:10],
        "topIncidents": incidents[:10],

        "advancedCyberFindings": advancedCyberFindings,
        "raw": result
    }

    compact["modelInputText"] = (
        "Windows DFIR scan completed. "
        f"Processes: {summary['processCount']}. "
        f"Suspicious processes: {summary['suspiciousProcessCount']}. "
        f"Network connections: {summary['networkConnectionCount']}. "
        f"External connections: {summary['externalConnectionCount']}. "
        f"Suspicious files: {summary['suspiciousFileCount']}. "
        f"Incidents: {summary['incidentCount']}. "
        f"Risk counts: {summary['incidentRiskCounts']}."
    )

    return compact

if __name__ == "__main__":
    main()