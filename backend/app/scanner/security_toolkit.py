"""Extended Real-Time Detection & Security Scanning Toolkit.

Provides four dedicated host & telemetry defensive tools:
1. Live Process, Active Socket Connections & Backdoor Listener Detector (`scan_live_connections_and_processes`)
2. Payload / Config Secret & Malware Scanner + Critical File Integrity Monitor (`scan_payload_content`, `run_file_integrity_check`)
3. Authentication Log, Brute-Force, Password Spray & Web Access Attack Analyzer (`analyze_security_and_auth_logs`)
4. Live ARP Cache Spoofing, Network Adapter & DNS Integrity Auditor (`audit_arp_and_dns_integrity`)
"""

import hashlib
import ipaddress
import json
import logging
import math
import platform
import re
import socket
import subprocess
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from backend.app.config import BASE_DIR, DATA_DIR
from backend.app.database.connection import SessionLocal
from backend.app.database.models import (
    SecurityEvent,
    SystemLog,
    ThreatAlert,
    ToolScanRecord,
)
from backend.app.defense.firewall import (
    HIGH_RISK_SERVICE_PORTS,
    active_defense_manager,
    detect_host_os,
)
from backend.app.intelligence.geoip import get_ip_intel, is_private_or_special
from backend.app.notifications.desktop_notifier import desktop_notifier
from backend.app.rules.ssh_monitor import SSHAuthMonitor

logger = logging.getLogger("SecurityToolkit")

FIM_BASELINE_PATH = DATA_DIR / "processed" / "fim_baseline.json"

BACKDOOR_SUSPICIOUS_PORTS = {
    1337: "Common Backdoor / C2",
    4444: "Metasploit / Meterpreter Default",
    4445: "Metasploit Alt Shell",
    5555: "ADB / Remote Debug Shell",
    6667: "IRC Botnet C2",
    9001: "Tor / Reverse Shell Listener",
    31337: "Back Orifice / Elite Trojan",
}

CRITICAL_FIM_FILES = [
    "backend/app/main.py",
    "backend/app/config.py",
    "backend/app/defense/firewall.py",
    "backend/app/ml/detector.py",
    "backend/app/api/routes.py",
    "backend/app/scanner/network_scanner.py",
    "backend/app/scanner/web_scanner.py",
    "backend/saved_models/random_forest_cicids2017.joblib",
    "backend/saved_models/feature_scaler.joblib",
    "backend/saved_models/model_metrics.json",
]

SECRET_LEAK_RULES = [
    ("AWS_ACCESS_KEY", "AWS Access Key ID Exposed", "CRITICAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_HEADER", "Private Cryptographic Key Embedded", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----")),
    ("HARDCODED_PASSWORD", "Hardcoded Password / Secret Assignment", "HIGH", re.compile(r"(?i)\b(?:password|passwd|db_pass|secret_key|api_secret|auth_token)\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
    ("DB_CONNECTION_URI", "Database Credential URI Exposed", "HIGH", re.compile(r"(?i)\b(?:mysql|postgres|postgresql|mongodb|redis)://[^:\s]+:[^@\s]+@")),
    ("BEARER_OR_JWT", "Hardcoded JWT / Bearer Token", "MEDIUM", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

MALICIOUS_PAYLOAD_RULES = [
    ("REVERSE_SHELL_BASH", "Unix Reverse Shell Redirect Indicator", "CRITICAL", re.compile(r"(?i)(?:bash\s+-i\s+>&\s*/dev/tcp/|nc\s+(?:-e|-c)\s+/bin/(?:sh|bash)|rm\s+/tmp/f;mkfifo)")),
    ("POWERSHELL_ENCODED", "Obfuscated PowerShell Execution Indicator", "CRITICAL", re.compile(r"(?i)powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|downloadstring|invoke-expression|\biex\b)")),
    ("WEBSHELL_EVAL", "Dynamic Code Evaluation / Webshell Pattern", "HIGH", re.compile(r"(?i)(?:eval\s*\(\s*base64_decode|exec\s*\(\s*request|system\s*\(\s*\$_(?:GET|POST|REQUEST)|os\.system\s*\()")),
    ("SQLI_PAYLOAD", "SQL Injection Payload Pattern", "HIGH", re.compile(r"(?i)(?:union\s+select|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|drop\s+table|sleep\s*\(\s*\d+\s*\))")),
    ("XSS_PAYLOAD", "Cross-Site Scripting Payload Pattern", "HIGH", re.compile(r"(?i)(?:<script[^>]*>|onerror\s*=|javascript:eval)")),
    ("PATH_TRAVERSAL_PAYLOAD", "Directory Path Traversal Sequence", "HIGH", re.compile(r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|windows\\system32\\config)")),
]


def _save_tool_record(
    tool_name: str,
    target_label: str,
    verdict: str,
    risk_score: int,
    findings_count: int,
    summary_text: str,
    details: Dict[str, Any],
) -> Dict[str, Any]:
    scan_uid = f"TOOL-{uuid.uuid4().hex[:10].upper()}"
    now_iso = datetime.utcnow().isoformat() + "Z"
    with SessionLocal() as db:
        row = ToolScanRecord(
            scan_uid=scan_uid,
            tool_name=tool_name,
            target_label=target_label[:200],
            verdict=verdict,
            risk_score=int(risk_score),
            findings_count=int(findings_count),
            summary_text=summary_text,
            details_json=details,
        )
        db.add(row)
        db.add(SystemLog(
            source=f"TOOL_{tool_name}",
            level="WARNING" if verdict in ("IN DANGER", "SUSPICIOUS") else "INFO",
            message=f"[{scan_uid}] {tool_name}: {summary_text}",
        ))
        db.commit()
    return {"scan_uid": scan_uid, "timestamp": now_iso}


# =====================================================================
# TOOL 1: LIVE HOST PROCESSES, ACTIVE CONNECTIONS & BACKDOOR DETECTOR
# =====================================================================

def scan_live_connections_and_processes(limit: int = 80) -> Dict[str, Any]:
    """Inspect real live TCP/UDP sockets and OS processes for unauthorized listeners & blocked/suspicious remote IPs."""
    t0 = time.perf_counter()
    host_os = detect_host_os()
    proc_cache: Dict[int, str] = {}

    def _get_proc_name(pid: Optional[int]) -> str:
        if not pid:
            return "System / Kernel"
        if pid in proc_cache:
            return proc_cache[pid]
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = f"PID-{pid}"
        proc_cache[pid] = name
        return name

    # Fetch recent alert source IPs for live cross-referencing
    with SessionLocal() as db:
        alert_ips = {
            row[0].strip()
            for row in db.query(ThreatAlert.src_ip)
            .filter(ThreatAlert.status.in_(["OPEN", "DETECTED", "UNDER_INVESTIGATION", "AI_CONTAINED"]))
            .limit(200)
            .all()
            if row and row[0]
        }

    listeners: List[Dict[str, Any]] = []
    outbound_established: List[Dict[str, Any]] = []
    suspicious_findings: List[Dict[str, Any]] = []

    raw_conns = []
    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        logger.warning(f"psutil.net_connections fallback: {exc}")

    for c in raw_conns:
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        laddr_ip = c.laddr.ip if c.laddr else "0.0.0.0"
        laddr_port = int(c.laddr.port) if c.laddr else 0
        raddr_ip = c.raddr.ip if c.raddr else None
        raddr_port = int(c.raddr.port) if c.raddr else None
        status = c.status or ("NONE" if proto == "UDP" else "UNKNOWN")
        pid = c.pid
        proc_name = _get_proc_name(pid)

        if status == "LISTEN" or (proto == "UDP" and not raddr_ip):
            risk = "LOW"
            note = "Normal local service"
            if laddr_port in BACKDOOR_SUSPICIOUS_PORTS:
                risk = "CRITICAL"
                note = f"Suspicious listener port ({BACKDOOR_SUSPICIOUS_PORTS[laddr_port]})"
                suspicious_findings.append({
                    "kind": "BACKDOOR_LISTENER",
                    "severity": "CRITICAL",
                    "process": proc_name,
                    "pid": pid,
                    "local": f"{laddr_ip}:{laddr_port}",
                    "remote": None,
                    "reason": f"{proc_name} (PID {pid or 0}) is listening on known C2/backdoor port {laddr_port}.",
                })
            elif laddr_port in HIGH_RISK_SERVICE_PORTS and laddr_ip not in ("127.0.0.1", "::1"):
                risk = "HIGH"
                svc = HIGH_RISK_SERVICE_PORTS[laddr_port]
                note = f"Exposed host service {svc} listening on {laddr_ip}:{laddr_port}"
                suspicious_findings.append({
                    "kind": "EXPOSED_LISTENER",
                    "severity": "HIGH",
                    "process": proc_name,
                    "pid": pid,
                    "local": f"{laddr_ip}:{laddr_port}",
                    "remote": None,
                    "reason": f"Process {proc_name} exposes {svc} (TCP/{laddr_port}) on non-loopback address {laddr_ip}.",
                })

            if len(listeners) < limit:
                listeners.append({
                    "pid": pid or 0,
                    "process": proc_name,
                    "protocol": proto,
                    "local_ip": laddr_ip,
                    "local_port": laddr_port,
                    "status": status,
                    "risk": risk,
                    "note": note,
                })
        elif raddr_ip and status in ("ESTABLISHED", "SYN_SENT", "SYN_RECV", "CLOSE_WAIT"):
            is_public = not is_private_or_special(raddr_ip)
            is_quarantined = active_defense_manager.is_blocked(raddr_ip)
            is_alerted = raddr_ip in alert_ips
            is_backdoor_port = (raddr_port in BACKDOOR_SUSPICIOUS_PORTS) if raddr_port else False

            risk = "LOW"
            reason = None
            if is_quarantined:
                risk = "CRITICAL"
                reason = f"Active connection to quarantined IP {raddr_ip} from process {proc_name}!"
            elif is_backdoor_port:
                risk = "CRITICAL"
                reason = f"Outbound socket to suspicious remote port {raddr_port} ({BACKDOOR_SUSPICIOUS_PORTS[raddr_port]})!"
            elif is_alerted:
                risk = "HIGH"
                reason = f"Connected to IP {raddr_ip} flagged in active Threat Alerts!"

            if reason:
                suspicious_findings.append({
                    "kind": "SUSPICIOUS_CONNECTION",
                    "severity": risk,
                    "process": proc_name,
                    "pid": pid,
                    "local": f"{laddr_ip}:{laddr_port}",
                    "remote": f"{raddr_ip}:{raddr_port}",
                    "remote_ip": raddr_ip,
                    "reason": reason,
                })

            if len(outbound_established) < limit:
                geo = get_ip_intel(raddr_ip) if (is_public and len(outbound_established) < 18) else {"country": "Local/LAN"}
                outbound_established.append({
                    "pid": pid or 0,
                    "process": proc_name,
                    "protocol": proto,
                    "local_endpoint": f"{laddr_ip}:{laddr_port}",
                    "remote_ip": raddr_ip,
                    "remote_port": raddr_port,
                    "country": geo.get("country", "Unknown"),
                    "isp": geo.get("isp", ""),
                    "status": status,
                    "is_quarantined": is_quarantined,
                    "is_alerted": is_alerted,
                    "risk": risk,
                })

    listeners.sort(key=lambda x: (x["risk"] != "CRITICAL", x["risk"] != "HIGH", x["local_port"]))
    outbound_established.sort(key=lambda x: (x["risk"] != "CRITICAL", x["risk"] != "HIGH", not x["is_quarantined"]))

    crit_cnt = sum(1 for f in suspicious_findings if f["severity"] == "CRITICAL")
    high_cnt = sum(1 for f in suspicious_findings if f["severity"] == "HIGH")
    risk_score = min(100, crit_cnt * 35 + high_cnt * 15)
    verdict = "IN DANGER" if crit_cnt > 0 or risk_score >= 55 else ("SUSPICIOUS" if high_cnt > 0 else "SAFE")

    summary_text = (
        f"Audited {len(raw_conns)} live sockets on {host_os}: {len(listeners)} listeners, "
        f"{len(outbound_established)} active remote sessions, {len(suspicious_findings)} flagged finding(s)."
    )
    meta = _save_tool_record(
        tool_name="HOST_CONNECTIONS",
        target_label=f"{host_os} Live Sockets",
        verdict=verdict,
        risk_score=risk_score,
        findings_count=len(suspicious_findings),
        summary_text=summary_text,
        details={"crit": crit_cnt, "high": high_cnt, "listeners_count": len(listeners)},
    )

    if crit_cnt > 0:
        desktop_notifier.dispatch(
            title=f"Host Process Alert: {crit_cnt} Critical Socket(s)",
            message=suspicious_findings[0]["reason"],
            category="HOST_SOCKET_ALERT",
            severity="CRITICAL",
            cooldown_sec=3.0,
        )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "os_platform": host_os,
        "verdict": verdict,
        "risk_score": risk_score,
        "total_sockets_inspected": len(raw_conns),
        "listeners_count": len(listeners),
        "established_count": len(outbound_established),
        "suspicious_findings": suspicious_findings,
        "listeners": listeners,
        "established_connections": outbound_established,
        "summary_text": summary_text,
    }


# =====================================================================
# TOOL 2: PAYLOAD / SECRET SCANNER + FILE INTEGRITY MONITOR (FIM)
# =====================================================================

def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def scan_payload_content(
    content: str,
    filename: str = "uploaded_payload.txt",
    create_alert: bool = False,
) -> Dict[str, Any]:
    """Static deep-inspection of uploaded files/scripts/configs for leaked secrets and malicious indicators."""
    t0 = time.perf_counter()
    raw_bytes = (content or "").encode("utf-8", errors="ignore")
    if len(raw_bytes) > 1_500_000:
        raise ValueError("Payload exceeds 1.5 MB inspection limit.")

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    entropy = _shannon_entropy(content[:50000])
    findings: List[Dict[str, Any]] = []

    for rule_id, title, sev, regex in SECRET_LEAK_RULES:
        matches = regex.findall(content or "")
        if matches:
            findings.append({
                "id": rule_id,
                "category": "Credential / Secret Exposure",
                "title": title,
                "severity": sev,
                "match_count": len(matches),
                "remediation": "Rotate exposed secrets immediately and store values in environment secret managers.",
            })

    for rule_id, title, sev, regex in MALICIOUS_PAYLOAD_RULES:
        matches = regex.findall(content or "")
        if matches:
            findings.append({
                "id": rule_id,
                "category": "Malicious Script / Exploit Pattern",
                "title": title,
                "severity": sev,
                "match_count": len(matches),
                "remediation": "Quarantine the payload/file and inspect how it entered the host.",
            })

    # Executable header disguised with benign extension check
    ext = Path(filename).suffix.lower()
    if content.startswith("MZ") and ext in (".txt", ".json", ".csv", ".py", ".js", ".log"):
        findings.append({
            "id": "DISGUISED_PE_BINARY",
            "category": "File Masquerading",
            "title": f"Windows PE Executable Header inside '{ext}' File",
            "severity": "CRITICAL",
            "match_count": 1,
            "remediation": "Do not execute; block and submit binary hash for malware triage.",
        })

    if entropy >= 5.6 and len(raw_bytes) >= 120:
        findings.append({
            "id": "HIGH_ENTROPY_OBFUSCATION",
            "category": "Obfuscation Indicator",
            "title": f"Unusually High Shannon Entropy ({entropy}/8.0)",
            "severity": "MEDIUM",
            "match_count": 1,
            "remediation": "Verify whether file contains legitimate minified/encrypted data or obfuscated shellcode.",
        })

    risk_score = 0
    for f in findings:
        risk_score += 35 if f["severity"] == "CRITICAL" else (20 if f["severity"] == "HIGH" else 10)
    risk_score = min(100, risk_score)

    has_crit = any(f["severity"] == "CRITICAL" for f in findings)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    verdict = "MALICIOUS / IN DANGER" if has_crit or risk_score >= 50 else ("SUSPICIOUS" if has_high or findings else "CLEAN")

    if create_alert and findings:
        with SessionLocal() as db:
            db.add(ThreatAlert(
                title=f"[Payload Scanner] {findings[0]['title']} in {filename}",
                description=f"Static scanner flagged {len(findings)} indicator(s) in '{filename}' (SHA-256: {sha256_hash[:16]}...).",
                src_ip="127.0.0.1",
                dst_ip="127.0.0.1",
                dst_port=0,
                protocol="FILE",
                detection_type="RULE_BASED",
                threat_category=findings[0]["category"],
                severity=findings[0]["severity"],
                event_source="SECURITY_TOOLKIT",
                status="DETECTED",
                mitigation_status="MITIGATION_RECOMMENDED",
            ))
            db.commit()

    meta = _save_tool_record(
        tool_name="PAYLOAD_SCAN",
        target_label=filename,
        verdict="IN DANGER" if "DANGER" in verdict else verdict,
        risk_score=risk_score,
        findings_count=len(findings),
        summary_text=f"Inspected '{filename}' ({len(raw_bytes)} B, SHA-256 {sha256_hash[:12]}): {len(findings)} finding(s), Verdict: {verdict}.",
        details={"sha256": sha256_hash, "entropy": entropy, "findings": findings},
    )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "filename": filename,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hash,
        "entropy": entropy,
        "verdict": verdict,
        "risk_score": risk_score,
        "findings": findings,
    }


def run_file_integrity_check(rebaseline: bool = False) -> Dict[str, Any]:
    """Verify SHA-256 integrity of critical CyberShield engine files and AI artifacts against baseline."""
    t0 = time.perf_counter()
    current_hashes: Dict[str, Dict[str, Any]] = {}
    for rel_path in CRITICAL_FIM_FILES:
        abs_path = BASE_DIR / rel_path
        if abs_path.exists() and abs_path.is_file():
            h = hashlib.sha256()
            with open(abs_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            current_hashes[rel_path] = {
                "exists": True,
                "sha256": h.hexdigest(),
                "size_bytes": abs_path.stat().st_size,
            }
        else:
            current_hashes[rel_path] = {"exists": False, "sha256": None, "size_bytes": 0}

    FIM_BASELINE_PATH.parent.mkdir(parents=True, exist_ok=True)
    baseline_created = False
    if rebaseline or not FIM_BASELINE_PATH.exists():
        with open(FIM_BASELINE_PATH, "w", encoding="utf-8") as bf:
            json.dump({
                "created_at": datetime.utcnow().isoformat() + "Z",
                "files": current_hashes,
            }, bf, indent=2)
        baseline_created = True
        baseline_files = current_hashes
        baseline_time = datetime.utcnow().isoformat() + "Z"
    else:
        with open(FIM_BASELINE_PATH, "r", encoding="utf-8") as bf:
            saved = json.load(bf)
        baseline_files = saved.get("files", {})
        baseline_time = saved.get("created_at")

    file_statuses = []
    modified_count = 0
    missing_count = 0
    for rel_path, cur in current_hashes.items():
        base = baseline_files.get(rel_path, {})
        if not cur["exists"]:
            status = "MISSING"
            missing_count += 1
        elif base.get("sha256") and cur["sha256"] != base.get("sha256"):
            status = "MODIFIED"
            modified_count += 1
        else:
            status = "VERIFIED_INTACT"

        file_statuses.append({
            "file": rel_path,
            "status": status,
            "sha256_prefix": (cur["sha256"] or "MISSING")[:16],
            "size_bytes": cur["size_bytes"],
        })

    verdict = "IN DANGER" if missing_count > 0 else ("SUSPICIOUS" if modified_count > 0 else "SAFE")
    risk_score = min(100, missing_count * 35 + modified_count * 25)
    meta = _save_tool_record(
        tool_name="FIM_CHECK",
        target_label="Core CyberShield Files",
        verdict=verdict,
        risk_score=risk_score,
        findings_count=modified_count + missing_count,
        summary_text=f"FIM audited {len(file_statuses)} core files: {modified_count} modified, {missing_count} missing.",
        details={"baseline_created": baseline_created, "modified": modified_count, "missing": missing_count},
    )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "baseline_timestamp": baseline_time,
        "baseline_recreated": baseline_created,
        "verdict": verdict,
        "risk_score": risk_score,
        "total_monitored": len(file_statuses),
        "modified_count": modified_count,
        "missing_count": missing_count,
        "files": file_statuses,
    }


# =====================================================================
# TOOL 3: AUTHENTICATION LOG & ACCESS LOG INTRUSION ANALYZER
# =====================================================================

_HTTP_LOG_SQLI = re.compile(r"(?i)(?:union\s+select|or\s+1=1|sleep\(|benchmark\(|%27--)")
_HTTP_LOG_XSS = re.compile(r"(?i)(?:<script|%3cscript|javascript:|onerror=)")
_HTTP_LOG_TRAVERSAL = re.compile(r"(?i)(?:\.\./\.\.|/etc/passwd|%2e%2e%2f|boot\.ini)")
_HTTP_LOG_SCANNER = re.compile(r"(?i)\b(?:sqlmap|nikto|nmap|gobuster|dirbuster|masscan|hydra|nuclei)\b")
_SUDO_ESCALATION = re.compile(r"(?i)(?:sudo:.*authentication failure|user NOT in sudoers|su:\s*FAILED\s+su|Failed\s+to\s+start\s+root)")
_WIN_FAILED_LOGON = re.compile(r"(?i)(?:EventID\s*[:=]\s*4625|An account failed to log on).*?(?:Source Network Address|From)[:=\s]+([0-9a-fA-F:.]+)")
_IP_EXTRACT = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def analyze_security_and_auth_logs(
    log_text: Optional[str] = None,
    record_alerts: bool = False,
) -> Dict[str, Any]:
    """Analyze pasted SSH/HTTP/Windows security logs OR live CyberShield DB events for intrusion campaigns."""
    t0 = time.perf_counter()
    source_mode = "UPLOADED_OR_PASTED_LOGS"
    lines: List[str] = []

    if log_text and log_text.strip():
        lines = [ln.strip() for ln in log_text.splitlines() if ln.strip()][:2000]
    else:
        source_mode = "LIVE_APPLICATION_TELEMETRY"
        with SessionLocal() as db:
            events = (
                db.query(SecurityEvent)
                .order_by(SecurityEvent.timestamp.desc())
                .limit(200)
                .all()
            )
            for ev in events:
                lines.append(
                    f"[{ev.timestamp.isoformat()}] {ev.src_ip} {ev.http_method} {ev.endpoint} HTTP {ev.status_code} UA=\"{ev.user_agent or '-'}\" ind={ev.threat_indicator}"
                )

    ssh_monitor = SSHAuthMonitor(failure_threshold=4, window_seconds=3600.0)
    spray_tracker: Dict[str, set] = defaultdict(set)
    findings: List[Dict[str, Any]] = []
    category_counts: Dict[str, int] = {}

    for idx, line in enumerate(lines, start=1):
        # 1. Existing SSHAuthMonitor rule check
        ssh_res = ssh_monitor.parse_log_line(line)
        if ssh_res:
            cat = "SSH Brute-Force"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": ssh_res.get("severity", "HIGH"),
                "src_ip": ssh_res.get("src_ip"),
                "title": ssh_res["title"],
                "evidence": line[:160],
            })

        # Track username variation per IP for Password Spraying detection
        m_ssh = ssh_monitor.ssh_failed_pattern.search(line)
        if m_ssh:
            spray_tracker[m_ssh.group(2)].add(m_ssh.group(1))

        m_ip = _IP_EXTRACT.search(line)
        ip_found = m_ip.group(1) if m_ip else "Unknown"

        if _WIN_FAILED_LOGON.search(line):
            cat = "Windows Failed Logon (4625)"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "HIGH",
                "src_ip": ip_found,
                "title": "Windows Logon Failure Event",
                "evidence": line[:160],
            })
        if _SUDO_ESCALATION.search(line):
            cat = "Privilege Escalation Attempt"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "CRITICAL",
                "src_ip": ip_found,
                "title": "Unauthorized Sudo / Privilege Escalation Attempt",
                "evidence": line[:160],
            })
        if _HTTP_LOG_SQLI.search(line):
            cat = "SQL Injection Probe"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "CRITICAL",
                "src_ip": ip_found,
                "title": "SQLi Signature in Log Line",
                "evidence": line[:160],
            })
        if _HTTP_LOG_XSS.search(line):
            cat = "XSS Probe"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "HIGH",
                "src_ip": ip_found,
                "title": "XSS Payload in HTTP Log",
                "evidence": line[:160],
            })
        if _HTTP_LOG_TRAVERSAL.search(line):
            cat = "Path Traversal Probe"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "HIGH",
                "src_ip": ip_found,
                "title": "Directory Escape / LFI Attempt",
                "evidence": line[:160],
            })
        if _HTTP_LOG_SCANNER.search(line):
            cat = "Automated Exploit Scanner"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": idx,
                "category": cat,
                "severity": "HIGH",
                "src_ip": ip_found,
                "title": "Offensive Scanner Tool Signature (sqlmap/nikto/hydra/nmap)",
                "evidence": line[:160],
            })

    # Password spraying check (>= 3 distinct usernames failed from 1 IP)
    for attacker_ip, users in spray_tracker.items():
        if len(users) >= 3:
            cat = "Password Spraying"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            findings.append({
                "line": 0,
                "category": cat,
                "severity": "CRITICAL",
                "src_ip": attacker_ip,
                "title": f"Password Spraying Across {len(users)} Accounts ({', '.join(sorted(users)[:5])})",
                "evidence": f"IP {attacker_ip} attempted logins for users: {', '.join(sorted(users))}",
            })

    if record_alerts and findings:
        with SessionLocal() as db:
            top = findings[0]
            db.add(ThreatAlert(
                title=f"[Log Analyzer] {top['title']}",
                description=f"Log analysis identified {len(findings)} attack event(s) ({', '.join(category_counts.keys())}).",
                src_ip=top.get("src_ip") or "0.0.0.0",
                dst_ip="127.0.0.1",
                dst_port=22,
                protocol="LOG",
                detection_type="RULE_BASED",
                threat_category=top["category"],
                severity=top["severity"],
                event_source="SECURITY_TOOLKIT",
                status="DETECTED",
                mitigation_status="MITIGATION_RECOMMENDED",
            ))
            db.commit()

    risk_score = min(100, len(findings) * 18)
    verdict = "IN DANGER" if any(f["severity"] == "CRITICAL" for f in findings) else ("SUSPICIOUS" if findings else "SAFE")
    meta = _save_tool_record(
        tool_name="LOG_ANALYZER",
        target_label=source_mode,
        verdict=verdict,
        risk_score=risk_score,
        findings_count=len(findings),
        summary_text=f"Analyzed {len(lines)} log line(s) ({source_mode}): detected {len(findings)} security event(s).",
        details={"categories": category_counts},
    )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "source_mode": source_mode,
        "lines_analyzed": len(lines),
        "verdict": verdict,
        "risk_score": risk_score,
        "category_breakdown": category_counts,
        "findings_count": len(findings),
        "findings": findings[:60],
    }


# =====================================================================
# TOOL 4: ARP CACHE SPOOFING & DNS INTEGRITY AUDITOR
# =====================================================================

def detect_arp_mac_conflicts(arp_entries: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Detect whether multiple distinct IPs share the same unicast MAC address (classic ARP MITM spoofing)."""
    mac_to_ips: Dict[str, List[str]] = defaultdict(list)
    for entry in arp_entries:
        mac = (entry.get("mac") or "").lower().replace("-", ":").strip()
        ip = (entry.get("ip") or "").strip()
        if not mac or not ip:
            continue
        # Ignore broadcast / multicast / incomplete placeholder MACs cleanly
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or mac.startswith(("01:00:5e", "33:33:")):
            continue
        # Ignore multicast/broadcast IPs
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_multicast or ip.endswith(".255"):
                continue
        except ValueError:
            continue
        if ip not in mac_to_ips[mac]:
            mac_to_ips[mac].append(ip)

    conflicts = []
    for mac, ips in mac_to_ips.items():
        if len(ips) >= 2:
            conflicts.append({
                "severity": "HIGH",
                "mac": mac,
                "conflicting_ips": ips,
                "reason": f"MAC {mac} is claimed by multiple IP addresses ({', '.join(ips)}) — potential ARP spoofing / MITM or proxy-ARP.",
            })
    return conflicts


def audit_arp_and_dns_integrity() -> Dict[str, Any]:
    """Audit live host network interfaces, OS ARP table for MITM spoofing, and live DNS resolution integrity."""
    t0 = time.perf_counter()
    host_os = detect_host_os()

    # 1. Active Host Interfaces via psutil
    adapters = []
    for if_name, addrs in psutil.net_if_addrs().items():
        ipv4 = None
        ipv6 = None
        mac = None
        for a in addrs:
            if a.family == socket.AF_INET:
                ipv4 = a.address
            elif a.family == socket.AF_INET6 and not ipv6:
                ipv6 = a.address.split("%")[0]
            elif getattr(psutil, "AF_LINK", None) == a.family:
                mac = a.address
        if ipv4 or ipv6:
            adapters.append({"name": if_name, "ipv4": ipv4, "ipv6": ipv6, "mac": mac})

    # 2. Live ARP Neighbor Cache
    arp_entries: List[Dict[str, str]] = []
    try:
        if host_os == "Linux":
            out = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=3).stdout
            for ln in out.splitlines():
                m = re.search(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]+)", ln)
                if m:
                    arp_entries.append({"ip": m.group(1), "mac": m.group(2).lower(), "type": "DYNAMIC"})
        else:
            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3).stdout
            for ln in out.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})\s+(\w+)", ln)
                if m:
                    arp_entries.append({"ip": m.group(1), "mac": m.group(2).replace("-", ":").lower(), "type": m.group(3).upper()})
                else:
                    m_mac = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", ln)
                    if m_mac:
                        arp_entries.append({"ip": m_mac.group(1), "mac": m_mac.group(2).lower(), "type": "DYNAMIC"})
    except Exception as exc:
        logger.debug(f"ARP audit read error: {exc}")

    arp_conflicts = detect_arp_mac_conflicts(arp_entries)

    # 3. Live DNS Resolution Consistency Check
    dns_checks = []
    dns_anomalies = []
    for test_domain in ["localhost", "example.com", "google.com"]:
        dt0 = time.perf_counter()
        try:
            ips = sorted({str(info[4][0]).split("%")[0] for info in socket.getaddrinfo(test_domain, None)})
            lat_ms = round((time.perf_counter() - dt0) * 1000, 2)
            dns_checks.append({"domain": test_domain, "status": "RESOLVED", "ips": ips[:5], "latency_ms": lat_ms})
            if test_domain == "localhost" and "127.0.0.1" not in ips and "::1" not in ips:
                dns_anomalies.append(f"localhost resolved unexpectedly to {ips} (hosts-file hijack check recommended).")
        except Exception as exc:
            lat_ms = round((time.perf_counter() - dt0) * 1000, 2)
            dns_checks.append({"domain": test_domain, "status": "FAILED", "ips": [], "latency_ms": lat_ms, "error": str(exc)})
            if test_domain == "localhost":
                dns_anomalies.append(f"Localhost DNS check failed: {exc}")

    findings_count = len(arp_conflicts) + len(dns_anomalies)
    risk_score = min(100, len(arp_conflicts) * 35 + len(dns_anomalies) * 30)
    verdict = "SUSPICIOUS" if findings_count > 0 else "SAFE"

    meta = _save_tool_record(
        tool_name="ARP_DNS_AUDIT",
        target_label=f"{host_os} LAN / DNS",
        verdict=verdict,
        risk_score=risk_score,
        findings_count=findings_count,
        summary_text=f"Audited {len(arp_entries)} ARP neighbor(s), {len(adapters)} interface(s), and {len(dns_checks)} DNS probes: {findings_count} anomaly(s).",
        details={"arp_conflicts": arp_conflicts, "dns_anomalies": dns_anomalies},
    )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "os_platform": host_os,
        "verdict": verdict,
        "risk_score": risk_score,
        "adapters": adapters,
        "arp_entries_count": len(arp_entries),
        "arp_entries": arp_entries[:50],
        "arp_conflicts": arp_conflicts,
        "dns_checks": dns_checks,
        "dns_anomalies": dns_anomalies,
    }


def list_tool_scan_history(limit: int = 30) -> List[Dict[str, Any]]:
    with SessionLocal() as db:
        rows = db.query(ToolScanRecord).order_by(ToolScanRecord.timestamp.desc()).limit(limit).all()
        return [
            {
                "id": r.id,
                "scan_uid": r.scan_uid,
                "timestamp": r.timestamp.isoformat() + "Z" if r.timestamp else None,
                "tool_name": r.tool_name,
                "target_label": r.target_label,
                "verdict": r.verdict,
                "risk_score": r.risk_score,
                "findings_count": r.findings_count,
                "summary_text": r.summary_text,
            }
            for r in rows
        ]


# =====================================================================
# TOOL 5: WEBSITE AUTHENTICATION & CREDENTIAL DEFENSE SHIELD
# (Strictly Defensive Posture Audit + Local Mathematical Policy Check)
# =====================================================================

COMMON_WEAK_PASSWORDS = {
    "password", "password123", "123456", "12345678", "123456789", "qwerty",
    "admin", "admin123", "welcome", "letmein", "root", "toor", "iloveyou",
    "passw0rd", "abc123", "monkey", "dragon", "baseball", "football", "default",
}


def evaluate_password_policy_strength(candidate: str) -> Dict[str, Any]:
    """Perform a purely offline, NIST-aligned password policy & entropy evaluation.

    Never echoes, persists, or logs the input candidate string.
    """
    if not isinstance(candidate, str) or not candidate:
        raise ValueError("Provide a sample password string to check against defensive policy rules.")

    length = len(candidate)
    has_lower = bool(re.search(r"[a-z]", candidate))
    has_upper = bool(re.search(r"[A-Z]", candidate))
    has_digit = bool(re.search(r"[0-9]", candidate))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", candidate))
    classes_count = sum([has_lower, has_upper, has_digit, has_symbol])

    charset_size = (26 if has_lower else 0) + (26 if has_upper else 0) + (10 if has_digit else 0) + (32 if has_symbol else 0)
    shannon_bits = round(_shannon_entropy(candidate) * length, 1)
    space_bits = round(length * math.log2(max(charset_size, 1)), 1)
    effective_bits = round(min(shannon_bits * 1.15, space_bits), 1)

    lower_s = candidate.lower()
    weak_indicators: List[Dict[str, str]] = []

    if length < 12:
        weak_indicators.append({
            "severity": "HIGH" if length < 8 else "MEDIUM",
            "rule": "Minimum Length (NIST >= 12 chars recommended)",
            "detail": f"Sample has {length} character(s); short credentials are vulnerable to automated guessing unless guarded by MFA and strict rate limiting.",
        })

    if lower_s in COMMON_WEAK_PASSWORDS or any(w in lower_s and len(w) >= 6 for w in ("password", "qwerty", "letmein", "admin123", "123456")):
        weak_indicators.append({
            "severity": "CRITICAL",
            "rule": "Common Dictionary / Predictable Word Pattern",
            "detail": "Contains a widely abused predictable word/pattern that automated bots prioritize early.",
        })

    if re.search(r"(.)\1{2,}", candidate):
        weak_indicators.append({
            "severity": "MEDIUM",
            "rule": "Repeated Character Run",
            "detail": "Contains 3 or more identical consecutive characters, lowering effective entropy.",
        })

    if re.search(r"(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|zxcv)", lower_s):
        weak_indicators.append({
            "severity": "MEDIUM",
            "rule": "Sequential / Keyboard Walk Pattern",
            "detail": "Contains predictable sequential characters or keyboard adjacency.",
        })

    if classes_count < 3:
        weak_indicators.append({
            "severity": "MEDIUM",
            "rule": "Low Character Class Diversity",
            "detail": f"Uses only {classes_count}/4 character types (lowercase, uppercase, digits, symbols).",
        })

    score = min(100, max(5, int(effective_bits * 1.15) + classes_count * 6 - len(weak_indicators) * 14))
    if any(w["severity"] == "CRITICAL" for w in weak_indicators) or effective_bits < 36 or score < 45:
        verdict = "AT RISK"
        tier = "Weak — Vulnerable without MFA & Rate Limits"
    elif effective_bits < 60 or score < 72 or weak_indicators:
        verdict = "HARDENING NEEDED"
        tier = "Moderate — Acceptable with MFA + Lockout"
    else:
        verdict = "PROTECTED"
        tier = "Strong — High Entropy Resistance"

    masked_hint = f"len={length}, classes={classes_count}/4 (input redacted)"
    _save_tool_record(
        tool_name="WEB_AUTH_SHIELD",
        target_label="Password Policy Check (Redacted)",
        verdict=verdict,
        risk_score=100 - score,
        findings_count=len(weak_indicators),
        summary_text=f"Evaluated password policy posture ({masked_hint}): {tier}, score {score}/100.",
        details={"masked_hint": masked_hint, "effective_bits": effective_bits},
    )

    recommendations = [
        "Enforce >= 12 character length (or passphrases) and block compromised passwords per NIST SP 800-63B.",
        "Hash server-side passwords using Argon2id (preferred) or bcrypt with per-user cryptographic salts.",
        "Require Phishing-Resistant MFA (FIDO2/WebAuthn or TOTP) for all admin and privileged portals.",
    ]

    return {
        "verdict": verdict,
        "strength_score": score,
        "resistance_tier": tier,
        "length": length,
        "character_classes": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
            "count": classes_count,
        },
        "effective_entropy_bits": effective_bits,
        "masked_summary": masked_hint,
        "weak_indicators": weak_indicators,
        "recommendations": recommendations,
    }


def _generate_auth_defense_blueprints(hostname: str, findings: List[Dict[str, Any]]) -> Dict[str, str]:
    """Generate copyable defensive server rules tailored to mitigate website credential abuse."""
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", hostname or "example.com")
    nginx_rule = (
        "# /etc/nginx/conf.d/auth-shield.conf — Protect login & API routes from credential stuffing\n"
        f"limit_req_zone $binary_remote_addr zone=login_shield_{safe_host[:16]}:10m rate=5r/m;\n\n"
        "location ~* ^/(login|signin|auth|wp-login\\.php|api/auth) {\n"
        f"    limit_req zone=login_shield_{safe_host[:16]} burst=10 nodelay;\n"
        "    limit_req_status 429;\n"
        "    proxy_pass http://app_backend;\n"
        "}"
    )
    fail2ban_rule = (
        "# /etc/fail2ban/jail.d/web-auth-shield.conf — Auto-ban repeated 401/403 login failures\n"
        "[http-auth-shield]\n"
        "enabled = true\n"
        "port = http,https\n"
        "filter = nginx-http-auth\n"
        "maxretry = 5\n"
        "findtime = 300\n"
        "bantime = 3600\n"
        "logpath = /var/log/nginx/error.log"
    )
    headers_rule = (
        "# Mandatory Defensive Headers & Cookie Flags for Login Endpoints\n"
        "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
        "X-Frame-Options: DENY\n"
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';\n"
        "X-Content-Type-Options: nosniff\n"
        "Set-Cookie: session_id=<opaque>; HttpOnly; Secure; SameSite=Lax; Path=/"
    )
    return {
        "nginx_rate_limit": nginx_rule,
        "fail2ban_jail": fail2ban_rule,
        "security_headers": headers_rule,
        "finding_focus": ", ".join(f["category"] for f in findings[:3]) or "Defense-in-Depth Hardening",
    }


def audit_website_auth_defense(target_url: str, timeout_sec: float = 5.0) -> Dict[str, Any]:
    """Passive defensive audit of a website's authentication transport, cookies, forms, CSRF, and brute-force resistance.

    Performs read-only HTTP GET inspection only — never submits forms, never guesses credentials, and never performs brute force.
    """
    import requests
    from backend.app.scanner.web_scanner import (
        _normalize_website_input,
        _inspect_tls_certificate,
        _assert_safe_web_target,
    )

    t0 = time.perf_counter()
    raw = (target_url or "").strip()
    if raw and "://" in raw and not raw.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// or https:// website URLs are allowed for passive authentication defense audits.")

    norm = _normalize_website_input(raw)
    normalized_url = norm["normalized_url"]
    hostname = norm["hostname"]
    scheme = norm["scheme"]
    _assert_safe_web_target(normalized_url, hostname)

    findings: List[Dict[str, Any]] = []
    checks = {
        "https_transport": False,
        "hsts_enforced": False,
        "cookies_hardened": True,
        "clickjacking_protected": False,
        "rate_limit_or_waf_detected": False,
        "password_form_detected": False,
        "csrf_token_observed": None,
    }

    status_code = None
    final_url = normalized_url
    html_snippet = ""
    cookie_reports: List[Dict[str, Any]] = []
    response_headers: Dict[str, str] = {}
    fetch_error = None

    try:
        resp = requests.get(
            normalized_url,
            timeout=timeout_sec,
            allow_redirects=True,
            verify=False,
            headers={"User-Agent": "CyberShield-AuthDefenseAudit/1.0 (Passive Header Check)"},
        )
        status_code = resp.status_code
        final_url = resp.url
        response_headers = {k.lower(): v for k, v in resp.headers.items()}
        html_snippet = (resp.text or "")[:120000]

        # Check final scheme + HSTS
        is_final_https = final_url.lower().startswith("https://")
        checks["https_transport"] = is_final_https
        if not is_final_https:
            findings.append({
                "severity": "CRITICAL",
                "category": "Transport Encryption",
                "title": "Cleartext HTTP Endpoint Without HTTPS Redirect",
                "detail": f"{final_url} does not enforce HTTPS. Login credentials and session cookies transmitted over cleartext HTTP can be intercepted via network sniffing or MitM.",
                "remediation": "Enable TLS 1.2/1.3 everywhere and issue a 301 permanent redirect from HTTP to HTTPS.",
            })

        hsts_val = response_headers.get("strict-transport-security")
        if is_final_https and hsts_val:
            checks["hsts_enforced"] = True
        elif is_final_https:
            findings.append({
                "severity": "HIGH",
                "category": "TLS Downgrade Defense",
                "title": "Missing Strict-Transport-Security (HSTS) Header",
                "detail": "Without HSTS, attackers on local Wi-Fi or LANs can attempt SSL-stripping downgrade attacks against login traffic.",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            })

        # Cookie hardening inspection
        raw_cookies = []
        if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
            raw_cookies = resp.raw.headers.getlist("Set-Cookie")
        elif "set-cookie" in response_headers:
            raw_cookies = [response_headers["set-cookie"]]

        for rc in raw_cookies[:15]:
            c_name = rc.split("=", 1)[0].strip()
            rc_l = rc.lower()
            has_httponly = "httponly" in rc_l
            has_secure = "secure" in rc_l
            has_samesite = "samesite=" in rc_l
            cookie_reports.append({
                "name": c_name,
                "httponly": has_httponly,
                "secure": has_secure,
                "samesite": has_samesite,
            })
            if not (has_httponly and (has_secure or not is_final_https) and has_samesite):
                checks["cookies_hardened"] = False
                missing_flags = [
                    f for f, ok in [("HttpOnly", has_httponly), ("Secure", has_secure), ("SameSite", has_samesite)] if not ok
                ]
                findings.append({
                    "severity": "HIGH" if not has_httponly else "MEDIUM",
                    "category": "Session Hijacking Defense",
                    "title": f"Cookie '{c_name}' Missing Protective Flag(s): {', '.join(missing_flags)}",
                    "detail": "Session/auth cookies missing HttpOnly or SameSite can be stolen via XSS or abused in cross-site request forgery.",
                    "remediation": f"Reconfigure '{c_name}' with HttpOnly; Secure; SameSite=Lax (or Strict).",
                })

        # Anti-clickjacking
        xfo = response_headers.get("x-frame-options", "")
        csp = response_headers.get("content-security-policy", "")
        if xfo or "frame-ancestors" in csp.lower():
            checks["clickjacking_protected"] = True
        else:
            findings.append({
                "severity": "MEDIUM",
                "category": "Login Clickjacking Guard",
                "title": "Missing X-Frame-Options & CSP frame-ancestors",
                "detail": "Login forms can potentially be embedded in hidden third-party iframes to capture keystrokes or clicks.",
                "remediation": "Set 'X-Frame-Options: DENY' and CSP \"frame-ancestors 'none'\".",
            })

        # Rate limiting / Edge WAF indicators
        server_hdr = response_headers.get("server", "").lower()
        has_rl_hdr = any(k.startswith(("x-ratelimit", "ratelimit-")) or k in ("retry-after", "cf-ray") for k in response_headers)
        if has_rl_hdr or any(cdn in server_hdr for cdn in ("cloudflare", "akamai", "fastly", "cloudfront", "awselb")):
            checks["rate_limit_or_waf_detected"] = True
        else:
            findings.append({
                "severity": "MEDIUM",
                "category": "Anti-Brute-Force Rate Limit",
                "title": "No Edge WAF or Rate-Limit Headers Observed",
                "detail": "No standard edge WAF banner or rate-limiting header was observed in passive HTTP headers. Ensure IP/account throttling and temporary lockouts protect login APIs.",
                "remediation": "Configure Nginx limit_req_zone, Fail2Ban, or application-level exponential backoff + MFA.",
            })

        # Passive HTML Login Form & CSRF Hygiene Inspection
        has_pw_input = bool(re.search(r"<input[^>]+type=['\"]?password['\"]?", html_snippet, re.IGNORECASE))
        checks["password_form_detected"] = has_pw_input
        if has_pw_input:
            insecure_form = re.search(r"<form[^>]+action=['\"]http://", html_snippet, re.IGNORECASE)
            if insecure_form:
                findings.append({
                    "severity": "CRITICAL",
                    "category": "Password Form Transport",
                    "title": "Password Form Submits Over Cleartext http:// Action",
                    "detail": "Detected a password input inside an HTML form targeting an unencrypted http:// action URL.",
                    "remediation": "Update all <form action='...'> endpoints to HTTPS.",
                })
            has_csrf = bool(re.search(r"(?:csrf|_token|authenticity_token|__requestverificationtoken)", html_snippet, re.IGNORECASE))
            checks["csrf_token_observed"] = has_csrf
            if not has_csrf:
                findings.append({
                    "severity": "MEDIUM",
                    "category": "CSRF Form Protection",
                    "title": "No Visible Anti-CSRF Hidden Token Detected on Password Page",
                    "detail": "Password submission HTML did not match common CSRF hidden token identifiers (verify SameSite=Strict/Lax cookies or CSRF middleware).",
                    "remediation": "Embed cryptographically signed per-session anti-CSRF tokens on state-changing & auth POST forms.",
                })
    except Exception as exc:
        fetch_error = str(exc)
        findings.append({
            "severity": "LOW",
            "category": "Target Reachability",
            "title": f"Passive HTTP Fetch Unreachable ({hostname})",
            "detail": f"Could not inspect HTTP headers cleanly: {exc}",
            "remediation": "Confirm website URL/port is reachable before re-auditing.",
        })

    tls_summary = _inspect_tls_certificate(hostname, norm.get("explicit_port") or 443) if scheme == "https" else None

    # Deduct defense score safely from 100
    penalties = sum(24 if f["severity"] == "CRITICAL" else (14 if f["severity"] == "HIGH" else (8 if f["severity"] == "MEDIUM" else 4)) for f in findings)
    protection_score = max(10, min(100, 100 - penalties))
    if any(f["severity"] == "CRITICAL" for f in findings) or protection_score < 55:
        verdict = "AT RISK"
    elif findings or protection_score < 85:
        verdict = "HARDENING NEEDED"
    else:
        verdict = "PROTECTED"

    blueprints = _generate_auth_defense_blueprints(hostname, findings)

    meta = _save_tool_record(
        tool_name="WEB_AUTH_SHIELD",
        target_label=normalized_url,
        verdict=verdict,
        risk_score=100 - protection_score,
        findings_count=len(findings),
        summary_text=f"Passive Auth Shield audit on {normalized_url}: {verdict} (Protection Score {protection_score}/100, {len(findings)} hardening item(s)).",
        details={"checks": checks, "status_code": status_code},
    )

    return {
        "scan_uid": meta["scan_uid"],
        "scanned_at": meta["timestamp"],
        "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
        "target_url": normalized_url,
        "final_url": final_url,
        "hostname": hostname,
        "status_code": status_code,
        "fetch_error": fetch_error,
        "verdict": verdict,
        "protection_score": protection_score,
        "checks": checks,
        "cookies": cookie_reports,
        "tls": tls_summary,
        "findings_count": len(findings),
        "findings": findings,
        "hardening_blueprints": blueprints,
    }
