"""Dataset-Backed AI IP Safety Analyzer, Exposure Scorer & Dataset Reloader.

Correlates live/historical SQLite telemetry, CIC-IDS2017 ML baselines, GeoIP intelligence,
and active TCP port scan results to:
1. Explain what is happening on any IP address using the cybersecurity dataset & AI model.
2. Compute a transparent 0-100 IP Safety Score with itemized deductions.
3. Explain 'Open Door to Attack' (pivot/lateral/outbound abuse risk) and
   'Risk of Getting Attacked' (inbound vulnerability exposure) for each open port and IP.
4. Reload and synchronize cybersecurity dataset baselines immediately after scans complete.
"""

import json
import logging
import time
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional
import pandas as pd
from sqlalchemy import or_, desc

from backend.app.config import DATA_DIR, settings
from backend.app.database.connection import SessionLocal
from backend.app.database.models import (
    NetworkEvent, ThreatAlert, SecurityEvent, ScanHistory, SystemLog
)
from backend.app.intelligence.geoip import get_ip_intel, is_private_or_special
from backend.app.defense.firewall import active_defense_manager
from backend.app.api.websockets import ws_manager

logger = logging.getLogger("IP_Analyzer")

PROCESSED_DIR = DATA_DIR / "processed"
SCAN_TELEMETRY_CSV = PROCESSED_DIR / "scan_telemetry_dataset.csv"
MANIFEST_PATH = DATA_DIR / "dataset_manifest.json"

# Security knowledge map describing attack surface and lateral risk per open TCP port
PORT_EXPOSURE_GUIDE: Dict[int, Dict[str, Any]] = {
    21: {
        "service": "FTP",
        "risk_level": "HIGH",
        "penalty": 14,
        "dataset_match": ["BruteForce (FTP-Patator)"],
        "open_door_to_attack": "Exposes plaintext file transfer channel; attackers can exfiltrate configs or plant web backdoors.",
        "risk_of_getting_attacked": "Prime target for FTP-Patator credential brute-force and anonymous login enumeration.",
        "remediation": "Disable plain FTP; migrate to SFTP (SSH key-auth) and restrict source IPs."
    },
    22: {
        "service": "SSH",
        "risk_level": "MEDIUM",
        "penalty": 9,
        "dataset_match": ["BruteForce (SSH-Patator)", "PortScan"],
        "open_door_to_attack": "Enables remote interactive shell, port forwarding, and internal subnet pivoting if credentials leak.",
        "risk_of_getting_attacked": "Continuously targeted by SSH-Patator dictionary attacks and automated botnet scanners.",
        "remediation": "Disable password auth, enforce SSH keys, change default port or bind to VPN/allowlist."
    },
    23: {
        "service": "Telnet",
        "risk_level": "CRITICAL",
        "penalty": 24,
        "dataset_match": ["BruteForce", "Botnet"],
        "open_door_to_attack": "Cleartext remote shell leaks every keystroke and gives instant lateral command access.",
        "risk_of_getting_attacked": "Heavily targeted by Mirai-style IoT botnets and credential sniffers.",
        "remediation": "Close port 23 immediately and replace Telnet with encrypted SSH."
    },
    25: {
        "service": "SMTP",
        "risk_level": "MEDIUM",
        "penalty": 8,
        "dataset_match": ["DoS", "BruteForce"],
        "open_door_to_attack": "Can serve as open mail relay for phishing/spam campaigns from your host IP.",
        "risk_of_getting_attacked": "Attracts AUTH brute-force and SMTP flood abuse.",
        "remediation": "Restrict relay permissions, enforce TLS, and require SASL authentication."
    },
    53: {
        "service": "DNS",
        "risk_level": "MEDIUM",
        "penalty": 7,
        "dataset_match": ["DoS", "Botnet"],
        "open_door_to_attack": "Open resolvers can be abused for DNS reflection/amplification or covert DNS tunneling.",
        "risk_of_getting_attacked": "Susceptible to NXDOMAIN DoS floods and cache poisoning probes.",
        "remediation": "Disable recursion on public interfaces and restrict zone transfers."
    },
    80: {
        "service": "HTTP Web Server",
        "risk_level": "MEDIUM",
        "penalty": 8,
        "dataset_match": ["DoS (DoS Hulk / Slowloris)", "Web Attack"],
        "open_door_to_attack": "Unencrypted web apps leak session cookies/tokens and allow SSRF or file-upload pivots.",
        "risk_of_getting_attacked": "Exposed to OWASP SQLi, XSS, directory traversal, and HTTP flood attacks.",
        "remediation": "Enforce HTTPS redirect, parameterize queries, and place behind WAF/rate limiter."
    },
    135: {
        "service": "Microsoft RPC",
        "risk_level": "HIGH",
        "penalty": 14,
        "dataset_match": ["PortScan", "Botnet"],
        "open_door_to_attack": "Exposes Windows DCOM/WMI management endpoints usable for lateral remote code execution.",
        "risk_of_getting_attacked": "Routinely scanned by Windows worms and internal privilege escalation tools.",
        "remediation": "Block TCP/135 at host and perimeter firewall; permit only within trusted domain subnets."
    },
    139: {
        "service": "NetBIOS Session",
        "risk_level": "HIGH",
        "penalty": 14,
        "dataset_match": ["PortScan"],
        "open_door_to_attack": "Allows legacy Windows file/printer share enumeration and NetBIOS spoofing pivots.",
        "risk_of_getting_attacked": "Targeted by SMB relay attacks and share brute-forcing.",
        "remediation": "Disable NetBIOS over TCP/IP unless strictly required on isolated LANs."
    },
    443: {
        "service": "HTTPS TLS Web",
        "risk_level": "LOW",
        "penalty": 4,
        "dataset_match": ["DoS", "BENIGN (Normal Web)"],
        "open_door_to_attack": "Encrypted transport; risk shifts to application endpoints (API auth bypass or upload flaws).",
        "risk_of_getting_attacked": "Subject to web application layer exploits (SQLi/XSS) and L7 DDoS floods.",
        "remediation": "Keep TLS 1.2+/1.3 enabled and monitor HTTP telemetry through Web App IDS."
    },
    445: {
        "service": "SMB / Microsoft-DS",
        "risk_level": "CRITICAL",
        "penalty": 22,
        "dataset_match": ["PortScan", "Botnet"],
        "open_door_to_attack": "Direct gateway for lateral ransomware propagation, PsExec pivots, and credential harvesting.",
        "risk_of_getting_attacked": "Top global target for SMB exploits (EternalBlue) and NTLM brute-forcing.",
        "remediation": "Block TCP/445 from external networks, enforce SMB signing, and patch Windows updates."
    },
    1433: {
        "service": "MSSQL Database",
        "risk_level": "CRITICAL",
        "penalty": 20,
        "dataset_match": ["BruteForce", "SQL Injection"],
        "open_door_to_attack": "Direct database port exposure risks xp_cmdshell command execution and full data theft.",
        "risk_of_getting_attacked": "Automated sa-account password spraying and ransomware DB lockers.",
        "remediation": "Bind database strictly to 127.0.0.1/private subnet; never expose DB ports directly."
    },
    3306: {
        "service": "MySQL Database",
        "risk_level": "CRITICAL",
        "penalty": 20,
        "dataset_match": ["BruteForce", "PortScan"],
        "open_door_to_attack": "Compromise exposes full database records and UDF privilege escalation paths.",
        "risk_of_getting_attacked": "Automated credential brute-force and version CVE probing.",
        "remediation": "Bind MySQL to localhost (127.0.0.1) or SSH tunnel/VPC private IP only."
    },
    3389: {
        "service": "RDP Remote Desktop",
        "risk_level": "CRITICAL",
        "penalty": 22,
        "dataset_match": ["BruteForce", "Botnet"],
        "open_door_to_attack": "Interactive GUI desktop gives attackers immediate full host control and LAN lateral pivot.",
        "risk_of_getting_attacked": "Top vector for ransomware deployment and password spraying attacks.",
        "remediation": "Disable external RDP; place behind VPN + MFA + Network Level Authentication (NLA)."
    },
    5432: {
        "service": "PostgreSQL Database",
        "risk_level": "HIGH",
        "penalty": 16,
        "dataset_match": ["BruteForce", "PortScan"],
        "open_door_to_attack": "Direct DB access permits sensitive table extraction and COPY TO PROGRAM OS abuse.",
        "risk_of_getting_attacked": "Credential stuffing against default 'postgres' role.",
        "remediation": "Restrict pg_hba.conf to localhost/app tier CIDR and disable public listening."
    },
    5900: {
        "service": "VNC Remote Desktop",
        "risk_level": "CRITICAL",
        "penalty": 22,
        "dataset_match": ["BruteForce"],
        "open_door_to_attack": "Often uses weak 8-char authentication granting immediate interactive desktop control.",
        "risk_of_getting_attacked": "Scanned internet-wide by automated VNC brute-forcers.",
        "remediation": "Tunnel VNC over SSH or close port 5900 on untrusted interfaces."
    },
    8000: {
        "service": "CyberShield / App HTTP Server",
        "risk_level": "LOW",
        "penalty": 5,
        "dataset_match": ["BENIGN (Normal Web)", "Web Attack"],
        "open_door_to_attack": "Exposes API/web routes; risky if debug endpoints or unauthenticated admin actions exist.",
        "risk_of_getting_attacked": "Receives HTTP fuzzing, SQLi/XSS probes, and login brute-force attempts.",
        "remediation": "Ensure production auth checks, input validation, and CyberShield Web IDS remain enabled."
    },
    8080: {
        "service": "HTTP-Proxy / Alt Web",
        "risk_level": "MEDIUM",
        "penalty": 10,
        "dataset_match": ["DoS", "Web Attack"],
        "open_door_to_attack": "Alt web/proxy servers can act as open HTTP relays or leak admin consoles.",
        "risk_of_getting_attacked": "Heavily probed for Apache Tomcat / Jenkins / proxy misconfigurations.",
        "remediation": "Require authentication, restrict bind interface, or place behind TLS reverse proxy."
    },
    8443: {
        "service": "HTTPS-Alt",
        "risk_level": "LOW",
        "penalty": 4,
        "dataset_match": ["BENIGN (Normal Web)"],
        "open_door_to_attack": "Secondary TLS service port; requires strong API auth and CORS policy.",
        "risk_of_getting_attacked": "Targeted by automated TLS web scanners and API credential stuffing.",
        "remediation": "Enforce valid certificates and rate limiting on auth endpoints."
    },
}


class DatasetProfileManager:
    """Loads & reloads cybersecurity dataset class baselines and scan telemetry observations."""

    def __init__(self):
        self._lock = threading.Lock()
        self.profile: Optional[Dict[str, Any]] = None
        self.last_reload_info: Dict[str, Any] = {}

    def _compute_profile(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

        # Prefer augmented full balanced dataset if present, fallback to authentic_clean
        aug_path = PROCESSED_DIR / "cicids2017_augmented_train.csv"
        auth_path = PROCESSED_DIR / "cicids2017_authentic_clean.csv"
        dataset_path = aug_path if aug_path.exists() else (auth_path if auth_path.exists() else None)

        class_baselines: Dict[str, Dict[str, Any]] = {}
        class_counts: Dict[str, int] = {}
        top_attack_ports: Dict[int, List[str]] = {}
        total_rows = 0

        if dataset_path and dataset_path.exists():
            try:
                df = pd.read_csv(dataset_path)
                total_rows = len(df)
                if "label" in df.columns:
                    class_counts = {str(k): int(v) for k, v in df["label"].value_counts().items()}
                    for label, grp in df.groupby("label"):
                        label_str = str(label)
                        class_baselines[label_str] = {
                            "count": int(len(grp)),
                            "avg_pkts_per_sec": round(float(grp["flow_pkts_per_sec"].median()), 2) if "flow_pkts_per_sec" in grp else 0.0,
                            "avg_bytes_per_sec": round(float(grp["flow_bytes_per_sec"].median()), 2) if "flow_bytes_per_sec" in grp else 0.0,
                            "avg_duration_us": round(float(grp["flow_duration"].median()), 1) if "flow_duration" in grp else 0.0,
                            "median_syn_flags": round(float(grp["syn_flag_cnt"].median()), 2) if "syn_flag_cnt" in grp else 0.0,
                            "median_pkt_size": round(float(grp["avg_pkt_size"].median()), 1) if "avg_pkt_size" in grp else 0.0,
                        }
                        if label_str != "BENIGN" and "destination_port" in grp.columns:
                            top_ports = grp["destination_port"].dropna().astype(int).value_counts().head(5).index.tolist()
                            for p in top_ports:
                                top_attack_ports.setdefault(int(p), [])
                                if label_str not in top_attack_ports[int(p)]:
                                    top_attack_ports[int(p)].append(label_str)
            except Exception as e:
                logger.warning(f"Failed computing dataset profile from {dataset_path}: {e}")

        # Count scan telemetry records appended after scans
        scan_records_count = 0
        if SCAN_TELEMETRY_CSV.exists():
            try:
                sdf = pd.read_csv(SCAN_TELEMETRY_CSV)
                scan_records_count = len(sdf)
            except Exception:
                scan_records_count = 0

        # Read model metrics if present
        metrics_data = {}
        metrics_path = Path(settings.METRICS_PATH)
        if metrics_path.exists():
            try:
                with open(metrics_path, "r", encoding="utf-8") as mf:
                    metrics_data = json.load(mf)
            except Exception:
                metrics_data = {}

        reload_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "dataset_file": str(dataset_path.name) if dataset_path else "None",
            "cicids_records_count": total_rows,
            "scan_telemetry_records_count": scan_records_count,
            "total_combined_records": total_rows + scan_records_count,
            "class_distribution": class_counts,
            "class_baselines": class_baselines,
            "top_attack_ports": top_attack_ports,
            "model_accuracy": metrics_data.get("accuracy"),
            "model_macro_f1": metrics_data.get("macro_f1"),
            "reloaded_at": datetime.utcnow().isoformat() + "Z",
            "reload_duration_ms": reload_ms,
        }

    def get_profile(self) -> Dict[str, Any]:
        with self._lock:
            if self.profile is None:
                self.profile = self._compute_profile()
            return self.profile

    def reload_after_scan(
        self,
        scan_summary: Optional[Dict[str, Any]] = None,
        safety_report: Optional[Dict[str, Any]] = None,
        broadcast: bool = True
    ) -> Dict[str, Any]:
        """Append scan observation features to scan telemetry dataset, reload dataset baselines, and notify UI."""
        PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
        now_iso = datetime.utcnow().isoformat() + "Z"

        if scan_summary:
            target_ip = scan_summary.get("resolved_ip") or scan_summary.get("target") or "unknown"
            open_ports = scan_summary.get("open_ports", [])
            scan_id = scan_summary.get("scan_id")
            safety_score = safety_report.get("safety_score", 100) if safety_report else 100
            safety_grade = safety_report.get("safety_grade", "SAFE") if safety_report else "SAFE"

            rows_to_append = []
            if open_ports:
                for op in open_ports:
                    rows_to_append.append({
                        "recorded_at": now_iso,
                        "scan_id": scan_id,
                        "target_ip": target_ip,
                        "destination_port": int(op.get("port", 0)),
                        "protocol": op.get("protocol", "TCP"),
                        "state": op.get("state", "OPEN"),
                        "service_label": op.get("identified_service") or op.get("conventional_service") or "Unknown",
                        "latency_ms": float(op.get("latency_ms", 0.0) or 0.0),
                        "safety_score": safety_score,
                        "safety_grade": safety_grade,
                        "label": "EXPOSED_SERVICE" if safety_score < 70 else "BENIGN"
                    })
            else:
                rows_to_append.append({
                    "recorded_at": now_iso,
                    "scan_id": scan_id,
                    "target_ip": target_ip,
                    "destination_port": 0,
                    "protocol": "TCP",
                    "state": "NO_OPEN_PORTS",
                    "service_label": "Hardened / Closed",
                    "latency_ms": 0.0,
                    "safety_score": safety_score,
                    "safety_grade": safety_grade,
                    "label": "BENIGN"
                })

            try:
                new_df = pd.DataFrame(rows_to_append)
                if SCAN_TELEMETRY_CSV.exists():
                    existing_df = pd.read_csv(SCAN_TELEMETRY_CSV)
                    combined_df = pd.concat([existing_df, new_df], ignore_index=True).tail(5000)
                else:
                    combined_df = new_df
                combined_df.to_csv(SCAN_TELEMETRY_CSV, index=False)
            except Exception as e:
                logger.warning(f"Failed appending scan telemetry CSV: {e}")

        # Recompute fresh dataset profile in memory
        with self._lock:
            self.profile = self._compute_profile()
            profile_snapshot = dict(self.profile)

        # Update manifest metadata cleanly
        try:
            manifest = {}
            if MANIFEST_PATH.exists():
                with open(MANIFEST_PATH, "r", encoding="utf-8") as mf:
                    manifest = json.load(mf)
            manifest["last_dataset_reload_at"] = now_iso
            manifest["last_scan_id"] = scan_summary.get("scan_id") if scan_summary else manifest.get("last_scan_id")
            manifest["scan_telemetry_records_count"] = profile_snapshot.get("scan_telemetry_records_count", 0)
            manifest["cicids_baseline_records_count"] = profile_snapshot.get("cicids_records_count", 0)
            with open(MANIFEST_PATH, "w", encoding="utf-8") as mf:
                json.dump(manifest, mf, indent=2)
        except Exception as e:
            logger.debug(f"Manifest metadata refresh warning: {e}")

        reload_info = {
            "status": "RELOADED",
            "reloaded_at": profile_snapshot["reloaded_at"],
            "reload_duration_ms": profile_snapshot["reload_duration_ms"],
            "dataset_file": profile_snapshot["dataset_file"],
            "cicids_records_count": profile_snapshot["cicids_records_count"],
            "scan_telemetry_records_count": profile_snapshot["scan_telemetry_records_count"],
            "total_combined_records": profile_snapshot["total_combined_records"],
            "class_distribution": profile_snapshot["class_distribution"],
            "last_scan_id": scan_summary.get("scan_id") if scan_summary else None,
            "target_ip": scan_summary.get("resolved_ip") if scan_summary else None,
        }
        self.last_reload_info = reload_info

        # Record audit log
        try:
            with SessionLocal() as db:
                db.add(SystemLog(
                    source="DATASET_MANAGER",
                    level="INFO",
                    message=(
                        f"Dataset reloaded ({profile_snapshot['total_combined_records']} records: "
                        f"{profile_snapshot['cicids_records_count']} CIC-IDS2017 + "
                        f"{profile_snapshot['scan_telemetry_records_count']} scan observations) in {profile_snapshot['reload_duration_ms']}ms."
                    )
                ))
                db.commit()
        except Exception:
            pass

        if broadcast:
            ws_manager.dispatch_from_thread("DATASET_RELOADED", reload_info)

        return reload_info


dataset_profile_manager = DatasetProfileManager()


def _classify_port_exposure(port_item: Dict[str, Any], dataset_ports: Dict[int, List[str]]) -> Dict[str, Any]:
    """Generate structured attack-surface explanation for an open port."""
    port_num = int(port_item.get("port", 0))
    guide = PORT_EXPOSURE_GUIDE.get(port_num)
    banner_or_svc = port_item.get("identified_service") or port_item.get("conventional_service") or f"TCP/{port_num}"
    dataset_classes = list(dataset_ports.get(port_num, []))

    if guide:
        merged_classes = list(dict.fromkeys(guide["dataset_match"] + dataset_classes))
        return {
            "port": port_num,
            "service": banner_or_svc,
            "risk_level": guide["risk_level"],
            "score_penalty": guide["penalty"],
            "dataset_attack_associations": merged_classes,
            "open_door_to_attack": guide["open_door_to_attack"],
            "risk_of_getting_attacked": guide["risk_of_getting_attacked"],
            "remediation": guide["remediation"],
        }

    # Dynamic evaluation for unassigned / custom high or low TCP ports
    is_privileged = port_num < 1024
    penalty = 11 if is_privileged else 7
    return {
        "port": port_num,
        "service": banner_or_svc,
        "risk_level": "MEDIUM" if is_privileged else "LOW",
        "score_penalty": penalty,
        "dataset_attack_associations": dataset_classes or ["PortScan"],
        "open_door_to_attack": (
            f"Listening custom service on TCP/{port_num} expands internal attack surface and may allow "
            "unmonitored tunneling or service exploitation if compromised."
        ),
        "risk_of_getting_attacked": (
            f"TCP/{port_num} will be flagged during horizontal reconnaissance sweeps (PortScan); "
            "exposed banners can leak software versions for targeted exploits."
        ),
        "remediation": f"Confirm service on port {port_num} is strictly required and restrict ingress via host firewall."
    }


def analyze_ip_with_dataset_ai(
    ip_str: str,
    open_ports_override: Optional[List[Dict[str, Any]]] = None,
    ai_engine=None
) -> Dict[str, Any]:
    """
    Produce comprehensive Dataset-backed AI IP explanation, Safety Score (0-100),
    and Open Door to Attack / Getting Attacked risk breakdown for any IP address.
    """
    clean_ip = (ip_str or "").strip()
    t_start = time.perf_counter()

    # Ensure dataset baselines are fresh
    dataset_profile = dataset_profile_manager.get_profile()
    dataset_ports = dataset_profile.get("top_attack_ports", {})
    class_baselines = dataset_profile.get("class_baselines", {})

    # 1. GeoIP / Infrastructure classification & blocklist state
    geo = get_ip_intel(clean_ip)
    is_private = is_private_or_special(clean_ip)
    is_loopback = clean_ip in ("127.0.0.1", "::1", "localhost")
    is_blocked_firewall = active_defense_manager.is_blocked(clean_ip)

    # 2. Query SQLite for genuine historical + live events tied to this IP
    db = SessionLocal()
    try:
        net_flows = (
            db.query(NetworkEvent)
            .filter(or_(NetworkEvent.src_ip == clean_ip, NetworkEvent.dst_ip == clean_ip))
            .order_by(desc(NetworkEvent.timestamp))
            .limit(150)
            .all()
        )
        web_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.src_ip == clean_ip)
            .order_by(desc(SecurityEvent.timestamp))
            .limit(100)
            .all()
        )
        alerts = (
            db.query(ThreatAlert)
            .filter(or_(ThreatAlert.src_ip == clean_ip, ThreatAlert.dst_ip == clean_ip))
            .order_by(desc(ThreatAlert.timestamp))
            .limit(50)
            .all()
        )

        # Latest port scan results if override not supplied
        open_ports: List[Dict[str, Any]] = []
        last_scan_info = None
        if open_ports_override is not None:
            open_ports = open_ports_override
        else:
            recent_scans = db.query(ScanHistory).order_by(desc(ScanHistory.timestamp)).limit(25).all()
            for s in recent_scans:
                summary = s.summary_json or {}
                if summary.get("target") == clean_ip or summary.get("resolved_ip") == clean_ip or clean_ip in (s.target or ""):
                    open_ports = summary.get("open", [])
                    last_scan_info = {
                        "scan_id": s.id,
                        "scanned_at": s.timestamp.isoformat() + "Z",
                        "open_ports_count": s.open_ports_count
                    }
                    break
    finally:
        db.close()

    # 3. Summarize real network flow telemetry on this IP
    outbound_flows = [f for f in net_flows if f.src_ip == clean_ip]
    inbound_flows = [f for f in net_flows if f.dst_ip == clean_ip]
    malicious_flows = [f for f in net_flows if f.is_malicious]

    avg_pps = round(sum(f.packets_per_sec or 0.0 for f in net_flows) / len(net_flows), 2) if net_flows else 0.0
    max_pps = round(max((f.packets_per_sec or 0.0 for f in net_flows), default=0.0), 2)
    avg_bps = round(sum(f.bytes_per_sec or 0.0 for f in net_flows) / len(net_flows), 2) if net_flows else 0.0

    pred_counts: Dict[str, int] = {}
    for f in net_flows:
        lbl = f.prediction or "BENIGN"
        pred_counts[lbl] = pred_counts.get(lbl, 0) + 1

    suspicious_web = [w for w in web_events if w.is_suspicious]
    active_alerts = [a for a in alerts if a.status not in ("RESOLVED", "RESOLVED_BY_AI", "FALSE_POSITIVE")]

    # 4. Run real AI Classifier correlation against dataset signatures if flow telemetry exists
    ai_live_verdict = None
    if ai_engine is None:
        try:
            from backend.app.main import app_state
            ai_engine = app_state.ai_engine
        except Exception:
            ai_engine = None

    if net_flows and ai_engine and ai_engine.is_loaded:
        latest = net_flows[0]
        probe_flow = {
            "destination_port": latest.dst_port or (open_ports[0]["port"] if open_ports else 80),
            "flow_duration": max(float(latest.flow_duration or 100000.0), 1.0),
            "total_fwd_packets": max(int(latest.total_packets or 6), 1),
            "total_bwd_packets": max(int((latest.total_packets or 6) // 2), 1),
            "total_fwd_len": max(float(latest.total_bytes or 400.0) * 0.6, 40.0),
            "total_bwd_len": max(float(latest.total_bytes or 400.0) * 0.4, 40.0),
            "flow_bytes_per_sec": float(latest.bytes_per_sec or avg_bps),
            "flow_pkts_per_sec": float(latest.packets_per_sec or avg_pps),
            "avg_pkt_size": round(float(latest.total_bytes or 300) / max(int(latest.total_packets or 1), 1), 1),
        }
        ai_live_verdict = ai_engine.predict_flow(probe_flow)

    # Compare observed IP rate against CIC-IDS2017 dataset class centroids
    dataset_comparisons = []
    benign_base = class_baselines.get("BENIGN", {})
    benign_pps = benign_base.get("avg_pkts_per_sec", 45.0) or 45.0
    for cls_name in ["BENIGN", "PortScan", "DoS", "BruteForce", "Botnet"]:
        c_info = class_baselines.get(cls_name)
        if not c_info:
            continue
        dataset_comparisons.append({
            "dataset_class": cls_name,
            "sample_count": c_info["count"],
            "median_pkts_per_sec": c_info["avg_pkts_per_sec"],
            "median_bytes_per_sec": c_info["avg_bytes_per_sec"],
            "median_syn_flags": c_info["median_syn_flags"],
            "similarity_note": (
                "Matches observed IP throughput range"
                if (net_flows and abs(avg_pps - c_info["avg_pkts_per_sec"]) <= max(50.0, c_info["avg_pkts_per_sec"] * 0.6))
                else "Reference dataset signature"
            )
        })

    # 5. Evaluate every open port & calculate transparent IP Safety Score (0-100)
    port_risks = [_classify_port_exposure(p, dataset_ports) for p in open_ports]

    safety_score = 100
    deductions: List[Dict[str, Any]] = []

    # Port surface deductions (capped at 48 pts so alerts/flows remain meaningful)
    total_port_penalty = min(48, sum(pr["score_penalty"] for pr in port_risks))
    if total_port_penalty > 0:
        safety_score -= total_port_penalty
        critical_or_high = [str(pr["port"]) for pr in port_risks if pr["risk_level"] in ("CRITICAL", "HIGH")]
        deductions.append({
            "factor": "Exposed Open Ports",
            "points_deducted": total_port_penalty,
            "reason": (
                f"{len(port_risks)} open TCP port(s) discovered"
                + (f" including high-exposure port(s): {', '.join(critical_or_high)}" if critical_or_high else "")
            )
        })

    # Malicious ML flows deduction
    if malicious_flows:
        ml_pen = min(28, len(malicious_flows) * 7)
        safety_score -= ml_pen
        deductions.append({
            "factor": "Malicious Network Flows (AI/ML)",
            "points_deducted": ml_pen,
            "reason": f"{len(malicious_flows)} flow(s) classified as malicious by CIC-IDS2017 Random Forest."
        })

    # Active Threat Alerts deduction
    if active_alerts:
        crit_cnt = sum(1 for a in active_alerts if a.severity == "CRITICAL")
        high_cnt = sum(1 for a in active_alerts if a.severity == "HIGH")
        alert_pen = min(30, crit_cnt * 12 + high_cnt * 8 + max(0, len(active_alerts) - crit_cnt - high_cnt) * 4)
        safety_score -= alert_pen
        deductions.append({
            "factor": "Active Security Alerts",
            "points_deducted": alert_pen,
            "reason": f"{len(active_alerts)} active alert(s) linked to {clean_ip} ({crit_cnt} Critical, {high_cnt} High)."
        })

    # Suspicious HTTP web attacks deduction
    if suspicious_web:
        web_pen = min(20, len(suspicious_web) * 6)
        safety_score -= web_pen
        deductions.append({
            "factor": "Suspicious Web App Payloads",
            "points_deducted": web_pen,
            "reason": f"{len(suspicious_web)} suspicious HTTP/authentication request(s) flagged by Web IDS."
        })

    # External internet exposure factor
    if not is_private and not is_loopback:
        ext_pen = 8
        safety_score -= ext_pen
        deductions.append({
            "factor": "Public Internet Attack Surface",
            "points_deducted": ext_pen,
            "reason": f"{clean_ip} is an external routable IP ({geo.get('country', 'External')}) reachable beyond private LAN boundaries."
        })

    safety_score = max(0, min(100, safety_score))
    risk_score = 100 - safety_score

    if safety_score >= 80:
        safety_grade = "SAFE"
    elif safety_score >= 55:
        safety_grade = "MODERATE RISK"
    elif safety_score >= 30:
        safety_grade = "HIGH RISK"
    else:
        safety_grade = "CRITICAL EXPOSURE"

    # 6. Build Clear "What is Happening", "Open Door to Attack", and "Risk of Getting Attacked" narratives
    activity_points: List[str] = []
    if is_loopback:
        activity_points.append(f"{clean_ip} is the local loopback host running CyberShield AI IDS & SOC web services.")
    elif is_private:
        activity_points.append(f"{clean_ip} is an internal RFC1918 LAN host ({geo.get('country', 'Private Network')}).")
    else:
        activity_points.append(
            f"{clean_ip} is an external internet IP resolved to {geo.get('city', 'Unknown')}, "
            f"{geo.get('country', 'External Host')} (ISP/Org: {geo.get('isp', 'Unknown')})."
        )

    if net_flows:
        activity_points.append(
            f"Telemetry recorded {len(net_flows)} network flow(s) ({len(outbound_flows)} outbound from this IP, "
            f"{len(inbound_flows)} inbound to this IP) at avg {avg_pps} pkt/s (CIC-IDS2017 BENIGN median baseline: {benign_pps} pkt/s). "
            f"Observed ML breakdown: {pred_counts}."
        )
    else:
        activity_points.append(
            f"No live packet flows involving {clean_ip} have been captured in the current session yet; "
            "analysis uses port scan evidence, alert history, and CIC-IDS2017 dataset attack-port profiles."
        )

    if web_events:
        activity_points.append(
            f"Web Application IDS inspected {len(web_events)} HTTP request(s) from this IP "
            f"({len(suspicious_web)} suspicious indicator(s))."
        )

    if open_ports:
        open_port_labels = ", ".join(f"{p['port']}/{p.get('protocol', 'TCP')}" for p in open_ports[:10])
        activity_points.append(
            f"Port scanner confirmed {len(open_ports)} OPEN port(s): {open_port_labels}."
        )
    else:
        activity_points.append("No open TCP ports are currently confirmed on this IP from scan records.")

    if active_alerts:
        cats = list(dict.fromkeys(a.threat_category for a in active_alerts))
        activity_points.append(
            f"ACTIVE THREAT WARNING: {len(active_alerts)} open alert(s) triggered on this IP for categories: {', '.join(cats)}."
        )

    # Dual Exposure Summaries ("Open Door to Attack" vs "Risk of Getting Attacked")
    high_risk_ports = [pr for pr in port_risks if pr["risk_level"] in ("CRITICAL", "HIGH")]
    if is_blocked_firewall or malicious_flows or suspicious_web:
        open_door_summary = (
            f"ACTIVE OFFENSIVE / PIVOT EXPOSURE: {clean_ip} has generated {len(malicious_flows)} malicious network flow(s) "
            f"and {len(suspicious_web)} suspicious web probe(s). "
            + (
                f"Additionally, {len(open_ports)} open port(s) allow potential lateral pivoting if host credentials are weak."
                if open_ports else
                "Restrict outbound sessions and verify host processes immediately."
            )
        )
    elif high_risk_ports:
        open_door_summary = (
            f"PIVOT / LATERAL DOORWAY OPEN: High-risk administrative or database ports "
            f"({', '.join(str(pr['port']) for pr in high_risk_ports)}) give attackers a direct foothold to move laterally or dump data if exploited."
        )
    elif open_ports:
        open_door_summary = (
            f"CONTROLLED SERVICE DOORWAY: {len(open_ports)} application port(s) open; enforce authentication & TLS so these cannot be pivoted for SSRF or privilege escalation."
        )
    else:
        open_door_summary = f"MINIMAL OUTBOUND/PIVOT DOORWAY: No exposed management ports or malicious outbound behavior detected on {clean_ip}."

    if open_ports:
        attack_surface_classes = sorted(list({cls for pr in port_risks for cls in pr["dataset_attack_associations"]}))
        risk_of_getting_attacked_summary = (
            f"INBOUND TARGET EXPOSURE ({len(open_ports)} OPEN PORT(S)): This IP is exposed to {', '.join(attack_surface_classes)} "
            f"patterns identified in the CIC-IDS2017 dataset. "
            + (
                f"High/Critical services on ports {', '.join(str(pr['port']) for pr in high_risk_ports)} face immediate automated brute-force or exploit risk."
                if high_risk_ports else
                "Exposed web/service ports still receive automated reconnaissance scans and web payload fuzzing."
            )
        )
    elif active_alerts:
        risk_of_getting_attacked_summary = (
            f"TARGETED BY RECENT ALERTS: Even with no open TCP ports discovered yet, {len(active_alerts)} alert(s) show active scanning or probing activity."
        )
    else:
        risk_of_getting_attacked_summary = (
            f"LOW INBOUND ATTACK SURFACE: Zero open ports confirmed on {clean_ip}; incoming unsolicited probes fail closed/filtered."
        )

    mitigation_steps = list(dict.fromkeys(
        ([pr["remediation"] for pr in port_risks])
        + (["Investigate active alerts and quarantine persistent offensive source IPs at Windows Firewall."] if active_alerts or malicious_flows else [])
        + (["Keep Network Monitor running and review CyberShield Test Reports after applying firewall changes."] if not port_risks and not active_alerts else [])
    ))

    analysis_latency_ms = round((time.perf_counter() - t_start) * 1000, 2)

    return {
        "ip": clean_ip,
        "analyzed_at": datetime.utcnow().isoformat() + "Z",
        "analysis_latency_ms": analysis_latency_ms,
        "safety_score": safety_score,
        "risk_score": risk_score,
        "safety_grade": safety_grade,
        "is_blocked_firewall": is_blocked_firewall,
        "network_scope": "LOOPBACK" if is_loopback else ("PRIVATE_LAN" if is_private else "PUBLIC_EXTERNAL"),
        "geo_intel": geo,
        "last_scan": last_scan_info,
        "what_is_happening": activity_points,
        "open_door_to_attack": open_door_summary,
        "risk_of_getting_attacked": risk_of_getting_attacked_summary,
        "score_deductions": deductions,
        "open_ports_count": len(open_ports),
        "port_risks": port_risks,
        "observed_telemetry": {
            "total_flows": len(net_flows),
            "outbound_flows": len(outbound_flows),
            "inbound_flows": len(inbound_flows),
            "malicious_flows": len(malicious_flows),
            "avg_packets_per_sec": avg_pps,
            "max_packets_per_sec": max_pps,
            "avg_bytes_per_sec": avg_bps,
            "prediction_breakdown": pred_counts,
            "web_events_count": len(web_events),
            "suspicious_web_events_count": len(suspicious_web),
            "active_alerts_count": len(active_alerts),
            "total_alerts_count": len(alerts),
        },
        "dataset_ai_correlation": {
            "dataset_file": dataset_profile["dataset_file"],
            "cicids_records_count": dataset_profile["cicids_records_count"],
            "scan_telemetry_records_count": dataset_profile["scan_telemetry_records_count"],
            "dataset_reloaded_at": dataset_profile["reloaded_at"],
            "ai_model_loaded": bool(ai_engine and ai_engine.is_loaded),
            "live_ml_assessment": ai_live_verdict,
            "dataset_class_comparisons": dataset_comparisons,
        },
        "mitigation_steps": mitigation_steps,
    }


def detect_system_ip_addresses() -> Dict[str, Any]:
    """Auto-detect the host machine's IP addresses, network adapters, subnet CIDR, and present security posture."""
    import ipaddress
    import platform
    import socket
    import psutil
    from backend.app.defense.firewall import detect_host_os

    host_os = detect_host_os()
    os_release = platform.release()
    hostname = socket.gethostname()

    # Non-sending UDP route probe determines which local LAN IP routes outbound traffic
    primary_lan_ip = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        candidate = sock.getsockname()[0]
        sock.close()
        if candidate and not candidate.startswith("127."):
            primary_lan_ip = candidate
    except Exception:
        primary_lan_ip = None

    stats_map = psutil.net_if_stats()
    adapters: List[Dict[str, Any]] = []
    ipv4_all: List[str] = []
    ipv6_all: List[str] = []
    recommended_subnet = "127.0.0.1/32"

    for if_name, addrs in psutil.net_if_addrs().items():
        ipv4 = None
        netmask = None
        ipv6 = None
        mac = None
        for a in addrs:
            if a.family == socket.AF_INET:
                ipv4 = a.address
                netmask = a.netmask
            elif a.family == socket.AF_INET6 and not ipv6:
                ipv6 = a.address.split("%")[0]
            elif getattr(psutil, "AF_LINK", None) == a.family:
                mac = a.address

        st = stats_map.get(if_name)
        is_up = bool(st.isup) if st else True
        cidr = None
        if ipv4 and netmask:
            try:
                cidr = str(ipaddress.ip_interface(f"{ipv4}/{netmask}").network)
            except Exception:
                cidr = None

        if ipv4 or ipv6:
            adapters.append({
                "name": if_name,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "netmask": netmask,
                "cidr": cidr,
                "mac": mac,
                "is_up": is_up,
                "is_primary": bool(ipv4 and primary_lan_ip and ipv4 == primary_lan_ip),
            })
        if ipv4 and ipv4 not in ipv4_all and not ipv4.startswith("169.254."):
            ipv4_all.append(ipv4)
            if not primary_lan_ip and not ipv4.startswith("127.") and is_up:
                primary_lan_ip = ipv4
        if ipv6 and ipv6 not in ipv6_all:
            ipv6_all.append(ipv6)

    if primary_lan_ip:
        for ad in adapters:
            if ad.get("ipv4") == primary_lan_ip and ad.get("cidr"):
                try:
                    net_obj = ipaddress.ip_network(ad["cidr"], strict=False)
                    # Cap suggested host-sweep CIDR at /24 or smaller so sweep stays fast & interactive
                    if net_obj.prefixlen < 24:
                        recommended_subnet = str(ipaddress.ip_network(f"{primary_lan_ip}/24", strict=False))
                    else:
                        recommended_subnet = ad["cidr"]
                except Exception:
                    recommended_subnet = f"{primary_lan_ip}/32"
                break
        if recommended_subnet == "127.0.0.1/32":
            recommended_subnet = str(ipaddress.ip_network(f"{primary_lan_ip}/24", strict=False))

    primary_ip = primary_lan_ip or "127.0.0.1"
    sys_ip_set = set(ipv4_all + ipv6_all + ["127.0.0.1", "localhost"])

    active_alerts = 0
    total_past_alerts = 0
    malicious_flows = 0
    latest_scan_verdict = None
    with SessionLocal() as db:
        alerts = db.query(ThreatAlert).filter(
            or_(ThreatAlert.src_ip.in_(sys_ip_set), ThreatAlert.dst_ip.in_(sys_ip_set))
        ).all()
        total_past_alerts = len(alerts)
        active_alerts = sum(1 for a in alerts if a.status not in ("RESOLVED", "RESOLVED_BY_AI", "FALSE_POSITIVE", "MITIGATION_VERIFIED"))
        malicious_flows = db.query(NetworkEvent).filter(
            NetworkEvent.is_malicious == True,
            or_(NetworkEvent.src_ip.in_(sys_ip_set), NetworkEvent.dst_ip.in_(sys_ip_set)),
        ).count()
        latest_scan = db.query(ScanHistory).order_by(desc(ScanHistory.timestamp)).first()
        if latest_scan and isinstance(latest_scan.summary_json, dict):
            latest_scan_verdict = latest_scan.summary_json.get("ip_verdict")

    verdict = "IN DANGER" if (active_alerts > 0 or latest_scan_verdict == "IN DANGER") else (
        "MODERATE RISK" if malicious_flows > 0 else "SAFE"
    )

    return {
        "detected_at": datetime.utcnow().isoformat() + "Z",
        "hostname": hostname,
        "os_platform": f"{host_os} ({os_release})" if os_release else host_os,
        "primary_lan_ip": primary_lan_ip,
        "primary_ip": primary_ip,
        "loopback_ip": "127.0.0.1",
        "ipv4_addresses": ipv4_all,
        "ipv6_addresses": ipv6_all[:8],
        "recommended_subnet": recommended_subnet,
        "adapters": adapters,
        "present_status": {
            "verdict": verdict,
            "active_alerts": active_alerts,
            "total_past_attacks_on_system": total_past_alerts + malicious_flows,
            "malicious_flows": malicious_flows,
            "summary": (
                f"System IP {primary_ip} currently has {active_alerts} active alert(s) and {total_past_alerts + malicious_flows} historical attack event(s) logged."
                if (active_alerts > 0 or total_past_alerts > 0 or malicious_flows > 0)
                else f"System IP {primary_ip} has 0 active alerts and 0 recorded malicious flows."
            ),
        },
    }


def collect_port_and_ip_attack_history(
    target_ip: str,
    scanned_ports: List[int],
    all_ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Query SQLite telemetry for past attacks tied specifically to the scanned IP(s) and port numbers."""
    clean_ip = (target_ip or "").strip()
    ip_set = {ip for ip in ([clean_ip] + list(all_ips or [])) if ip}
    port_set = {int(p) for p in (scanned_ports or []) if isinstance(p, (int, float)) or str(p).isdigit()}

    category_counts: Dict[str, int] = {}
    per_port: Dict[str, Dict[str, Any]] = {
        str(p): {
            "port": p,
            "total_attacks": 0,
            "threat_alerts": 0,
            "malicious_flows": 0,
            "resolved_count": 0,
            "categories": [],
            "last_seen": None,
        }
        for p in sorted(port_set)
    }
    recent_incidents: List[Dict[str, Any]] = []
    seen_alert_ids = set()

    total_on_ip = 0
    total_on_ports = 0
    resolved_count = 0
    prev_scans = 0

    with SessionLocal() as db:
        # 1. Historical ThreatAlerts matching IP OR matching scanned destination ports
        alert_q = db.query(ThreatAlert).order_by(desc(ThreatAlert.timestamp)).limit(400).all()
        for a in alert_q:
            match_ip = (a.src_ip in ip_set) or (a.dst_ip in ip_set)
            p_num = int(a.dst_port) if a.dst_port else None
            match_port = p_num is not None and p_num in port_set
            if not (match_ip or match_port):
                continue
            seen_alert_ids.add(a.id)
            if match_ip:
                total_on_ip += 1
            if match_port:
                total_on_ports += 1
            is_res = a.status in ("RESOLVED", "RESOLVED_BY_AI", "MITIGATION_VERIFIED")
            if is_res:
                resolved_count += 1

            cat = a.threat_category or "Security Alert"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            ts_iso = a.timestamp.isoformat() + "Z" if a.timestamp else None

            if match_port:
                pk = str(p_num)
                entry = per_port[pk]
                entry["total_attacks"] += 1
                entry["threat_alerts"] += 1
                if is_res:
                    entry["resolved_count"] += 1
                if cat not in entry["categories"]:
                    entry["categories"].append(cat)
                if ts_iso and (not entry["last_seen"] or ts_iso > entry["last_seen"]):
                    entry["last_seen"] = ts_iso

            if len(recent_incidents) < 12:
                recent_incidents.append({
                    "source": "THREAT_ALERT",
                    "port": p_num,
                    "src_ip": a.src_ip,
                    "dst_ip": a.dst_ip,
                    "category": cat,
                    "severity": a.severity or "HIGH",
                    "status": a.status,
                    "timestamp": ts_iso,
                    "summary": a.title,
                })

        # 2. Malicious NetworkEvents matching IP or scanned ports
        net_q = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.is_malicious == True)
            .order_by(desc(NetworkEvent.timestamp))
            .limit(400)
            .all()
        )
        for nf in net_q:
            match_ip = (nf.src_ip in ip_set) or (nf.dst_ip in ip_set)
            p_num = int(nf.dst_port) if nf.dst_port else None
            match_port = p_num is not None and p_num in port_set
            if not (match_ip or match_port):
                continue
            if match_ip:
                total_on_ip += 1
            if match_port:
                total_on_ports += 1
            cat = nf.prediction or "Malicious Flow"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            ts_iso = nf.timestamp.isoformat() + "Z" if nf.timestamp else None
            if match_port:
                pk = str(p_num)
                entry = per_port[pk]
                entry["total_attacks"] += 1
                entry["malicious_flows"] += 1
                if cat not in entry["categories"]:
                    entry["categories"].append(cat)
                if ts_iso and (not entry["last_seen"] or ts_iso > entry["last_seen"]):
                    entry["last_seen"] = ts_iso

        # 3. Suspicious Web SecurityEvents targeting IP or web ports (80/443/8000/8080)
        web_q = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.is_suspicious == True)
            .order_by(desc(SecurityEvent.timestamp))
            .limit(200)
            .all()
        )
        web_port_candidates = [p for p in (8000, 80, 443, 8080) if p in port_set]
        for we in web_q:
            match_ip = we.src_ip in ip_set
            if not match_ip and not web_port_candidates:
                continue
            if match_ip:
                total_on_ip += 1
            if web_port_candidates:
                total_on_ports += 1
                pk = str(web_port_candidates[0])
                entry = per_port[pk]
                entry["total_attacks"] += 1
                cat = we.threat_indicator or "Web Attack"
                if cat not in entry["categories"]:
                    entry["categories"].append(cat)
                ts_iso = we.timestamp.isoformat() + "Z" if we.timestamp else None
                if ts_iso and (not entry["last_seen"] or ts_iso > entry["last_seen"]):
                    entry["last_seen"] = ts_iso
            cat = we.threat_indicator or "Web Attack"
            category_counts[cat] = category_counts.get(cat, 0) + 1
            if len(recent_incidents) < 12:
                recent_incidents.append({
                    "source": "WEB_IDS",
                    "port": web_port_candidates[0] if web_port_candidates else 80,
                    "src_ip": we.src_ip,
                    "dst_ip": clean_ip,
                    "category": cat,
                    "severity": "HIGH",
                    "status": f"HTTP {we.status_code}",
                    "timestamp": we.timestamp.isoformat() + "Z" if we.timestamp else None,
                    "summary": f"{we.http_method} {we.endpoint}",
                })

        # 4. Previous scan count for this target
        scans = db.query(ScanHistory).order_by(desc(ScanHistory.timestamp)).limit(80).all()
        for sc in scans:
            sj = sc.summary_json or {}
            if sj.get("resolved_ip") in ip_set or sj.get("target") in ip_set or clean_ip in (sc.target or ""):
                prev_scans += 1

    breakdown = [
        {"category": k, "count": v}
        for k, v in sorted(category_counts.items(), key=lambda item: item[1], reverse=True)
    ]

    total_combined = total_on_ip + total_on_ports
    return {
        "target_ip": clean_ip,
        "total_past_attacks_on_ip": total_on_ip,
        "total_past_attacks_on_ports": total_on_ports,
        "total_combined_past_attacks": max(len(seen_alert_ids), total_on_ip, total_on_ports),
        "resolved_or_blocked_count": resolved_count,
        "previous_scans_count": prev_scans,
        "category_breakdown": breakdown,
        "per_port_past_attacks": per_port,
        "recent_incidents": recent_incidents[:10],
        "telemetry_note": (
            f"Recorded telemetry shows {total_on_ip} past attack event(s) on {clean_ip} and "
            f"{total_on_ports} historical event(s) targeting the scanned port numbers."
        ),
    }


def predict_future_port_and_ip_attacks(
    target_ip: str,
    open_ports: List[Dict[str, Any]],
    ip_safety: Dict[str, Any],
    past_history: Dict[str, Any],
) -> Dict[str, Any]:
    """Predict whether the scanned IP & open ports can get attacked in the future using ML + port surface + history."""
    dataset_profile = dataset_profile_manager.get_profile()
    dataset_ports = dataset_profile.get("top_attack_ports", {})
    open_port_nums = {int(p["port"]) for p in (open_ports or []) if p.get("port")}
    per_port_hist = past_history.get("per_port_past_attacks") or {}
    past_total = int(past_history.get("total_combined_past_attacks", 0))

    ml_probs = {"DoS": 0.28, "PortScan": 0.34, "BruteForce": 0.24, "Botnet": 0.14}
    try:
        from backend.app.main import app_state
        if app_state.ai_engine and app_state.ai_engine.is_loaded:
            top_p = sorted(open_port_nums)[0] if open_port_nums else 80
            sample = {
                "destination_port": top_p,
                "flow_duration": 180000.0,
                "total_fwd_packets": 18 if open_port_nums else 4,
                "total_bwd_packets": 10 if open_port_nums else 2,
                "total_fwd_len": 1600.0,
                "total_bwd_len": 900.0,
                "flow_bytes_per_sec": 12000.0,
                "flow_pkts_per_sec": 85.0,
                "avg_pkt_size": 92.0,
            }
            pred = app_state.ai_engine.predict_flow(sample)
            if pred and pred.get("class_probabilities"):
                for k, v in pred["class_probabilities"].items():
                    if k != "BENIGN":
                        ml_probs[k] = round(float(v), 4)
    except Exception:
        pass

    per_port_future: Dict[str, Dict[str, Any]] = {}
    for p_item in (open_ports or []):
        p_num = int(p_item["port"])
        info = _classify_port_exposure(p_item, dataset_ports)
        hist_hits = int((per_port_hist.get(str(p_num)) or {}).get("total_attacks", 0))
        base = 22
        if info["risk_level"] == "CRITICAL":
            base = 82
        elif info["risk_level"] == "HIGH":
            base = 68
        elif info["risk_level"] == "MEDIUM":
            base = 46
        prob = min(96, base + min(14, hist_hits * 4))
        risk_lbl = "CRITICAL" if prob >= 75 else ("HIGH" if prob >= 55 else ("MEDIUM" if prob >= 35 else "LOW"))
        per_port_future[str(p_num)] = {
            "port": p_num,
            "service": info["service"],
            "can_get_attacked": True,
            "probability_percent": prob,
            "risk_level": risk_lbl,
            "likely_attacks": info["dataset_attack_associations"],
            "preventive_action": info["remediation"],
        }

    # Build vector-level future attack predictions
    forecasts: List[Dict[str, Any]] = []

    admin_db_ports = sorted(open_port_nums.intersection({21, 22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017}))
    bf_prob = min(95, max(12, 18 + len(admin_db_ports) * 18 + int(ml_probs.get("BruteForce", 0.2) * 30) + min(16, past_total * 2)))
    forecasts.append({
        "attack_type": "Credential Brute-Force, SMB/RPC & Database Exploitation",
        "probability_percent": bf_prob,
        "risk_level": "CRITICAL" if bf_prob >= 75 else ("HIGH" if bf_prob >= 55 else ("MEDIUM" if bf_prob >= 35 else "LOW")),
        "target_ports": admin_db_ports,
        "expected_window": "Immediate Attack Surface" if admin_db_ports else "Low Baseline Noise",
        "trigger_signals": (
            [f"High-value service/DB/admin ports reachable: {admin_db_ports}"]
            if admin_db_ports else ["No exposed remote DB/SSH/SMB admin ports found on this target"]
        ),
        "preventive_action": "Block non-essential admin/DB ports via OS firewall and enforce MFA / VPN allowlists.",
    })

    recon_prob = min(94, max(15, 22 + len(open_port_nums) * 8 + int(ml_probs.get("PortScan", 0.3) * 32) + min(12, past_total)))
    forecasts.append({
        "attack_type": "Automated Port Reconnaissance & Service Banner Enumeration",
        "probability_percent": recon_prob,
        "risk_level": "CRITICAL" if recon_prob >= 75 else ("HIGH" if recon_prob >= 55 else ("MEDIUM" if recon_prob >= 35 else "LOW")),
        "target_ports": sorted(open_port_nums)[:10],
        "expected_window": "Continuous Background Sweeps" if open_port_nums else "Minimal Exposure",
        "trigger_signals": [f"{len(open_port_nums)} OPEN TCP port(s) advertise live network listeners on {target_ip}"],
        "preventive_action": "Minimize listening ports, suppress detailed banners, and enable CyberShield Network Monitor.",
    })

    web_ports = sorted(open_port_nums.intersection({80, 443, 3000, 5000, 8000, 8080, 8443}))
    web_prob = min(93, max(10, 16 + len(web_ports) * 16 + int(ml_probs.get("DoS", 0.25) * 30)))
    forecasts.append({
        "attack_type": "HTTP Flood / Web Application Injection Probes (SQLi & XSS)",
        "probability_percent": web_prob,
        "risk_level": "CRITICAL" if web_prob >= 75 else ("HIGH" if web_prob >= 55 else ("MEDIUM" if web_prob >= 35 else "LOW")),
        "target_ports": web_ports,
        "expected_window": "Active Web Probe Risk" if web_ports else "Not Exposed",
        "trigger_signals": (
            [f"Open HTTP/HTTPS application port(s) {web_ports} attract automated web fuzzers & DoS bursts"]
            if web_ports else ["No open HTTP web listener ports detected"]
        ),
        "preventive_action": "Enable Web App IDS rules, rate limiting, HSTS/CSP headers, and TLS.",
    })

    forecasts.sort(key=lambda x: x["probability_percent"], reverse=True)
    overall_pct = min(96, int(round(forecasts[0]["probability_percent"] * 0.6 + (100 - ip_safety.get("safety_score", 80)) * 0.4)))
    grade = "CRITICAL" if overall_pct >= 75 else ("HIGH" if overall_pct >= 55 else ("MODERATE" if overall_pct >= 35 else "LOW"))
    can_be_attacked = bool(len(open_port_nums) > 0 or past_total > 0 or overall_pct >= 35)

    if can_be_attacked and open_port_nums:
        answer_text = (
            f"YES — {grade} Future Risk ({overall_pct}%): {len(open_port_nums)} open port(s) "
            f"({', '.join(str(p) for p in sorted(open_port_nums)[:8])}) can attract {forecasts[0]['attack_type']}."
        )
    elif can_be_attacked:
        answer_text = (
            f"MODERATE CAUTION ({overall_pct}%): Past attack history ({past_total} events) indicates targeting even without open ports."
        )
    else:
        answer_text = f"LOW RISK ({overall_pct}%): Zero open TCP ports and clean telemetry; direct port exploitation unlikely while closed."

    return {
        "can_be_attacked": can_be_attacked,
        "future_answer_summary": answer_text,
        "overall_future_risk_percent": overall_pct,
        "future_risk_grade": grade,
        "predicted_primary_threat": forecasts[0]["attack_type"],
        "forecasts": forecasts,
        "per_port_future_risk": per_port_future,
        "ml_context": {
            "model": "CIC-IDS2017 Random Forest + Port Attack Surface Hybrid",
            "probabilities": ml_probs,
        },
    }
