"""Live Telemetry AI Assistant & Plain-English SOC Explainer.

Reads live packet capture metrics, recent flows, open/resolved threat alerts,
port scan findings, website security audits, AI resolution reports, and CIC-IDS2017
dataset baselines from memory/SQLite to answer user questions and explain real-time
activity accurately without fabricated numbers.
"""

import re
from datetime import datetime
from typing import Dict, Any, List, Optional
from sqlalchemy import desc, func

from backend.app.database.connection import SessionLocal
from backend.app.database.models import (
    NetworkEvent,
    ThreatAlert,
    SecurityEvent,
    ScanHistory,
    WebsiteScanReport,
    SecurityResolutionReport,
    ToolScanRecord,
)


def _port_service_label(port: Optional[int]) -> str:
    known = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP Web",
        135: "MS-RPC",
        137: "NetBIOS",
        139: "NetBIOS-SSN",
        443: "HTTPS / TLS",
        445: "SMB",
        853: "DNS-over-TLS",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        5353: "mDNS",
        5432: "PostgreSQL",
        5900: "VNC",
        8000: "CyberShield Web/API",
        8080: "HTTP-Alt",
        8443: "HTTPS-Alt",
    }
    if not port:
        return "Control/ICMP"
    return known.get(int(port), f"TCP/{port}")


def gather_live_telemetry_snapshot() -> Dict[str, Any]:
    """Collect a grounded snapshot of live capture state and latest SQLite records."""
    sniffer_metrics: Dict[str, Any] = {
        "is_running": False,
        "interface_display": "Default (Auto)",
        "total_packets": 0,
        "total_bytes": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "icmp_packets": 0,
        "active_flows": 0,
        "completed_flows": 0,
    }
    ai_loaded = True
    avg_ai_latency = 0.0

    try:
        from backend.app.main import app_state
        if app_state.sniffer:
            sniffer_metrics = app_state.sniffer.get_metrics()
        if app_state.ai_engine:
            ai_loaded = bool(app_state.ai_engine.is_loaded)
            avg_ai_latency = float(app_state.ai_engine.get_average_latency_ms() or 0.0)
    except Exception:
        pass

    from backend.app.defense.firewall import active_defense_manager, detect_host_os

    blocked_ips = active_defense_manager.list_blocked_ips()
    host_os = detect_host_os()

    with SessionLocal() as db:
        total_flows_db = db.query(func.count(NetworkEvent.id)).scalar() or 0
        malicious_flows_db = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.is_malicious == True).scalar() or 0
        recent_flows = (
            db.query(NetworkEvent)
            .order_by(desc(NetworkEvent.timestamp))
            .limit(12)
            .all()
        )

        total_alerts = db.query(func.count(ThreatAlert.id)).scalar() or 0
        active_statuses = ["OPEN", "DETECTED", "UNDER_INVESTIGATION", "MITIGATION_RECOMMENDED", "MITIGATION_ATTEMPTED"]
        active_alerts_count = db.query(func.count(ThreatAlert.id)).filter(ThreatAlert.status.in_(active_statuses)).scalar() or 0
        resolved_alerts_count = (
            db.query(func.count(ThreatAlert.id))
            .filter(ThreatAlert.status.in_(["RESOLVED", "RESOLVED_BY_AI", "MITIGATION_VERIFIED"]))
            .scalar()
            or 0
        )
        recent_alerts = (
            db.query(ThreatAlert)
            .order_by(desc(ThreatAlert.timestamp))
            .limit(6)
            .all()
        )

        recent_web_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.is_suspicious == True)
            .order_by(desc(SecurityEvent.timestamp))
            .limit(5)
            .all()
        )

        latest_port_scan = db.query(ScanHistory).order_by(desc(ScanHistory.timestamp)).first()
        latest_website_scan = db.query(WebsiteScanReport).order_by(desc(WebsiteScanReport.timestamp)).first()
        latest_resolution = db.query(SecurityResolutionReport).order_by(desc(SecurityResolutionReport.timestamp)).first()
        latest_tool_scan = db.query(ToolScanRecord).order_by(desc(ToolScanRecord.timestamp)).first()

    top_ports: Dict[str, int] = {}
    proto_counts: Dict[str, int] = {}
    flow_samples = []
    for f in recent_flows:
        p_label = _port_service_label(f.dst_port)
        top_ports[p_label] = top_ports.get(p_label, 0) + 1
        proto_counts[f.protocol or "TCP"] = proto_counts.get(f.protocol or "TCP", 0) + 1
        if len(flow_samples) < 4:
            flow_samples.append({
                "src": f.src_ip,
                "dst": f"{f.dst_ip}:{f.dst_port}",
                "service": p_label,
                "protocol": f.protocol,
                "prediction": f.prediction,
                "is_malicious": bool(f.is_malicious),
                "latency_ms": round(float(f.detection_latency_ms or 0.0), 2),
            })

    alert_samples = [
        {
            "id": a.id,
            "title": a.title,
            "category": a.threat_category,
            "severity": a.severity,
            "src_ip": a.src_ip,
            "dst": f"{a.dst_ip}:{a.dst_port or 0}",
            "status": a.status,
            "mitigation_status": a.mitigation_status,
            "detection_type": a.detection_type,
            "timestamp": a.timestamp.isoformat() + "Z" if a.timestamp else None,
        }
        for a in recent_alerts
    ]

    scan_summary = None
    if latest_port_scan:
        s_json = latest_port_scan.summary_json or {}
        past_a = s_json.get("past_attacks") or {}
        fut_f = s_json.get("future_forecast") or {}
        scan_summary = {
            "scan_id": latest_port_scan.id,
            "target": latest_port_scan.target,
            "open_ports_count": latest_port_scan.open_ports_count,
            "open_ports": [op.get("port") for op in (s_json.get("open") or [])[:12]],
            "safety_score": (s_json.get("ip_safety") or {}).get("safety_score"),
            "safety_grade": (s_json.get("ip_safety") or {}).get("safety_grade"),
            "past_attacks_count": past_a.get("total_combined_past_attacks", 0),
            "future_risk_percent": fut_f.get("overall_future_risk_percent"),
            "future_risk_grade": fut_f.get("future_risk_grade"),
            "predicted_primary_threat": fut_f.get("predicted_primary_threat"),
        }

    system_ip_info = None
    try:
        from backend.app.intelligence.ip_analyzer import detect_system_ip_addresses
        sys_info = detect_system_ip_addresses()
        system_ip_info = {
            "hostname": sys_info.get("hostname"),
            "primary_ip": sys_info.get("primary_ip"),
            "primary_lan_ip": sys_info.get("primary_lan_ip"),
            "loopback_ip": sys_info.get("loopback_ip"),
            "present_status": sys_info.get("present_status"),
        }
    except Exception:
        system_ip_info = None

    website_summary = None
    if latest_website_scan:
        up_json = latest_website_scan.upcoming_predictions_json or {}
        website_summary = {
            "scan_uid": latest_website_scan.scan_uid,
            "hostname": latest_website_scan.hostname,
            "primary_ip": latest_website_scan.primary_ip,
            "open_ports_count": latest_website_scan.open_ports_count,
            "verdict": latest_website_scan.verdict,
            "security_score": latest_website_scan.security_score,
            "ip_safety_score": latest_website_scan.ip_safety_score,
            "attacks_happened_count": latest_website_scan.attacks_happened_count,
            "upcoming_risk_score": latest_website_scan.upcoming_attack_risk_score,
            "top_upcoming_threat": up_json.get("predicted_primary_threat"),
        }

    res_summary = None
    if latest_resolution:
        res_summary = {
            "report_id": latest_resolution.report_id,
            "condition": latest_resolution.condition_type,
            "target_ip": latest_resolution.target_ip,
            "verdict": latest_resolution.ip_verdict,
            "status": latest_resolution.resolution_status,
            "action_taken": latest_resolution.ai_action_taken,
        }

    tool_summary = None
    if latest_tool_scan:
        tool_summary = {
            "scan_uid": latest_tool_scan.scan_uid,
            "tool": latest_tool_scan.tool_name,
            "verdict": latest_tool_scan.verdict,
            "findings": latest_tool_scan.findings_count,
            "summary": latest_tool_scan.summary_text,
        }

    return {
        "captured_at": datetime.utcnow().isoformat() + "Z",
        "host_os": host_os,
        "sniffer": sniffer_metrics,
        "ai_engine": {
            "is_loaded": ai_loaded,
            "avg_latency_ms": avg_ai_latency,
            "auto_resolve_enabled": active_defense_manager.ai_auto_resolve_enabled,
        },
        "defense": {
            "blocked_ips_count": len(blocked_ips),
            "blocked_ips": [b.get("ip") for b in blocked_ips[:5]],
        },
        "traffic_stats": {
            "total_flows": total_flows_db,
            "malicious_flows": malicious_flows_db,
            "recent_top_services": top_ports,
            "recent_protocols": proto_counts,
            "recent_flows": flow_samples,
        },
        "alerts": {
            "total": total_alerts,
            "active": active_alerts_count,
            "resolved": resolved_alerts_count,
            "recent": alert_samples,
            "recent_web_suspicious_count": len(recent_web_events),
        },
        "latest_port_scan": scan_summary,
        "system_ip": system_ip_info,
        "latest_website_scan": website_summary,
        "latest_resolution": res_summary,
        "latest_tool_scan": tool_summary,
    }


def _explain_single_alert(alert_id: int) -> Optional[Dict[str, Any]]:
    with SessionLocal() as db:
        alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if not alert:
        return None
    details = alert.details_json if isinstance(alert.details_json, dict) else {}
    mit = details.get("mitigation_evidence", {})
    return {
        "reply": (
            f"### Incident #{alert.id}: {alert.title}\n"
            f"- **Severity & Status:** `{alert.severity}` | Status: `{alert.status}` (`{alert.mitigation_status}`)\n"
            f"- **Engine:** `{alert.detection_type}` | Category: **{alert.threat_category}**\n"
            f"- **Traffic:** `{alert.src_ip}` -> `{alert.dst_ip}:{alert.dst_port or 0}` ({alert.protocol or 'TCP'})\n"
            f"- **Why it triggered:** {alert.description}\n"
            f"- **Defense Status:** {mit.get('verification_note') or 'Pending analyst/AI remediation.'}"
        ),
        "intent": "EXPLAIN_ALERT",
        "highlights": [
            f"Alert #{alert.id}: {alert.threat_category}",
            f"Source {alert.src_ip} ({alert.severity})",
            f"Status: {alert.status}",
        ],
        "suggested_actions": [
            {"label": "Open Threat Alerts", "tab": "threats"},
        ],
        "follow_up_questions": [
            "What is happening right now?",
            "How do I solve active alerts?",
            "Show latest website scan",
        ],
    }


def generate_chatbot_response(question: str, current_tab: Optional[str] = None) -> Dict[str, Any]:
    """Answer user questions about real-time SOC activity, threats, website scans, and platform usage."""
    q = (question or "").strip()
    ql = q.lower()

    # 1. Specific Alert ID inspection
    m_alert = re.search(r"(?:alert|incident)\s*#?\s*(\d+)|#(\d+)", ql)
    if m_alert:
        aid = int(m_alert.group(1) or m_alert.group(2))
        single = _explain_single_alert(aid)
        if single:
            return single
        return {
            "reply": f"I could not find **Alert #{aid}** in the database. Let's inspect the latest active incidents instead in **Threat Alerts**.",
            "intent": "ALERT_NOT_FOUND",
            "highlights": ["Alert ID not present"],
            "suggested_actions": [{"label": "View Threat Alerts", "tab": "threats"}],
            "follow_up_questions": ["What is happening right now?", "Explain latest threats"],
        }

    snap = gather_live_telemetry_snapshot()
    snf = snap["sniffer"]
    ts = snap["traffic_stats"]
    al = snap["alerts"]
    lps = snap["latest_port_scan"]
    lws = snap["latest_website_scan"]
    lres = snap["latest_resolution"]

    # 2. Website scan & upcoming attack prediction explanation
    if any(w in ql for w in ("website", "domain", "url", "ssl", "tls", "header", "upcoming", "forecast", "predict")):
        if lws:
            reply = (
                f"### Latest Website Security Scan: `{lws['hostname']}`\n"
                f"- **Resolved Server IP:** `{lws['primary_ip'] or 'Unresolved'}` | **Verdict:** **{lws['verdict']}**\n"
                f"- **Scores:** Web & Header Score `{lws['security_score']}/100` | IP Safety `{lws['ip_safety_score']}/100`\n"
                f"- **Exposed Ports:** `{lws['open_ports_count']}` open port(s) found.\n"
                f"- **Attacks Happened:** `{lws['attacks_happened_count']}` incident(s) recorded by CyberShield for this domain/IP.\n"
                f"- **AI Upcoming Attack Risk:** `{lws['upcoming_risk_score']}%` — most likely vector: **{lws['top_upcoming_threat'] or 'Web/Port Probes'}**.\n\n"
                f"You can scan **any** domain or URL directly inside **Website Scanner**."
            )
        else:
            reply = (
                "No website scan has been saved yet. Open **Website Scanner** in the left menu and enter any domain "
                "(for example `example.com`, `github.com`, or `http://127.0.0.1:8000`) to inspect its live IPs, open ports, "
                "TLS/headers, past attacks, and AI upcoming attack forecast."
            )
        return {
            "reply": reply,
            "intent": "WEBSITE_INTEL",
            "highlights": [
                f"Latest Site: {lws['hostname']} ({lws['verdict']})" if lws else "Ready to scan any website",
                f"Upcoming Risk: {lws['upcoming_risk_score']}%" if lws else "Forecasts 5 attack vectors",
            ],
            "suggested_actions": [{"label": "Open Website Scanner", "tab": "web-scanner"}],
            "follow_up_questions": [
                "What is happening right now?",
                "Why is my IP marked safe or in danger?",
                "What threats can CyberShield detect?",
            ],
        }

    # 3. Threats, attacks & AI auto-solving help (excluding capability catalog or explicit IP/port exposure queries)
    is_capability_q = any(h in ql for h in ("what threats", "kinds", "types of threat", "can cybershield", "how many"))
    is_ip_or_port_q = any(k in ql for k in ("my ip", "system ip", "host ip", "lan ip", "port", "127.0.0.1"))
    if (not is_capability_q) and (not is_ip_or_port_q) and any(w in ql for w in ("threat", "attack", "alert", "solve", "block", "quarantine", "ddos", "dos", "sql", "xss", "brute")):
        latest_lines = []
        for item in al["recent"][:3]:
            latest_lines.append(
                f"- **#{item['id']} {item['category']}** (`{item['severity']}`) from `{item['src_ip']}` -> `{item['dst']}` — **{item['status']}**"
            )
        latest_block = "\n".join(latest_lines) if latest_lines else "- No recent threat alerts recorded right now."
        reply = (
            f"### Live Threat & Auto-Defense Briefing\n"
            f"- **Active Unresolved Alerts:** `{al['active']}` | **Resolved / Verified:** `{al['resolved']}` | **Total Logged:** `{al['total']}`\n"
            f"- **AI Auto-Resolve (`{snap['host_os']}`):** **{'Enabled' if snap['ai_engine']['auto_resolve_enabled'] else 'Paused'}** "
            f"| **Currently Quarantined External IPs:** `{snap['defense']['blocked_ips_count']}`\n\n"
            f"**Most Recent Alerts:**\n{latest_block}\n\n"
            + (
                f"**Latest AI Resolution Report (`{lres['report_id']}`):** {lres['action_taken']}"
                if lres else "Click **Auto-Solve All Open** inside **Threat Alerts** to contain open incidents and generate a resolution report."
            )
        )
        return {
            "reply": reply,
            "intent": "THREATS_EXPLAIN",
            "highlights": [
                f"Active Alerts: {al['active']}",
                f"Resolved/Verified: {al['resolved']}",
                f"Quarantined IPs: {snap['defense']['blocked_ips_count']}",
            ],
            "suggested_actions": [
                {"label": "Open Threat Alerts", "tab": "threats"},
                {"label": "View AI Resolution Reports", "tab": "test-reports"},
            ],
            "follow_up_questions": [
                "What is happening right now?",
                "Why is my IP safe or in danger?",
                "How do I test attack detection safely?",
            ],
        }

    # 4. System IP detection, Port scanner, Past attacks & Future risk explanation
    if any(w in ql for w in ("port", "my ip", "system ip", "host ip", "lan ip", "127.0.0.1", "safe", "danger", "harden", "open door", "past attack", "future")):
        sys_ip = snap.get("system_ip") or {}
        sys_ps = sys_ip.get("present_status") or {}
        sys_header = (
            f"**Detected System IP:** `{sys_ip.get('primary_ip') or '127.0.0.1'}` (Host `{sys_ip.get('hostname') or 'local'}`, LAN `{sys_ip.get('primary_lan_ip') or 'N/A'}`) — "
            f"Present Status: **{sys_ps.get('verdict', 'SAFE')}** (`{sys_ps.get('total_past_attacks_on_system', 0)}` past attacks logged on system).\n\n"
            if sys_ip else ""
        )
        if lps:
            ports_str = ", ".join(str(p) for p in lps["open_ports"]) if lps["open_ports"] else "None"
            fut_txt = (
                f"`{lps['future_risk_percent']}%` (**{lps['future_risk_grade']}** — `{lps['predicted_primary_threat']}`)"
                if lps.get("future_risk_percent") is not None else "Run a fresh port scan to compute forecast"
            )
            reply = (
                f"### System IP, Port Exposure & Past/Future Status (`{lps['target']}`)\n"
                + sys_header
                + f"- **Present Status:** **{lps['safety_grade']}** (`{lps['safety_score']}/100`) | **Open Ports ({lps['open_ports_count']}):** `[{ports_str}]`\n"
                + f"- **Past Attacks on Ports / IP:** `{lps.get('past_attacks_count', 0)}` recorded incident(s).\n"
                + f"- **Future Attack Prediction:** {fut_txt}\n\n"
                + f"- Click **Apply AI Port Hardening** in **Port Scanner** to generate or apply `{snap['host_os']}` firewall rules."
            )
        else:
            reply = (
                "### System IP Detection & Port Exposure\n"
                + sys_header
                + "Open **Port Scanner** (`System & Tools -> Port Scanner`) to auto-scan your system IP, inspect **Past Attacks** on each open port, and see **Future Attack** probability."
            )
        return {
            "reply": reply,
            "intent": "PORT_IP_SAFETY",
            "highlights": [
                f"System IP: {sys_ip.get('primary_ip', '127.0.0.1')}",
                f"Last Target: {lps['target']} ({lps['safety_grade']})" if lps else "Scan System IP in Port Scanner",
            ],
            "suggested_actions": [{"label": "Open Port Scanner", "tab": "network-scanner"}],
            "follow_up_questions": [
                "Scan or explain my latest website check",
                "What is happening right now?",
                "How does real-time vs dataset work?",
            ],
        }

    # 5. Real-time vs Dataset / AI Architecture explanation
    if any(w in ql for w in ("dataset", "cic", "random forest", "isolation", "model", "real time", "real-time", "accurate")):
        reply = (
            f"### How CyberShield Analyzes Real-Time vs Dataset Activity\n"
            f"1. **Live Inputs (100% Real-Time):** `PacketSniffer` captures live packets on `{snf['interface_display']}`, `WebThreatDetector` inspects incoming HTTP payloads live, and `NetworkSecurityScanner` opens live TCP sockets to detect open ports & banners.\n"
            f"2. **Trained AI Model:** Every completed live flow is evaluated in **~{snap['ai_engine']['avg_latency_ms']} ms** by our Random Forest classifier + `RobustScaler` pre-trained on **CIC-IDS2017** (`PortScan`, `DoS`, `BruteForce`, `Botnet`, `BENIGN`), alongside deterministic sliding-window rules (`SYN flood`, `Stealth scan`, `DDoS`, `SQLi`, `XSS`).\n"
            f"3. **Dataset-AI Correlation:** Website & IP scans compare live throughput and open ports against CIC-IDS2017 threat baselines to predict likely attack vectors."
        )
        return {
            "reply": reply,
            "intent": "ARCHITECTURE_HOW_IT_WORKS",
            "highlights": [
                "Live Capture + HTTP IDS + Socket Scans",
                f"AI Avg Latency: {snap['ai_engine']['avg_latency_ms']} ms",
            ],
            "suggested_actions": [{"label": "View AI Model Stats", "tab": "ai-model"}],
            "follow_up_questions": [
                "What threats can CyberShield detect?",
                "What is happening right now?",
            ],
        }

    # 5b. Extended Security Tools (Sockets, Payload/FIM, Log Analyzer, ARP/DNS, Web Auth Shield)
    if any(w in ql for w in ("socket", "process", "fim", "integrity", "payload", "arp", "spoof", "log analyzer", "toolkit", "security tools", "auth shield", "credential", "password", "brute force", "login protection", "rate limit", "fail2ban")):
        lts = snap.get("latest_tool_scan")
        reply = (
            "### Security Scanning & Detection Tools Summary\n"
            "- **Live Connections & Processes:** Audits active TCP/UDP sockets, PIDs, GeoIP remote sessions, and backdoor ports.\n"
            "- **Payload & File Integrity (FIM):** Scans files/scripts for secret leaks & malware patterns and checks SHA-256 baseline integrity.\n"
            "- **Auth & Security Log Analyzer:** Hunts SSH Brute-Force, Password Spraying, Sudo escalations, SQLi, XSS, and scanner bots.\n"
            "- **ARP Spoof & DNS Audit:** Checks OS ARP tables for duplicate MAC MITM conflicts and verifies DNS resolver latency.\n"
            "- **Web Auth & Credential Shield:** Passively audits website HTTPS/HSTS, auth cookie flags, clickjacking & CSRF guards, evaluates password policy entropy, and generates Nginx/Fail2Ban defense blueprints.\n\n"
            + (
                f"**Most Recent Run (`{lts['scan_uid']}`):** `{lts['tool']}` -> **{lts['verdict']}** ({lts['summary']})"
                if lts else "No Security Toolkit scan has run yet — open **Security Tools** to launch one."
            )
        )
        return {
            "reply": reply,
            "intent": "SECURITY_TOOLKIT",
            "highlights": [lts["tool"] + ": " + lts["verdict"] if lts else "5 Live Tools Available"],
            "suggested_actions": [{"label": "Open Security Tools", "tab": "security-tools"}],
            "follow_up_questions": ["What is happening right now?", "Explain latest threats"],
        }

    # 6. Platform Help / Supported Threat Types / Page Guide
    if any(w in ql for w in ("what threats", "can cybershield", "how many", "help", "how to", "use", "guide", "kinds", "types", "what can", "feature", "capabilities", "test")):
        tab_hint = {
            "overview": "You are currently on **Dashboard** showing live packet throughput, overall safety posture, and recent threat timeline.",
            "threats": "You are on **Threat Alerts** where you can click **Solve with AI**, inspect evidence, or run **Auto-Solve All Open**.",
            "web-scanner": "You are on **Website Scanner** — enter any URL/domain to see resolved IPs, open ports, TLS/headers, past attacks, and upcoming AI attack predictions.",
            "security-tools": "You are on **Security Tools** — audit live host sockets, scan scripts/FIM hashes, analyze auth/HTTP logs, inspect ARP/DNS integrity, and run Web Auth & Credential Shield.",
            "attack-simulator": "You are on **Attack Demo Lab** — run safe 9-scenario tests (`SQLi`, `XSS`, `DDoS`, `BruteForce`, `PortScan`, etc.) to prove real detection.",
            "test-reports": "You are on **Test Reports** — switch between **AI Auto-Solve Resolution Reports** and **Attack Demo Test Reports**, with CSV & PDF exports.",
        }.get(current_tab or "", "Use the left menu to switch between Dashboard, Threat Alerts, Website Scanner, Security Tools, Attack Demo Lab, and Test Reports.")

        reply = (
            f"### CyberShield AI Interactive Help\n"
            f"{tab_hint}\n\n"
            f"**Detectable Threat Categories (10 Core Classes + Host/Web Audits):**\n"
            f"- **Network Threats:** `PortScan` *(SYN/NULL/XMAS/FIN)*, `DoS`, `DDoS`, `SYN Flood`, `Botnet` *C2 beaconing*, `SSH BruteForce`, and `Unknown Anomaly`.\n"
            f"- **Web App Threats:** `SQL Injection`, `Cross-Site Scripting (XSS)`, `Path Traversal`, `OS Command Injection`, `Credential BruteForce`, and HTTP Isolation Forest outliers.\n"
            f"- **Host & Website Audits:** Live suspicious process sockets, secret leaks/reverse shells, file tampering (FIM), ARP MAC spoofing, open ports, TLS expiry, missing headers, and Web Auth Credential Shield."
        )
        return {
            "reply": reply,
            "intent": "HELP_AND_CAPABILITIES",
            "highlights": ["10 Core Attack Classes", "5 Security Tools + Web Scanner", "Cross-Platform Auto-Solve"],
            "suggested_actions": [
                {"label": "Open Security Tools", "tab": "security-tools"},
                {"label": "Open Website Scanner", "tab": "web-scanner"},
                {"label": "Run Demo Attack Test", "tab": "attack-simulator"},
            ],
            "follow_up_questions": [
                "What is happening right now?",
                "Explain my latest website scan",
                "Explain latest threats",
            ],
        }

    # 7. Default Live Real-Time Activity Narrator
    top_svc_text = ", ".join(
        f"{svc} ({cnt})" for svc, cnt in sorted(ts["recent_top_services"].items(), key=lambda x: x[1], reverse=True)[:4]
    ) or "Waiting for next completed flow"

    flow_preview = ""
    if ts["recent_flows"]:
        rf = ts["recent_flows"][0]
        flow_preview = f"\n- **Latest Observed Flow:** `{rf['src']}` -> `{rf['dst']}` (**{rf['service']}**, classified `{rf['prediction']}` in `{rf['latency_ms']} ms`)."

    health_line = (
        "All monitored live traffic currently looks **NORMAL (BENIGN)** — routine web/HTTPS traffic is flowing cleanly without false alerts."
        if al["active"] == 0 and ts["malicious_flows"] == 0
        else f"Attention: `{al['active']}` active alert(s) require attention (`{ts['malicious_flows']}` malicious flow(s) logged)."
    )

    reply = (
        f"### Real-Time Activity Explanation (`{snap['captured_at'][11:19]} UTC`)\n"
        f"- **Packet Monitor:** **{'RUNNING' if snf['is_running'] else 'PAUSED'}** on `{snf['interface_display']}` "
        f"(`{snf['total_packets']:,}` live packets sniffed | `{snf['active_flows']}` active flows | `{snf['completed_flows']:,}` completed flows).\n"
        f"- **Dominant Live Services Right Now:** {top_svc_text}.{flow_preview}\n"
        f"- **Security Posture:** {health_line} "
        f"(AI Engine: **{'Online' if snap['ai_engine']['is_loaded'] else 'Standby'}**, avg latency `{snap['ai_engine']['avg_latency_ms']} ms`)."
    )
    if lws:
        reply += f"\n- **Latest Website Checked:** `{lws['hostname']}` (`{lws['primary_ip']}`) — **{lws['verdict']}** (`{lws['open_ports_count']}` open ports, `{lws['upcoming_risk_score']}%` upcoming attack risk)."

    return {
        "reply": reply,
        "intent": "LIVE_ACTIVITY_BRIEF",
        "highlights": [
            f"Sniffer: {'Live' if snf['is_running'] else 'Paused'} ({snf['total_packets']:,} pkts)",
            f"Active Alerts: {al['active']}",
            f"Malicious Flows: {ts['malicious_flows']}",
        ],
        "snapshot": snap,
        "suggested_actions": [
            {"label": "Open Live Traffic", "tab": "monitoring"},
            {"label": "Scan a Website", "tab": "web-scanner"},
        ],
        "follow_up_questions": [
            "Explain latest threats",
            "Why is my IP safe or in danger?",
            "Explain my latest website scan",
            "What threats can CyberShield detect?",
        ],
    }
