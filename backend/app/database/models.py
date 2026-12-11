"""SQLAlchemy ORM models for SQLite database."""

from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, JSON
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class NetworkEvent(Base):
    """Network flow events captured and analyzed."""
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, index=True, nullable=False)
    protocol = Column(String(10), index=True, nullable=False)
    
    # Traffic metrics
    flow_duration = Column(Float, default=0.0)
    total_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    bytes_per_sec = Column(Float, default=0.0)
    packets_per_sec = Column(Float, default=0.0)

    # ML Analysis
    prediction = Column(String(50), index=True, default="BENIGN")
    confidence = Column(Float, default=0.0)
    is_malicious = Column(Boolean, index=True, default=False)
    severity = Column(String(20), index=True, default="INFO")
    event_source = Column(String(30), index=True, default="LIVE_NETWORK")  # LIVE_NETWORK, SIMULATED_LAB, REPLAYED
    detection_latency_ms = Column(Float, default=0.0)
    
    # Raw feature dump / explainability
    features_json = Column(JSON, nullable=True)


class ThreatAlert(Base):
    """Security alerts triggered by ML model or deterministic rules."""
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    
    # Attacker / Target
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)

    # Classification
    detection_type = Column(String(30), index=True, nullable=False)  # MACHINE_LEARNING, RULE_BASED, ANOMALY_DETECTION
    threat_category = Column(String(50), index=True, nullable=False) # PortScan, DoS, BruteForce, Botnet, SQLi, XSS, Unknown Anomaly
    severity = Column(String(20), index=True, nullable=False)        # LOW, MEDIUM, HIGH, CRITICAL
    confidence = Column(Float, nullable=True)
    event_source = Column(String(30), index=True, default="LIVE_NETWORK")
    detection_latency_ms = Column(Float, default=0.0)
    
    # Remediation / SOC workflow
    status = Column(String(30), index=True, default="DETECTED")      # DETECTED, UNDER_INVESTIGATION, MITIGATION_RECOMMENDED, MITIGATION_ATTEMPTED, MITIGATION_VERIFIED, RESOLVED, FALSE_POSITIVE, OPEN
    mitigation_status = Column(String(40), index=True, default="NONE")  # NONE, RECOMMENDED, ATTEMPTED, VERIFIED_BLOCKED, SIMULATED_MITIGATION
    details_json = Column(JSON, nullable=True)


class SystemLog(Base):
    """Security and operational audit logs."""
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source = Column(String(50), default="SYSTEM")
    level = Column(String(20), default="INFO")
    message = Column(Text, nullable=False)


class DefensiveAction(Base):
    """Audit log of all Windows Defender Firewall defensive actions (blocks & unblocks)."""
    __tablename__ = "defensive_actions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    ip = Column(String(45), index=True, nullable=False)
    action = Column(String(20), nullable=False)  # BLOCK, UNBLOCK, DRY_RUN
    rule_name = Column(String(100), nullable=False)
    threat_category = Column(String(50), default="General Attack")
    reason = Column(Text, nullable=False)
    duration_seconds = Column(Integer, default=300)
    is_active = Column(Boolean, default=True)
    firewall_success = Column(Boolean, default=False)
    admin_user = Column(String(50), default="SOC_Analyst")
    unblocked_at = Column(DateTime, nullable=True)


class ScanHistory(Base):
    """History of authorized network inventory and vulnerability port scans."""
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    target = Column(String(100), nullable=False)
    scan_type = Column(String(50), nullable=False)  # HOST_DISCOVERY, TCP_PORT_SCAN, SYN_SCAN
    hosts_found = Column(Integer, default=0)
    open_ports_count = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    status = Column(String(20), default="COMPLETED")
    error_message = Column(Text, nullable=True)
    summary_json = Column(JSON, nullable=True)


class AuthorizedLabTarget(Base):
    """Administrator-managed inventory of authorized laboratory scanning targets."""
    __tablename__ = "authorized_lab_targets"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    target = Column(String(100), unique=True, index=True, nullable=False)
    label = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)
    added_by = Column(String(64), default="Administrator")
    created_at = Column(DateTime, default=datetime.utcnow)


class DiscoveredHost(Base):
    """Inventory of discovered local network hosts and their open ports."""
    __tablename__ = "discovered_hosts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    scan_id = Column(Integer, index=True, nullable=True)
    ip = Column(String(45), index=True, nullable=False)
    mac = Column(String(30), nullable=True)
    hostname = Column(String(100), nullable=True)
    is_alive = Column(Boolean, default=True)
    latency_ms = Column(Float, default=0.0)
    open_ports_json = Column(JSON, nullable=True)  # List of {port, service, banner, state}


# =====================================================================
# APPLICATION-LEVEL SECURITY EVENT & INVESTIGATION AUDIT MODELS
# =====================================================================

class SecurityEvent(Base):
    """
    Centralized HTTP-layer application security event telemetry.
    Captured non-intrusively by CyberShield middleware without storing sensitive credentials.
    """
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(45), index=True, nullable=False)
    endpoint = Column(String(256), index=True, nullable=False)
    http_method = Column(String(10), nullable=False)
    status_code = Column(Integer, index=True, nullable=False)
    response_time_ms = Column(Float, default=0.0)
    user_agent = Column(Text, nullable=True)
    user_id = Column(Integer, nullable=True)
    payload_size = Column(Integer, default=0)
    is_suspicious = Column(Boolean, index=True, default=False)
    threat_indicator = Column(String(64), index=True, default="NORMAL")  # SQLI, XSS, BRUTE_FORCE, ANOMALY
    detection_engine = Column(String(32), default="RULE_BASED")          # RULE_BASED, ISOLATION_FOREST, RANDOM_FOREST
    event_source = Column(String(30), default="WEB_APPLICATION")
    confidence = Column(Float, nullable=True)
    metadata_json = Column(JSON, nullable=True)


class SecurityTestReport(Base):
    """Persistent laboratory attack simulation test reports and lifecycle audit."""
    __tablename__ = "security_test_reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    test_id = Column(String(64), unique=True, index=True, nullable=False)
    scenario_id = Column(String(64), index=True, nullable=False)
    scenario_name = Column(String(160), nullable=False)
    category = Column(String(64), index=True, nullable=False)
    status = Column(String(32), index=True, default="PENDING")  # PENDING, RUNNING, PROCESSING, DETECTED, NOT_DETECTED, COMPLETED, FAILED, INTERRUPTED
    started_at = Column(DateTime, default=datetime.utcnow, index=True)
    completed_at = Column(DateTime, nullable=True)
    duration_ms = Column(Float, default=0.0)
    processed_events_count = Column(Integer, default=0)
    expected_detection = Column(String(80), nullable=False)
    actual_detection = Column(String(80), nullable=True)
    ai_classification = Column(String(80), nullable=True)
    confidence_score = Column(Float, nullable=True)
    threat_severity = Column(String(20), nullable=True)
    detection_latency_ms = Column(Float, default=0.0)
    mitigation_recommendation = Column(Text, nullable=True)
    mitigation_status = Column(String(40), default="SIMULATED_NONE")
    final_result = Column(String(20), index=True, default="PENDING")  # PASS, FAIL, PARTIAL, ERROR
    error_message = Column(Text, nullable=True)
    detection_evidence_json = Column(JSON, nullable=True)
    timeline_json = Column(JSON, nullable=True)
    alert_id = Column(Integer, nullable=True)


class IncidentInvestigation(Base):
    """Audit case notes added by SOC Analysts during incident triage."""
    __tablename__ = "incident_investigations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, index=True, nullable=False)  # References ThreatAlert.id
    analyst_name = Column(String(64), default="SOC_Analyst")
    timestamp = Column(DateTime, default=datetime.utcnow)
    note = Column(Text, nullable=False)
    previous_status = Column(String(30), default="OPEN")
    new_status = Column(String(30), nullable=False)


class SecurityResolutionReport(Base):
    """Persistent AI Auto-Solve Resolution & Cross-Platform Port Hardening Reports (Windows / macOS / Linux)."""
    __tablename__ = "security_resolution_reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    report_id = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    condition_type = Column(String(48), index=True, nullable=False)  # LIVE_THREAT_INTRUSION | IP_SCAN_EXPOSURE | BULK_AI_SWEEP
    target_ip = Column(String(64), index=True, nullable=False)
    src_ip = Column(String(64), nullable=True)
    os_platform = Column(String(32), default="Windows")
    threat_category = Column(String(80), nullable=False)
    open_ports_count = Column(Integer, default=0)
    safety_score = Column(Integer, nullable=True)
    ip_verdict = Column(String(32), default="SAFE")  # SAFE | IN DANGER | CONTAINED | PROTECTED_ADVISORY
    ai_action_taken = Column(Text, nullable=False)
    resolution_status = Column(String(40), index=True, default="RESOLVED")  # MITIGATION_VERIFIED | AI_CONTAINED | RESOLVED | MITIGATION_RECOMMENDED
    firewall_verified = Column(Boolean, default=False)
    os_commands_json = Column(JSON, nullable=True)  # {"windows": [...], "macos": [...], "linux": [...]}
    notification_sent = Column(Boolean, default=False)
    alert_id = Column(Integer, nullable=True)
    scan_id = Column(Integer, nullable=True)


class WebsiteScanReport(Base):
    """Persistent Website IP, Port, TLS/Threat Posture, Past Attack Count & Upcoming Attack Forecast."""
    __tablename__ = "website_scan_reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_uid = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    input_target = Column(String(256), nullable=False)
    normalized_url = Column(String(256), nullable=False)
    hostname = Column(String(180), index=True, nullable=False)
    primary_ip = Column(String(64), index=True, nullable=True)
    resolved_ips_json = Column(JSON, nullable=True)
    geo_intel_json = Column(JSON, nullable=True)
    open_ports_count = Column(Integer, default=0)
    open_ports_json = Column(JSON, nullable=True)
    tls_info_json = Column(JSON, nullable=True)
    security_score = Column(Integer, default=100)
    ip_safety_score = Column(Integer, default=100)
    verdict = Column(String(32), default="SAFE")  # SAFE | MODERATE RISK | IN DANGER
    attacks_happened_count = Column(Integer, default=0)
    attack_breakdown_json = Column(JSON, nullable=True)
    upcoming_attack_risk_score = Column(Integer, default=0)
    upcoming_predictions_json = Column(JSON, nullable=True)
    findings_json = Column(JSON, nullable=True)
    resolution_report_id = Column(String(64), nullable=True)
    full_report_json = Column(JSON, nullable=True)


class ToolScanRecord(Base):
    """Persistent execution logs for CyberShield Security Toolkit (Connections, Payload/FIM, Logs, ARP/DNS)."""
    __tablename__ = "tool_scan_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_uid = Column(String(64), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    tool_name = Column(String(48), index=True, nullable=False)  # HOST_CONNECTIONS | PAYLOAD_SCAN | FIM_CHECK | LOG_ANALYZER | ARP_DNS_AUDIT
    target_label = Column(String(200), nullable=False)
    verdict = Column(String(32), default="SAFE")  # SAFE | SUSPICIOUS | IN DANGER
    risk_score = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)
    summary_text = Column(Text, nullable=False)
    details_json = Column(JSON, nullable=True)




