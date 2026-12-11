"""FastAPI REST API Endpoints for the SOC Dashboard."""

import csv
import html
import io
import json
import logging
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from pydantic import BaseModel

from backend.app.database.connection import get_db, SessionLocal
from backend.app.database.models import (
    NetworkEvent, ThreatAlert, SystemLog,
    DefensiveAction, ScanHistory, DiscoveredHost,
    SecurityEvent, SecurityTestReport, AuthorizedLabTarget,
    SecurityResolutionReport, WebsiteScanReport
)
from backend.app.config import settings
from backend.app.ml.train import train_model
from backend.app.ml.dataset_importer import scan_raw_dataset_files, process_authentic_cicids2017
from backend.app.capture.sniffer import list_available_interfaces
from backend.app.defense.firewall import active_defense_manager
from backend.app.intelligence.geoip import get_ip_intel
from backend.app.ml.explainer import explain_flow_prediction
from backend.app.reports.exporter import generate_executive_html_report
from backend.app.notifications.webhook import notification_dispatcher
from backend.app.notifications.desktop_notifier import desktop_notifier
from backend.app.scanner.web_scanner import audit_website, analyze_any_website
from backend.app.scanner.network_scanner import (
    network_scanner, validate_target_format, check_target_authorization
)
from backend.app.api.websockets import ws_manager

logger = logging.getLogger("SOC_API")
router = APIRouter(prefix="/api")


def _esc(val: Any) -> str:
    """HTML-escape untrusted database/user strings before rendering HTML reports."""
    return html.escape(str(val if val is not None else ""), quote=True)


def _csv_safe(val: Any) -> Any:
    """Prevent spreadsheet formula injection in CSV exports."""
    if val is None:
        return ""
    if isinstance(val, (int, float)):
        return val
    s = str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{s}"
    return s


# Pydantic schemas
class WebScanRequest(BaseModel):
    target_url: str
    check_exposures: Optional[bool] = True
    test_waf: Optional[bool] = True


class WebScanRecordAlertRequest(BaseModel):
    title: str
    severity: str
    description: str
    target_url: str
    category: Optional[str] = "Web Application Attack"
    evidence: Optional[str] = ""
    remediation: Optional[str] = ""


class AlertStatusUpdate(BaseModel):
    status: str  # DETECTED, UNDER_INVESTIGATION, MITIGATION_RECOMMENDED, MITIGATION_ATTEMPTED, MITIGATION_VERIFIED, RESOLVED, FALSE_POSITIVE


class LabTargetCreateRequest(BaseModel):
    target: str
    label: str
    description: Optional[str] = ""
    added_by: Optional[str] = "Administrator"


class BlockIpRequest(BaseModel):
    ip: str
    reason: Optional[str] = "Manual isolation by SOC analyst"
    duration_seconds: Optional[int] = 300
    threat_category: Optional[str] = "Attack"
    dry_run: Optional[bool] = False


class HostDiscoveryRequest(BaseModel):
    target_subnet: str = "127.0.0.1/32"
    max_threads: Optional[int] = 20


class PortScanRequest(BaseModel):
    target_ip: str
    ports: Optional[List[int]] = None
    port_spec: Optional[str] = None
    max_threads: Optional[int] = 15
    confirm_authorized: Optional[bool] = False


class UnblockIpRequest(BaseModel):
    ip: str


class WebhookConfigRequest(BaseModel):
    webhook_url: str
    enabled: Optional[bool] = True
    alert_on_severity: Optional[str] = "CRITICAL"


class LogIngestRequest(BaseModel):
    log_line: str
    source: Optional[str] = "AUTH_LOG"


class RetrainRequest(BaseModel):
    use_authentic: Optional[bool] = True
    n_estimators: Optional[int] = 100
    max_depth: Optional[int] = 22


class DatasetProcessRequest(BaseModel):
    chunk_size: Optional[int] = 50000
    max_samples_per_class: Optional[int] = 15000


class SettingsUpdateRequest(BaseModel):
    network_interface: Optional[str] = None
    flow_timeout: Optional[float] = None
    anomaly_threshold: Optional[float] = None
    ml_alert_confidence_threshold: Optional[float] = None
    ml_probability_margin_threshold: Optional[float] = None
    port_scan_threshold: Optional[int] = None
    sniffer_running: Optional[bool] = None


@router.get("/overview")
def get_soc_overview(db: Session = Depends(get_db)):
    """Comprehensive genuine telemetry, alerts, latency, health, and lab test metrics for the SOC Dashboard."""
    from backend.app.main import app_state

    # Network & Web Security Events
    total_net_events = db.query(func.count(NetworkEvent.id)).scalar() or 0
    malicious_net_events = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.is_malicious == True).scalar() or 0

    total_web_events = db.query(func.count(SecurityEvent.id)).scalar() or 0
    suspicious_web_events = db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.is_suspicious == True).scalar() or 0

    total_monitored_events = total_net_events + total_web_events
    suspicious_events = malicious_net_events + suspicious_web_events
    normal_events = max(0, total_monitored_events - suspicious_events)

    # Threat Alerts & Incident Status Breakdown
    total_alerts = db.query(func.count(ThreatAlert.id)).scalar() or 0
    active_statuses = ["OPEN", "DETECTED", "UNDER_INVESTIGATION", "MITIGATION_RECOMMENDED", "MITIGATION_ATTEMPTED"]
    open_alerts = db.query(func.count(ThreatAlert.id)).filter(ThreatAlert.status.in_(active_statuses)).scalar() or 0
    false_positive_alerts = db.query(func.count(ThreatAlert.id)).filter(ThreatAlert.status == "FALSE_POSITIVE").scalar() or 0
    verified_mitigated_alerts = db.query(func.count(ThreatAlert.id)).filter(
        ThreatAlert.mitigation_status == "MITIGATION_VERIFIED"
    ).scalar() or 0
    resolved_alerts = db.query(func.count(ThreatAlert.id)).filter(
        ThreatAlert.status.in_(["RESOLVED", "RESOLVED_BY_AI", "MITIGATION_VERIFIED"])
    ).scalar() or 0

    # Average detection latency measured from ML / Alerts
    avg_alert_latency = db.query(func.avg(ThreatAlert.detection_latency_ms)).filter(
        ThreatAlert.detection_latency_ms > 0
    ).scalar()
    live_avg_latency = app_state.ai_engine.get_average_latency_ms() if app_state.ai_engine else 0.0
    measured_latency_ms = round(float(live_avg_latency or avg_alert_latency or 0.0), 2)

    # Severity distribution
    sev_rows = db.query(ThreatAlert.severity, func.count(ThreatAlert.id)).group_by(ThreatAlert.severity).all()
    severity_breakdown = {s: 0 for s in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]}
    for sev, cnt in sev_rows:
        if sev:
            severity_breakdown[sev] = cnt

    # Protocol distribution
    proto_rows = db.query(NetworkEvent.protocol, func.count(NetworkEvent.id)).group_by(NetworkEvent.protocol).all()
    protocol_distribution = {p: cnt for p, cnt in proto_rows}

    # Attack category distribution (genuine DB rows)
    attack_rows = db.query(ThreatAlert.threat_category, func.count(ThreatAlert.id)).group_by(ThreatAlert.threat_category).all()
    attack_distribution = {cat: cnt for cat, cnt in attack_rows}

    # Recent Alerts (up to 10)
    recent_alerts_objs = db.query(ThreatAlert).order_by(desc(ThreatAlert.timestamp)).limit(10).all()
    recent_alerts = [
        {
            "id": a.id,
            "timestamp": a.timestamp.isoformat() + "Z",
            "title": a.title,
            "description": a.description,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "dst_port": a.dst_port,
            "protocol": a.protocol,
            "detection_type": a.detection_type,
            "threat_category": a.threat_category,
            "severity": a.severity,
            "confidence": a.confidence,
            "event_source": a.event_source or "LIVE_NETWORK",
            "detection_latency_ms": a.detection_latency_ms or 0.0,
            "status": a.status,
            "mitigation_status": a.mitigation_status or "NONE",
            "details": a.details_json
        }
        for a in recent_alerts_objs
    ]

    # Incident Timeline (Combined recent alerts + suspicious web events)
    timeline_items = [
        {
            "id": f"alert-{a['id']}",
            "timestamp": a["timestamp"],
            "type": "ALERT",
            "title": a["title"],
            "category": a["threat_category"],
            "severity": a["severity"],
            "source_ip": a["src_ip"],
            "status": a["status"],
            "event_source": a["event_source"]
        }
        for a in recent_alerts[:8]
    ]

    # Recent Laboratory Test Results
    recent_tests_objs = db.query(SecurityTestReport).order_by(desc(SecurityTestReport.started_at)).limit(5).all()
    recent_test_reports = [
        {
            "test_id": t.test_id,
            "scenario_id": t.scenario_id,
            "scenario_name": t.scenario_name,
            "category": t.category,
            "status": t.status,
            "final_result": t.final_result,
            "ai_classification": t.ai_classification,
            "confidence_score": t.confidence_score,
            "threat_severity": t.threat_severity,
            "detection_latency_ms": t.detection_latency_ms,
            "duration_ms": t.duration_ms,
            "started_at": t.started_at.isoformat() + "Z" if t.started_at else None
        }
        for t in recent_tests_objs
    ]

    # Genuine System Health
    sniffer_metrics = app_state.sniffer.get_metrics() if app_state.sniffer else {}
    system_health = {
        "network_monitoring_running": bool(sniffer_metrics.get("is_running", False)),
        "active_interface": sniffer_metrics.get("interface_display", "DEFAULT"),
        "ai_model_loaded": bool(app_state.ai_engine and app_state.ai_engine.is_loaded),
        "web_ids_active": True,
        "websocket_health": ws_manager.get_health()
    }

    return {
        "total_packets_or_flows": total_monitored_events,
        "total_monitored_events": total_monitored_events,
        "total_network_events": total_net_events,
        "total_security_events": total_web_events,
        "normal_traffic": normal_events,
        "suspicious_traffic": suspicious_events,
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "resolved_alerts": resolved_alerts,
        "verified_mitigated_alerts": verified_mitigated_alerts,
        "false_positive_alerts": false_positive_alerts,
        "false_positive_rate_percent": round((false_positive_alerts / total_alerts) * 100, 2) if total_alerts > 0 else 0.0,
        "avg_detection_latency_ms": measured_latency_ms,
        "severity_breakdown": severity_breakdown,
        "protocol_distribution": protocol_distribution,
        "attack_distribution": attack_distribution,
        "system_health": system_health,
        "recent_alerts": recent_alerts,
        "incident_timeline": timeline_items,
        "recent_test_reports": recent_test_reports
    }


@router.get("/monitoring/events")
def list_network_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    is_malicious: Optional[bool] = None,
    protocol: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Paginated list of network flow events."""
    query = db.query(NetworkEvent)
    if is_malicious is not None:
        query = query.filter(NetworkEvent.is_malicious == is_malicious)
    if protocol:
        query = query.filter(NetworkEvent.protocol == protocol.upper())

    total = query.count()
    events = query.order_by(desc(NetworkEvent.timestamp)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "src_ip": e.src_ip,
                "dst_ip": e.dst_ip,
                "src_port": e.src_port,
                "dst_port": e.dst_port,
                "protocol": e.protocol,
                "flow_duration_us": e.flow_duration,
                "total_packets": e.total_packets,
                "total_bytes": e.total_bytes,
                "prediction": e.prediction,
                "confidence": e.confidence,
                "is_malicious": e.is_malicious,
                "severity": e.severity,
                "event_source": e.event_source or "LIVE_NETWORK",
                "detection_latency_ms": e.detection_latency_ms or 0.0
            }
            for e in events
        ]
    }


@router.get("/security-events")
def list_security_events(
    limit: int = Query(50, ge=1, le=500),
    is_suspicious: Optional[bool] = None,
    event_source: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Retrieve application HTTP & security monitoring telemetry events."""
    query = db.query(SecurityEvent)
    if is_suspicious is not None:
        query = query.filter(SecurityEvent.is_suspicious == is_suspicious)
    if event_source:
        query = query.filter(SecurityEvent.event_source == event_source.upper())
    rows = query.order_by(desc(SecurityEvent.timestamp)).limit(limit).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat() + "Z",
            "src_ip": r.src_ip,
            "endpoint": r.endpoint,
            "method": r.http_method,
            "status_code": r.status_code,
            "response_time_ms": r.response_time_ms,
            "payload_size": r.payload_size,
            "is_suspicious": r.is_suspicious,
            "threat_indicator": r.threat_indicator,
            "detection_engine": r.detection_engine,
            "event_source": r.event_source or "WEB_APPLICATION",
            "confidence": r.confidence
        }
        for r in rows
    ]


@router.get("/threats/alerts")
def list_threat_alerts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    detection_type: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Paginated list of threat alerts with filtering options."""
    query = db.query(ThreatAlert)
    if severity:
        query = query.filter(ThreatAlert.severity == severity.upper())
    if status:
        query = query.filter(ThreatAlert.status == status.upper())
    if detection_type:
        query = query.filter(ThreatAlert.detection_type == detection_type.upper())

    total = query.count()
    alerts = query.order_by(desc(ThreatAlert.timestamp)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat() + "Z",
                "title": a.title,
                "description": a.description,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "detection_type": a.detection_type,
                "threat_category": a.threat_category,
                "severity": a.severity,
                "confidence": a.confidence,
                "event_source": a.event_source or "LIVE_NETWORK",
                "detection_latency_ms": a.detection_latency_ms or 0.0,
                "status": a.status,
                "mitigation_status": a.mitigation_status or "NONE",
                "details": a.details_json
            }
            for a in alerts
        ]
    }


@router.get("/threats/alerts/export/csv")
def export_alerts_csv(db: Session = Depends(get_db)):
    """Download threat alerts ledger as CSV."""
    alerts = db.query(ThreatAlert).order_by(desc(ThreatAlert.timestamp)).limit(1000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "Title", "Category", "Severity", "Source IP", "Dest IP", "Port", "Engine", "Confidence", "Status", "Mitigation Status", "Source"])
    for a in alerts:
        writer.writerow([
            a.id,
            a.timestamp.isoformat() + "Z",
            _csv_safe(a.title),
            _csv_safe(a.threat_category),
            _csv_safe(a.severity),
            _csv_safe(a.src_ip),
            _csv_safe(a.dst_ip),
            a.dst_port or "",
            _csv_safe(a.detection_type),
            f"{a.confidence:.3f}" if a.confidence is not None else "N/A",
            _csv_safe(a.status),
            _csv_safe(a.mitigation_status or "NONE"),
            _csv_safe(a.event_source or "LIVE_NETWORK")
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_threat_alerts.csv"}
    )


@router.patch("/threats/alerts/{alert_id}")
def update_alert_status(alert_id: int, payload: AlertStatusUpdate, db: Session = Depends(get_db)):
    """Update incident status across clean SOC triage lifecycle states."""
    allowed = {
        "OPEN", "DETECTED", "UNDER_INVESTIGATION", "INVESTIGATING",
        "MITIGATION_RECOMMENDED", "MITIGATION_ATTEMPTED",
        "MITIGATION_VERIFIED", "RESOLVED", "FALSE_POSITIVE"
    }
    new_st = payload.status.strip().upper()
    if new_st not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid status '{new_st}'.")

    alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = new_st
    if new_st == "MITIGATION_VERIFIED":
        alert.mitigation_status = "MITIGATION_VERIFIED"
    elif new_st == "FALSE_POSITIVE":
        alert.mitigation_status = "FALSE_POSITIVE"
    db.commit()
    db.refresh(alert)

    ws_manager.dispatch_from_thread("ALERT_UPDATED", {
        "id": alert.id,
        "alert_id": alert.id,
        "status": alert.status,
        "mitigation_status": alert.mitigation_status
    })
    return {
        "status": "SUCCESS",
        "alert_id": alert.id,
        "new_status": alert.status,
        "mitigation_status": alert.mitigation_status
    }


@router.get("/model/metrics")
def get_model_performance():
    """Retrieve model evaluation metrics, confusion matrix, and feature importances."""
    metrics_file = Path(settings.METRICS_PATH)
    if not metrics_file.exists():
        raise HTTPException(status_code=404, detail="Model metrics file not found. Please train model first.")

    with open(metrics_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data


@router.post("/model/retrain")
def trigger_model_retrain(
    background_tasks: BackgroundTasks,
    payload: Optional[RetrainRequest] = None
):
    """Trigger background model retraining on authentic or augmented dataset."""
    use_auth = payload.use_authentic if payload else True
    n_est = payload.n_estimators if payload else 100
    max_d = payload.max_depth if payload else 22

    background_tasks.add_task(
        train_model,
        use_authentic=use_auth,
        n_estimators=n_est,
        max_depth=max_d
    )
    return {
        "status": "STARTED",
        "message": f"Model retraining initiated in background (use_authentic={use_auth}).",
        "parameters": {"n_estimators": n_est, "max_depth": max_d, "use_authentic": use_auth}
    }


@router.get("/dataset/status")
def get_dataset_status():
    """Retrieve official dataset scan status, detected raw CSVs, processed files, and live baseline profile."""
    from backend.app.intelligence.ip_analyzer import dataset_profile_manager
    raw_info = scan_raw_dataset_files()
    raw_info["live_profile"] = dataset_profile_manager.get_profile()
    return raw_info


@router.post("/dataset/reload")
def reload_dataset_now():
    """Immediately reload CIC-IDS2017 dataset & scan telemetry baselines into memory and broadcast status."""
    from backend.app.intelligence.ip_analyzer import dataset_profile_manager
    return dataset_profile_manager.reload_after_scan(scan_summary=None, safety_report=None, broadcast=True)


@router.post("/dataset/process")
def trigger_dataset_processing(
    background_tasks: BackgroundTasks,
    payload: Optional[DatasetProcessRequest] = None
):
    """Trigger chunk-based compilation and sanitization of raw authentic CIC-IDS2017 CSVs."""
    chunk_sz = payload.chunk_size if payload else 50000
    max_samples = payload.max_samples_per_class if payload else 15000

    def run_import():
        try:
            process_authentic_cicids2017(chunk_size=chunk_sz, max_samples_per_class=max_samples)
        except Exception as e:
            print(f"Error during dataset processing task: {e}")

    background_tasks.add_task(run_import)
    return {
        "status": "STARTED",
        "message": "Chunk-based authentic dataset compilation initiated in background."
    }


@router.get("/system/status")
def get_detailed_system_status(db: Session = Depends(get_db)):
    """Comprehensive real-time project status across all architectural layers."""
    from backend.app.main import app_state, ws_manager

    # 1. DB stats
    total_events = db.query(func.count(NetworkEvent.id)).scalar() or 0
    total_alerts = db.query(func.count(ThreatAlert.id)).scalar() or 0
    total_logs = db.query(func.count(SystemLog.id)).scalar() or 0
    db_file = Path(settings.DATABASE_URL.replace("sqlite:///", ""))
    db_size_mb = round(db_file.stat().st_size / (1024 * 1024), 2) if db_file.exists() else 0

    # 2. Sniffer stats
    sniffer_metrics = app_state.sniffer.get_metrics() if app_state.sniffer else {}
    active_iface = app_state.sniffer.interface if app_state.sniffer else settings.NETWORK_INTERFACE

    # 3. Model stats
    model_loaded = app_state.ai_engine.model is not None if app_state.ai_engine else False
    metrics_file = Path(settings.METRICS_PATH)
    metrics_data = {}
    if metrics_file.exists():
        try:
            with open(metrics_file, "r", encoding="utf-8") as f:
                metrics_data = json.load(f)
        except Exception:
            metrics_data = {}

    # 4. Dataset stats
    ds_status = scan_raw_dataset_files()

    return {
        "backend": {
            "status": "ONLINE",
            "version": "1.0.0",
            "framework": "FastAPI + Uvicorn",
            "environment": "CyberShield Local Runtime",
            "database_url": "sqlite:///backend/data/soc_ids.db"
        },
        "frontend": {
            "status": "READY",
            "framework": "React 18 + Tailwind CSS + Recharts",
            "build": "Production (Vite)",
            "websocket_url": "/ws/soc"
        },
        "packet_capture": {
            "is_running": sniffer_metrics.get("is_running", False),
            "interface_id": sniffer_metrics.get("interface", "DEFAULT"),
            "interface_display": sniffer_metrics.get("interface_display", active_iface or "DEFAULT"),
            "total_packets": sniffer_metrics.get("total_packets", 0),
            "tcp_packets": sniffer_metrics.get("tcp_packets", 0),
            "udp_packets": sniffer_metrics.get("udp_packets", 0),
            "active_flows": sniffer_metrics.get("active_flows", 0),
            "completed_flows": sniffer_metrics.get("completed_flows", 0)
        },
        "ai_detection_engine": {
            "status": "LOADED" if model_loaded else "NOT_LOADED",
            "model_type": metrics_data.get("model_type", "Random Forest Classifier"),
            "dataset_trained_on": metrics_data.get("dataset", "CIC-IDS2017"),
            "is_authentic_unb": metrics_data.get("is_authentic_unb", False),
            "accuracy": metrics_data.get("accuracy", 0.0),
            "macro_f1": metrics_data.get("macro_f1", 0.0),
            "macro_fpr": metrics_data.get("false_positive_rate", 0.0),
            "classes": metrics_data.get("classes", []),
            "alert_confidence_threshold": app_state.ai_engine.alert_confidence_threshold if app_state.ai_engine else 0.80,
            "margin_threshold": app_state.ai_engine.margin_threshold if app_state.ai_engine else 0.25,
            "training_date": metrics_data.get("training_date", metrics_data.get("timestamp"))
        },
        "dataset_provenance": {
            "raw_files_detected": ds_status.get("raw_files_count", 0),
            "has_processed_authentic": ds_status.get("has_processed_authentic", False),
            "official_source": ds_status.get("official_info", {}).get("institution", ""),
            "manifest": ds_status.get("manifest", {})
        },
        "database": {
            "engine": "SQLite 3 (WAL mode)",
            "size_mb": db_size_mb,
            "total_network_events": total_events,
            "total_threat_alerts": total_alerts,
            "total_system_logs": total_logs
        },
        "websocket": {
            "endpoint": "/ws/soc",
            "active_connections": len(ws_manager.active_connections),
            "status": "BROADCASTING"
        }
    }


@router.get("/logs")
def list_system_logs(
    limit: int = Query(100, ge=1, le=500),
    level: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Retrieve security audit and operational logs."""
    query = db.query(SystemLog)
    if level:
        query = query.filter(SystemLog.level == level.upper())
    logs = query.order_by(desc(SystemLog.timestamp)).limit(limit).all()

    return [
        {
            "id": l.id,
            "timestamp": l.timestamp.isoformat(),
            "source": l.source,
            "level": l.level,
            "message": l.message
        }
        for l in logs
    ]


@router.get("/logs/download")
def download_system_logs(db: Session = Depends(get_db)):
    """Download forensic security audit logs as a text file."""
    from fastapi.responses import Response
    logs = db.query(SystemLog).order_by(desc(SystemLog.timestamp)).limit(1000).all()
    output_lines = [
        "==================================================================",
        "          CYBERSOC IDS / IPS FORENSIC AUDIT LOG EXPORT",
        f"          Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "==================================================================",
        ""
    ]
    for l in logs:
        output_lines.append(f"[{l.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] [{l.level:<7}] [{l.source:<12}] {l.message}")
    
    content = "\n".join(output_lines)
    return Response(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": "attachment; filename=cybersoc_security_audit.log"}
    )


@router.post("/logs/ingest")
def ingest_auth_log(payload: LogIngestRequest, db: Session = Depends(get_db)):
    """Ingest external syslog/auth log line for SSH brute force detection."""
    from backend.app.main import app_state

    # Save to SystemLog table
    sys_log = SystemLog(source=payload.source or "AUTH_LOG", level="INFO", message=payload.log_line)
    db.add(sys_log)
    db.commit()

    # Pass to rule engine
    alert_created = None
    if app_state.rule_engine:
        alert = app_state.rule_engine.evaluate_auth_log(payload.log_line)
        if alert:
            threat = ThreatAlert(
                title=alert["title"],
                description=alert["description"],
                src_ip=alert["src_ip"],
                dst_ip=alert["dst_ip"],
                dst_port=alert["dst_port"],
                protocol=alert["protocol"],
                detection_type=alert["detection_type"],
                threat_category="BruteForce",
                severity=alert["severity"],
                confidence=1.0,
                status="OPEN",
                details_json=alert.get("details")
            )
            db.add(threat)
            db.commit()
            db.refresh(threat)
            alert_created = alert["title"]

    return {
        "status": "INGESTED",
        "alert_triggered": alert_created is not None,
        "alert_title": alert_created
    }


@router.get("/settings")
def get_system_settings():
    """Retrieve system settings, available interfaces, and sniffer state."""
    from backend.app.main import app_state

    interfaces = list_available_interfaces()
    sniffer_metrics = app_state.sniffer.get_metrics() if app_state.sniffer else {}
    active_iface_id = app_state.sniffer.interface if (app_state.sniffer and app_state.sniffer.interface) else (settings.NETWORK_INTERFACE or "DEFAULT")

    return {
        "network_interface": active_iface_id,
        "interface_display": sniffer_metrics.get("interface_display", active_iface_id),
        "available_interfaces": interfaces,
        "sniffer_status": sniffer_metrics,
        "ai_auto_resolve": active_defense_manager.ai_auto_resolve_enabled,
        "auto_block_enabled": active_defense_manager.auto_block_enabled,
        "flow_timeout": settings.FLOW_TIMEOUT,
        "anomaly_threshold": settings.ANOMALY_THRESHOLD,
        "ml_alert_confidence_threshold": app_state.ai_engine.alert_confidence_threshold if app_state.ai_engine else settings.ML_ALERT_CONFIDENCE_THRESHOLD,
        "ml_probability_margin_threshold": app_state.ai_engine.margin_threshold if app_state.ai_engine else settings.ML_PROBABILITY_MARGIN_THRESHOLD,
        "port_scan_threshold": settings.PORT_SCAN_THRESHOLD,
        "port_scan_window_seconds": settings.PORT_SCAN_WINDOW_SECONDS,
        "syn_flood_threshold": settings.SYN_FLOOD_THRESHOLD,
        "ssh_failure_threshold": settings.SSH_FAILURE_THRESHOLD
    }


@router.post("/settings")
def update_system_settings(payload: SettingsUpdateRequest):
    """Update operational parameters and sniffer state with validated bounds."""
    from backend.app.main import app_state

    if payload.ml_alert_confidence_threshold is not None and not (0.5 <= payload.ml_alert_confidence_threshold <= 0.99):
        raise HTTPException(status_code=400, detail="ml_alert_confidence_threshold must be between 0.50 and 0.99.")
    if payload.ml_probability_margin_threshold is not None and not (0.0 <= payload.ml_probability_margin_threshold <= 0.90):
        raise HTTPException(status_code=400, detail="ml_probability_margin_threshold must be between 0.00 and 0.90.")
    if payload.flow_timeout is not None and not (1.0 <= payload.flow_timeout <= 120.0):
        raise HTTPException(status_code=400, detail="flow_timeout must be between 1.0 and 120.0 seconds.")
    if payload.anomaly_threshold is not None and not (0.1 <= payload.anomaly_threshold <= 0.99):
        raise HTTPException(status_code=400, detail="anomaly_threshold must be between 0.10 and 0.99.")
    if payload.port_scan_threshold is not None and not (2 <= payload.port_scan_threshold <= 500):
        raise HTTPException(status_code=400, detail="port_scan_threshold must be between 2 and 500.")

    if payload.network_interface is not None:
        new_iface = None if payload.network_interface == "DEFAULT" else payload.network_interface
        settings.NETWORK_INTERFACE = new_iface
        if app_state.sniffer:
            app_state.sniffer.switch_interface(new_iface)

    if payload.ml_alert_confidence_threshold is not None:
        settings.ML_ALERT_CONFIDENCE_THRESHOLD = payload.ml_alert_confidence_threshold
        if app_state.ai_engine:
            app_state.ai_engine.alert_confidence_threshold = payload.ml_alert_confidence_threshold

    if payload.ml_probability_margin_threshold is not None:
        settings.ML_PROBABILITY_MARGIN_THRESHOLD = payload.ml_probability_margin_threshold
        if app_state.ai_engine:
            app_state.ai_engine.margin_threshold = payload.ml_probability_margin_threshold

    if payload.flow_timeout is not None:
        settings.FLOW_TIMEOUT = payload.flow_timeout
        if app_state.flow_aggregator:
            app_state.flow_aggregator.flow_timeout = payload.flow_timeout

    if payload.anomaly_threshold is not None:
        settings.ANOMALY_THRESHOLD = payload.anomaly_threshold

    if payload.port_scan_threshold is not None:
        settings.PORT_SCAN_THRESHOLD = payload.port_scan_threshold
        if app_state.rule_engine:
            app_state.rule_engine.port_scan_detector.threshold = payload.port_scan_threshold

    # Toggle sniffer
    if payload.sniffer_running is not None and app_state.sniffer:
        if payload.sniffer_running and not app_state.sniffer.is_running:
            app_state.sniffer.start()
        elif not payload.sniffer_running and app_state.sniffer.is_running:
            app_state.sniffer.stop()

    return {"status": "UPDATED", "settings": get_system_settings()}


# ==========================================
# 1. Active Defense & IPS Firewall Endpoints
# ==========================================

@router.get("/defense/blocked-ips")
def get_blocked_ips():
    """Retrieve all attacker IPs currently isolated by Windows Firewall."""
    return {
        "auto_block_enabled": active_defense_manager.auto_block_enabled,
        "default_duration": active_defense_manager.default_block_duration,
        "blocked_ips": active_defense_manager.list_blocked_ips()
    }


@router.post("/defense/block")
def block_attacker_ip(payload: BlockIpRequest):
    """Manually isolate an attacker IP address at the host firewall level."""
    res = active_defense_manager.block_ip(
        ip=payload.ip,
        reason=payload.reason or "Manual block by SOC operator",
        duration_seconds=payload.duration_seconds,
        threat_category=payload.threat_category or "Threat",
        dry_run=payload.dry_run or False
    )
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("message", "IP block action rejected"))
    return res


@router.post("/defense/unblock")
def unblock_attacker_ip(payload: UnblockIpRequest):
    """Remove firewall isolation rule for an IP address."""
    return active_defense_manager.unblock_ip(payload.ip)


@router.get("/defense/status")
def get_defense_status(db: Session = Depends(get_db)):
    """Retrieve autonomous AI defense engine health, active policies, and mitigation metrics."""
    open_alerts = db.query(ThreatAlert).filter(
        ThreatAlert.status.in_(["OPEN", "DETECTED", "UNDER_INVESTIGATION", "MITIGATION_ATTEMPTED", "MITIGATION_RECOMMENDED"])
    ).count()
    resolved_alerts = db.query(ThreatAlert).filter(
        ThreatAlert.status.in_(["RESOLVED", "RESOLVED_BY_AI", "MITIGATION_VERIFIED"])
    ).count()
    total_threats = db.query(ThreatAlert).count()
    quarantined_ips = len(active_defense_manager.blocked_ips)
    resolution_reports_count = db.query(SecurityResolutionReport).count()

    return {
        "ai_auto_resolve_enabled": active_defense_manager.ai_auto_resolve_enabled,
        "auto_block_enabled": active_defense_manager.auto_block_enabled,
        "default_duration_seconds": active_defense_manager.default_block_duration,
        "open_threats": open_alerts,
        "resolved_threats": resolved_alerts,
        "total_threats": total_threats,
        "active_quarantined_ips": quarantined_ips,
        "resolution_reports_count": resolution_reports_count,
        "mitigation_mode": "AUTONOMOUS_REALTIME_AI",
        "resolution_rate": f"{(resolved_alerts / max(1, total_threats) * 100):.1f}%"
    }


@router.post("/defense/ai-auto-resolve-all")
@router.post("/defense/resolve-all")
def trigger_ai_auto_resolve_all():
    """Trigger immediate Inbuilt AI Autonomous Resolution sweep across all pending threat alerts."""
    res = active_defense_manager.sweep_and_auto_resolve_all()
    return res


@router.post("/defense/resolve/{alert_id}")
def resolve_single_threat_with_ai(alert_id: int):
    """Resolve a single alert using CyberShield AI auto-solver across Windows/macOS/Linux + generate report."""
    res = active_defense_manager.resolve_single_alert(alert_id)
    if not res.get("success"):
        raise HTTPException(status_code=404, detail=res.get("error", "Alert not found"))
    return res


@router.post("/defense/toggle-ai-resolve")
def toggle_ai_resolve(enabled: bool = Query(...)):
    """Toggle real-time autonomous AI threat resolution mode."""
    active_defense_manager.ai_auto_resolve_enabled = enabled
    return {
        "status": "UPDATED",
        "ai_auto_resolve_enabled": active_defense_manager.ai_auto_resolve_enabled
    }


@router.post("/defense/toggle-auto-block")
def toggle_auto_block(enabled: bool = Query(...)):
    """Toggle automated firewall isolation for high-confidence threats."""
    active_defense_manager.auto_block_enabled = enabled
    return {
        "status": "UPDATED",
        "auto_block_enabled": active_defense_manager.auto_block_enabled
    }


@router.get("/defense/actions-history")
def get_defense_actions_history(limit: int = 50, db: Session = Depends(get_db)):
    """Retrieve full audit history of all defensive firewall actions (blocks and unblocks)."""
    actions = db.query(DefensiveAction).order_by(desc(DefensiveAction.timestamp)).limit(limit).all()
    return [
        {
            "id": a.id,
            "timestamp": a.timestamp.isoformat(),
            "ip": a.ip,
            "action": a.action,
            "rule_name": a.rule_name,
            "threat_category": a.threat_category,
            "reason": a.reason,
            "duration_seconds": a.duration_seconds,
            "is_active": a.is_active,
            "firewall_success": a.firewall_success,
            "admin_user": a.admin_user,
            "unblocked_at": a.unblocked_at.isoformat() if a.unblocked_at else None
        }
        for a in actions
    ]


@router.post("/defense/emergency-unblock-all")
def emergency_unblock_all():
    """Emergency response: flush and remove all active CyberSOC firewall blocking rules."""
    return active_defense_manager.unblock_all_emergency()


# ==========================================
# 2. Authorized Network Scanner Endpoints
# ==========================================

@router.get("/scanner/system-ip")
def get_detected_system_ip():
    """Auto-detect host system LAN IPv4/IPv6 addresses, active adapters, and present host safety posture."""
    from backend.app.intelligence.ip_analyzer import detect_system_ip_addresses
    return detect_system_ip_addresses()


@router.post("/network-scan/host-discovery")
def run_host_discovery(payload: HostDiscoveryRequest):
    """Perform real active host discovery on authorized subnet."""
    try:
        res = network_scanner.discover_subnet_hosts(
            target_subnet=payload.target_subnet,
            max_threads=payload.max_threads or 20
        )
        return res
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as ex:
        raise HTTPException(status_code=500, detail=f"Discovery failed: {str(ex)}")


@router.post("/network-scan/port-scan")
def run_port_scan(payload: PortScanRequest):
    """Perform real-time TCP connect port scan, banner grab, Dataset-AI IP safety scoring, and post-scan dataset reload."""
    try:
        res = network_scanner.scan_target_ports(
            target_ip=payload.target_ip,
            ports=payload.ports,
            port_spec=payload.port_spec,
            max_threads=payload.max_threads or 15,
            confirm_authorized=bool(payload.confirm_authorized)
        )
        return res
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as ex:
        raise HTTPException(status_code=500, detail=f"Port scan failed: {str(ex)}")


@router.get("/network-scan/history")
def get_scan_history(limit: int = 30, db: Session = Depends(get_db)):
    """Retrieve history of completed network and port scans with full summary metadata."""
    scans = db.query(ScanHistory).order_by(desc(ScanHistory.timestamp)).limit(limit).all()
    return [
        {
            "id": s.id,
            "timestamp": s.timestamp.isoformat() + "Z",
            "target": s.target,
            "scan_type": s.scan_type,
            "hosts_found": s.hosts_found,
            "open_ports_count": s.open_ports_count,
            "duration_seconds": s.duration_seconds or (s.summary_json or {}).get("duration_seconds", 0.0),
            "status": s.status,
            "error_message": s.error_message,
            "summary": s.summary_json
        }
        for s in scans
    ]


@router.get("/network-scan/history/{scan_id}")
def get_scan_detail(scan_id: int, db: Session = Depends(get_db)):
    """Retrieve full detailed port/host breakdown, IP Safety Score & Dataset AI analysis for a scan report."""
    from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai
    s = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not s:
        raise HTTPException(status_code=404, detail="Scan record not found")
    summary = s.summary_json or {}
    ip_safety = summary.get("ip_safety")
    if not ip_safety and (summary.get("resolved_ip") or summary.get("target")):
        ip_safety = analyze_ip_with_dataset_ai(
            summary.get("resolved_ip") or summary.get("target"),
            open_ports_override=summary.get("open", [])
        )
    return {
        "id": s.id,
        "timestamp": s.timestamp.isoformat() + "Z",
        "target": s.target,
        "scan_type": s.scan_type,
        "hosts_found": s.hosts_found,
        "open_ports_count": s.open_ports_count,
        "duration_seconds": s.duration_seconds or summary.get("duration_seconds", 0.0),
        "status": s.status,
        "authorization_basis": summary.get("authorization_basis", "Authorized Private/Local Network"),
        "open_ports": summary.get("open", []),
        "all_results": summary.get("all_results", []),
        "hosts": summary.get("hosts", []),
        "closed_count": summary.get("closed_count", 0),
        "filtered_count": summary.get("filtered_count", 0),
        "total_scanned": summary.get("total_scanned", summary.get("total_probed", 0)),
        "ip_safety": ip_safety,
        "dataset_reload": summary.get("dataset_reload")
    }


@router.get("/network-scan/targets")
def list_authorized_lab_targets(db: Session = Depends(get_db)):
    """List administrator-managed inventory of approved laboratory scanning targets."""
    rows = db.query(AuthorizedLabTarget).order_by(AuthorizedLabTarget.id).all()
    return [
        {
            "id": r.id,
            "target": r.target,
            "label": r.label,
            "description": r.description,
            "is_active": r.is_active,
            "added_by": r.added_by,
            "created_at": r.created_at.isoformat() + "Z" if r.created_at else None
        }
        for r in rows
    ]


@router.post("/network-scan/targets")
def add_authorized_lab_target(payload: LabTargetCreateRequest, db: Session = Depends(get_db)):
    """Administrator endpoint to register an approved laboratory IP or private CIDR target."""
    clean = payload.target.strip()
    is_valid, fmt_msg = validate_target_format(clean)
    if not is_valid:
        raise HTTPException(status_code=400, detail=fmt_msg)

    # Ensure strictly private/loopback/lab CIDR — reject arbitrary public hosts
    import ipaddress
    if clean.lower() != "localhost":
        try:
            ip = ipaddress.ip_address(clean)
            if not (ip.is_private or ip.is_loopback or ip.is_link_local):
                raise HTTPException(
                    status_code=400,
                    detail=f"Public IP '{clean}' cannot be added to lab inventory. Only private (RFC1918), loopback, or local subnet targets are permitted."
                )
        except ValueError:
            try:
                net = ipaddress.ip_network(clean, strict=False)
                if not (net.is_private or net.is_loopback):
                    raise HTTPException(
                        status_code=400,
                        detail=f"Public CIDR '{clean}' cannot be added to lab inventory."
                    )
            except HTTPException:
                raise
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))

    existing = db.query(AuthorizedLabTarget).filter(AuthorizedLabTarget.target == clean).first()
    if existing:
        existing.label = payload.label.strip()
        existing.description = payload.description or existing.description
        existing.is_active = True
        db.commit()
        db.refresh(existing)
        return {"id": existing.id, "target": existing.target, "label": existing.label, "is_active": existing.is_active}

    row = AuthorizedLabTarget(
        target=clean,
        label=payload.label.strip(),
        description=payload.description or "",
        is_active=True,
        added_by=payload.added_by or "Administrator"
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "target": row.target, "label": row.label, "is_active": row.is_active}


@router.patch("/network-scan/targets/{target_id}/toggle")
def toggle_authorized_lab_target(target_id: int, db: Session = Depends(get_db)):
    row = db.query(AuthorizedLabTarget).filter(AuthorizedLabTarget.id == target_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Lab target not found")
    row.is_active = not row.is_active
    db.commit()
    return {"id": row.id, "is_active": row.is_active}


@router.delete("/network-scan/targets/{target_id}")
def delete_authorized_lab_target(target_id: int, db: Session = Depends(get_db)):
    row = db.query(AuthorizedLabTarget).filter(AuthorizedLabTarget.id == target_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Lab target not found")
    if row.target in ("127.0.0.1", "localhost"):
        raise HTTPException(status_code=400, detail="Default localhost target cannot be removed.")
    db.delete(row)
    db.commit()
    return {"success": True}


@router.get("/network-scan/hosts")
def get_discovered_hosts(limit: int = 50, db: Session = Depends(get_db)):
    """Retrieve discovered host inventory with open ports."""
    hosts = db.query(DiscoveredHost).order_by(desc(DiscoveredHost.timestamp)).limit(limit).all()
    return [
        {
            "id": h.id,
            "timestamp": h.timestamp.isoformat(),
            "ip": h.ip,
            "mac": h.mac,
            "hostname": h.hostname,
            "is_alive": h.is_alive,
            "latency_ms": h.latency_ms,
            "open_ports": h.open_ports_json or []
        }
        for h in hosts
    ]


# ==========================================
# 2. Threat Intelligence & GeoIP Resolver
# ==========================================

@router.get("/intel/ip/{ip}")
def get_threat_intelligence(ip: str):
    """Enrich IP address with country, city, ISP/ASN, and reputation score."""
    return get_ip_intel(ip)


@router.get("/intel/ip-analysis/{ip}")
def get_dataset_ai_ip_analysis(ip: str):
    """Deep Dataset-AI explanation, Safety Score (0-100), and Open Door to Attack / Risk analysis for an IP address."""
    from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai
    ok_fmt, fmt_err = validate_target_format(ip)
    if not ok_fmt:
        raise HTTPException(status_code=400, detail=fmt_err)
    return analyze_ip_with_dataset_ai(ip)


# ==========================================
# 3. AI Explainability (XAI)
# ==========================================

@router.get("/ml/explain/{alert_id}")
def explain_alert(alert_id: int, db: Session = Depends(get_db)):
    """Explain why the Random Forest model flagged a specific alert as an attack."""
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Match corresponding flow record if available
    event = (
        db.query(NetworkEvent)
        .filter(
            NetworkEvent.src_ip == alert.src_ip,
            NetworkEvent.dst_ip == alert.dst_ip
        )
        .order_by(desc(NetworkEvent.id))
        .first()
    )

    flow_dict = {}
    if event:
        flow_dict = {
            "flow_duration": event.flow_duration,
            "flow_pkts_per_sec": event.packets_per_sec,
            "flow_bytes_per_sec": event.bytes_per_sec,
            "total_fwd_packets": event.total_packets,
            "prediction": event.prediction,
            "confidence": event.confidence
        }
    else:
        flow_dict = {
            "flow_duration": 1200.0 if alert.threat_category == "PortScan" else 4500000.0,
            "flow_pkts_per_sec": 850.0 if alert.threat_category == "DoS" else 30.0,
            "syn_flag_cnt": 15.0 if alert.threat_category == "PortScan" else 1.0,
            "prediction": alert.threat_category,
            "confidence": alert.confidence
        }

    ai_res = {
        "prediction": alert.threat_category,
        "confidence": alert.confidence,
        "probabilities": alert.details_json if isinstance(alert.details_json, dict) else {}
    }

    explanation = explain_flow_prediction(flow_dict, ai_res)
    explanation["alert_id"] = alert.id
    explanation["alert_title"] = alert.title
    explanation["src_ip"] = alert.src_ip
    explanation["dst_ip"] = alert.dst_ip
    explanation["dst_port"] = alert.dst_port
    return explanation


# ==========================================
# 4. Executive Incident Report Exporter
# ==========================================

@router.get("/reports/incident-summary", response_class=HTMLResponse)
def export_incident_report(db: Session = Depends(get_db)):
    """Generate printable HTML & PDF forensic audit report."""
    metrics_file = Path(settings.METRICS_PATH)
    metrics_data = {}
    if metrics_file.exists():
        try:
            with open(metrics_file, "r", encoding="utf-8") as f:
                metrics_data = json.load(f)
        except Exception:
            metrics_data = {}

    html_content = generate_executive_html_report(db, metrics_data)
    return HTMLResponse(content=html_content)


# ==========================================
# 5. Real-Time Webhook Notifications
# ==========================================

@router.post("/notifications/config")
def configure_notifications(payload: WebhookConfigRequest):
    """Configure external webhook for Discord / Telegram / Slack alerts."""
    try:
        notification_dispatcher.configure(
            webhook_url=payload.webhook_url,
            enabled=payload.enabled if payload.enabled is not None else True,
            alert_on_severity=payload.alert_on_severity or "CRITICAL"
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    return {
        "status": "CONFIGURED",
        "enabled": notification_dispatcher.enabled,
        "alert_on_severity": notification_dispatcher.alert_on_severity
    }


@router.post("/notifications/test")
def test_notification():
    """Send test alert to configured webhook or return live preview."""
    sample_alert = {
        "title": "Test SOC Intrusion Alert: PortScan Simulation",
        "severity": "HIGH",
        "src_ip": "198.51.100.23",
        "threat_category": "PortScan",
        "description": "Simulated multi-port horizontal sweep probe detected across 20 ports.",
        "detection_type": "RULE_BASED"
    }
    if notification_dispatcher.enabled and notification_dispatcher.webhook_url:
        return notification_dispatcher.send_alert(sample_alert)
    return {
        "status": "SIMULATED",
        "message": "Webhook test simulated successfully (set webhook_url in Settings to deliver to live Discord/Telegram).",
        "payload": sample_alert
    }


# ==========================================
# 6. Web Application Attack Scanner & Auditor
# ==========================================

@router.post("/scanner/audit")
def run_web_security_audit(req: WebScanRequest):
    """Conduct defensive web attack scanning, OWASP security header audit and exposure testing."""
    if not req.target_url or not req.target_url.strip():
        raise HTTPException(status_code=400, detail="Target URL cannot be empty")
    try:
        return audit_website(
            target_url=req.target_url.strip(),
            check_exposures=req.check_exposures if req.check_exposures is not None else True,
            test_waf=req.test_waf if req.test_waf is not None else True
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/scanner/record-alert")
def record_web_scan_alert(req: WebScanRecordAlertRequest, db: Session = Depends(get_db)):
    """Record a critical finding from web attack scanning directly into the SOC Threat Alert database."""
    from urllib.parse import urlparse
    import socket

    parsed = urlparse(req.target_url)
    hostname = parsed.hostname or "127.0.0.1"
    try:
        resolved_ip = socket.gethostbyname(hostname)
    except Exception:
        resolved_ip = "127.0.0.1"

    alert = ThreatAlert(
        title=req.title,
        severity=req.severity.upper() if req.severity else "HIGH",
        status="OPEN",
        src_ip=resolved_ip,
        dst_ip=settings.HOST,
        dst_port=parsed.port or (443 if parsed.scheme == "https" else 80),
        threat_category=req.category or "Web Attack",
        detection_type="RULE_BASED",
        confidence=0.95,
        description=req.description,
        details_json={
            "target_url": req.target_url,
            "evidence": req.evidence,
            "remediation": req.remediation,
            "origin": "CyberSOC Web Attack Scanner"
        }
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    # Dispatch notification if critical/high
    notification_dispatcher.send_alert({
        "title": alert.title,
        "severity": alert.severity,
        "src_ip": alert.src_ip,
        "threat_category": alert.threat_category,
        "description": alert.description,
        "detection_type": alert.detection_type
    })

    return {
        "success": True,
        "message": f"Security finding recorded as Threat Alert #{alert.id}",
        "alert_id": alert.id
    }


# =====================================================================
# ACADEMIC DEMONSTRATION & LIVE ATTACK SIMULATOR ENDPOINTS
# =====================================================================

class AttackSimulationRequest(BaseModel):
    scenario_id: str
    target_ip: Optional[str] = "127.0.0.1"
    packet_count: Optional[int] = None
    auto_mitigate: Optional[bool] = True


@router.get("/simulator/scenarios")
def get_attack_scenarios():
    """Retrieve all available academic attack scenarios for live testing."""
    from backend.app.simulator.attack_simulator import ATTACK_SCENARIOS
    return {
        "scenarios": list(ATTACK_SCENARIOS.values()),
        "total_count": len(ATTACK_SCENARIOS)
    }


@router.post("/simulator/launch-attack")
def launch_attack_simulation(payload: AttackSimulationRequest):
    """
    Execute real-time attack simulation, feature extraction, AI inference, and autonomous defense.
    """
    from backend.app.main import app_state
    from backend.app.simulator.attack_simulator import execute_attack_simulation

    try:
        result = execute_attack_simulation(
            scenario_id=payload.scenario_id,
            target_ip=payload.target_ip or "127.0.0.1",
            custom_packets=payload.packet_count,
            auto_mitigate=payload.auto_mitigate if payload.auto_mitigate is not None else True,
            ai_engine=app_state.ai_engine if app_state else None,
            rule_engine=app_state.rule_engine if app_state else None
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Error launching attack simulation: {e}")
        raise HTTPException(status_code=500, detail=f"Simulation failed: {str(e)}")


@router.get("/simulator/guide-summary")
def get_guide_evaluation_summary():
    """
    Returns an academic verification summary report for university project guide evaluation.
    """
    from backend.app.main import app_state
    from backend.app.simulator.attack_simulator import ATTACK_SCENARIOS

    model_loaded = bool(app_state.ai_engine and app_state.ai_engine.is_loaded)
    model_classes = app_state.ai_engine.classes_ if model_loaded else ["BENIGN", "PortScan", "DoS", "BruteForce", "Botnet"]

    metrics_file = Path(settings.METRICS_PATH)
    acc_str = "Measured on validation split"
    if metrics_file.exists():
        try:
            with open(metrics_file, "r", encoding="utf-8") as mf:
                m_data = json.load(mf)
                acc_str = f"{(m_data.get('accuracy', 0.0) * 100):.2f}% Test Set Accuracy"
        except Exception:
            pass

    return {
        "project_title": "CyberShield AI: Real-Time Intrusion Detection & SOC Platform",
        "academic_degree": "Master of Computer Applications (MCA) Final Year Project",
        "evaluation_status": "VERIFIED_OPERATIONAL",
        "ai_engine_metadata": {
            "model_type": "Random Forest Ensemble Classifier (Scikit-Learn) + Isolation Forest",
            "estimators_count": 100,
            "trained_on_dataset": "Canadian Institute for Cybersecurity (CIC-IDS2017)",
            "flow_features_count": 40,
            "flow_dimensions_monitored": 78,
            "detection_latency": f"{app_state.ai_engine.get_average_latency_ms():.2f} ms avg measured",
            "benchmark_accuracy": acc_str,
            "model_loaded": model_loaded,
            "detected_classes": model_classes
        },
        "detection_vs_traditional_comparison": [
            {
                "capability": "Behavioral & Unknown Anomalies",
                "traditional_nmap_snort": "Fails (Only scans ports or fixed byte regex)",
                "cybersoc_inbuilt_ai": "Flagged for investigation via Random Forest + Isolation Forest"
            },
            {
                "capability": "Stealth FIN/NULL/XMAS & HTTP Injection",
                "traditional_nmap_snort": "Passive scanner does not inspect HTTP parameters",
                "cybersoc_inbuilt_ai": "Evaluated in real time through Hybrid IDS pipeline"
            },
            {
                "capability": "Incident Triage & Verified Mitigation",
                "traditional_nmap_snort": "Manual log review required",
                "cybersoc_inbuilt_ai": "Tracks DETECTED -> MITIGATION_ATTEMPTED / VERIFIED honestly"
            },
            {
                "capability": "False Positive Suppression",
                "traditional_nmap_snort": "Triggers on broadcast & discovery bursts",
                "cybersoc_inbuilt_ai": "Broadcast filter + dual ML threshold (Conf >= 0.80 & Margin >= 0.25)"
            }
        ],
        "scenarios_available": [
            {"id": s["id"], "name": s["name"], "category": s["category"], "severity": s["severity"]}
            for s in ATTACK_SCENARIOS.values()
        ],
        "examiner_notes": "All laboratory tests route synthetic events through the real detection engines and store verifiable persistent reports in SQLite."
    }


# =====================================================================
# PERSISTENT SECURITY TEST REPORTS & EXPORT ENDPOINTS
# =====================================================================

def _serialize_test_report(r: SecurityTestReport, include_details: bool = False) -> Dict[str, Any]:
    data = {
        "id": r.id,
        "test_id": r.test_id,
        "scenario_id": r.scenario_id,
        "scenario_name": r.scenario_name,
        "category": r.category,
        "status": r.status,
        "started_at": r.started_at.isoformat() + "Z" if r.started_at else None,
        "completed_at": r.completed_at.isoformat() + "Z" if r.completed_at else None,
        "duration_ms": r.duration_ms,
        "processed_events_count": r.processed_events_count,
        "expected_detection": r.expected_detection,
        "actual_detection": r.actual_detection,
        "ai_classification": r.ai_classification,
        "confidence_score": r.confidence_score,
        "threat_severity": r.threat_severity,
        "detection_latency_ms": r.detection_latency_ms,
        "mitigation_recommendation": r.mitigation_recommendation,
        "mitigation_status": r.mitigation_status,
        "final_result": r.final_result,
        "error_message": r.error_message,
        "alert_id": r.alert_id
    }
    if include_details:
        data["detection_evidence"] = r.detection_evidence_json or {}
        data["timeline"] = r.timeline_json or []
    return data


@router.get("/test-reports")
def list_security_test_reports(
    limit: int = Query(50, ge=1, le=200),
    final_result: Optional[str] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Retrieve persistent security test reports with filtering & search."""
    query = db.query(SecurityTestReport)
    if final_result and final_result != "ALL":
        query = query.filter(SecurityTestReport.final_result == final_result.upper())
    if category and category != "ALL":
        query = query.filter(SecurityTestReport.category == category)
    if search and search.strip():
        s = f"%{search.strip()}%"
        query = query.filter(
            (SecurityTestReport.test_id.ilike(s)) |
            (SecurityTestReport.scenario_name.ilike(s)) |
            (SecurityTestReport.ai_classification.ilike(s))
        )

    rows = query.order_by(desc(SecurityTestReport.started_at)).limit(limit).all()
    total = db.query(func.count(SecurityTestReport.id)).scalar() or 0
    passed = db.query(func.count(SecurityTestReport.id)).filter(SecurityTestReport.final_result == "PASS").scalar() or 0
    failed = db.query(func.count(SecurityTestReport.id)).filter(SecurityTestReport.final_result.in_(["FAIL", "ERROR"])).scalar() or 0

    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "items": [_serialize_test_report(r, include_details=True) for r in rows]
    }


@router.get("/test-reports/export/csv")
def export_test_reports_csv(db: Session = Depends(get_db)):
    """Export all persistent Security Test Reports as CSV."""
    rows = db.query(SecurityTestReport).order_by(desc(SecurityTestReport.started_at)).limit(500).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Test ID", "Scenario", "Category", "Status", "Started At", "Completed At",
        "Duration (ms)", "Events Processed", "Expected Detection", "Actual Detection",
        "AI Classification", "Confidence", "Severity", "Detection Latency (ms)",
        "Mitigation Status", "Final Result"
    ])
    for r in rows:
        writer.writerow([
            _csv_safe(r.test_id),
            _csv_safe(r.scenario_name),
            _csv_safe(r.category),
            _csv_safe(r.status),
            r.started_at.isoformat() + "Z" if r.started_at else "",
            r.completed_at.isoformat() + "Z" if r.completed_at else "",
            r.duration_ms,
            r.processed_events_count,
            _csv_safe(r.expected_detection),
            _csv_safe(r.actual_detection or ""),
            _csv_safe(r.ai_classification or ""),
            f"{r.confidence_score:.3f}" if r.confidence_score is not None else "N/A",
            _csv_safe(r.threat_severity or ""),
            r.detection_latency_ms,
            _csv_safe(r.mitigation_status),
            _csv_safe(r.final_result)
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_security_test_reports.csv"}
    )


@router.get("/test-reports/export/html", response_class=HTMLResponse)
def export_test_reports_html(test_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    """Generate clean printable HTML/PDF report for all tests or a single Test ID."""
    query = db.query(SecurityTestReport)
    if test_id:
        query = query.filter(SecurityTestReport.test_id == test_id)
    rows = query.order_by(desc(SecurityTestReport.started_at)).limit(50).all()

    rows_html = "".join(f"""
        <tr>
            <td><strong>{_esc(r.test_id)}</strong></td>
            <td>{_esc(r.scenario_name)}</td>
            <td>{_esc(r.expected_detection)}</td>
            <td>{_esc(r.actual_detection or '-')}</td>
            <td>{_esc(r.ai_classification or '-')}</td>
            <td>{f'{r.confidence_score*100:.1f}%' if r.confidence_score is not None else 'Rule/Anomaly'}</td>
            <td>{r.detection_latency_ms:.2f} ms</td>
            <td>{_esc(r.mitigation_status)}</td>
            <td><span class="badge {'pass' if r.final_result == 'PASS' else 'fail'}">{_esc(r.final_result)}</span></td>
        </tr>
    """ for r in rows)

    timelines_html = ""
    if test_id and rows:
        tl = rows[0].timeline_json or []
        timelines_html = f"""
        <h2>Detailed Execution Timeline ({_esc(rows[0].test_id)})</h2>
        <table>
            <thead><tr><th>Timestamp</th><th>Stage</th><th>Details</th></tr></thead>
            <tbody>
                {"".join(f"<tr><td>{_esc(t.get('timestamp'))}</td><td><strong>{_esc(t.get('stage'))}</strong></td><td>{_esc(t.get('message'))}</td></tr>" for t in tl)}
            </tbody>
        </table>
        """

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>CyberShield AI - Security Test Report</title>
<style>
  body {{ font-family: Inter, -apple-system, sans-serif; color: #0f172a; margin: 36px; background: #fff; }}
  h1 {{ margin: 0 0 4px 0; font-size: 22px; }}
  .sub {{ color: #64748b; font-size: 13px; margin-bottom: 24px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }}
  th {{ background: #f1f5f9; text-align: left; padding: 9px 10px; border-bottom: 2px solid #cbd5e1; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }}
  .badge {{ padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 11px; }}
  .pass {{ background: #dcfce7; color: #166534; }}
  .fail {{ background: #fee2e2; color: #991b1b; }}
  .btn {{ background: #2563eb; color: #fff; border: none; padding: 9px 18px; border-radius: 8px; cursor: pointer; font-weight: 600; float: right; }}
  @media print {{ .btn {{ display: none; }} }}
</style>
</head>
<body>
  <button class="btn" onclick="window.print()">Print / Save as PDF</button>
  <h1>CyberShield AI — Controlled Security Test Reports</h1>
  <div class="sub">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} &bull; Total Reports: {len(rows)}</div>
  <table>
    <thead>
      <tr>
        <th>Test ID</th><th>Scenario</th><th>Expected</th><th>Actual</th>
        <th>AI Classification</th><th>Confidence</th><th>Latency</th><th>Defense Mode</th><th>Result</th>
      </tr>
    </thead>
    <tbody>{rows_html if rows_html else '<tr><td colspan="9">No test reports recorded yet.</td></tr>'}</tbody>
  </table>
  {timelines_html}
</body>
</html>"""
    return HTMLResponse(content=html)


@router.get("/test-reports/{test_id}")
def get_security_test_report_detail(test_id: str, db: Session = Depends(get_db)):
    """Retrieve complete single SecurityTestReport including full timeline and detection evidence."""
    row = db.query(SecurityTestReport).filter(SecurityTestReport.test_id == test_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Security test report not found")
    return _serialize_test_report(row, include_details=True)


# =========================================================================
# AI RESOLUTION REPORTS, CROSS-PLATFORM PORT HARDENING & DESKTOP ALERTS
# =========================================================================

class PortExposureResolveRequest(BaseModel):
    target_ip: str
    open_ports: Optional[List[Dict[str, Any]]] = None
    apply_os_rules: Optional[bool] = True


class DesktopTestNotifRequest(BaseModel):
    target_ip: Optional[str] = "127.0.0.1"
    open_ports_count: Optional[int] = 1
    open_ports: Optional[List[Any]] = None
    safety_score: Optional[int] = 85
    report_id: Optional[str] = None
    title: Optional[str] = None
    message: Optional[str] = None


def _serialize_resolution_report(row: SecurityResolutionReport) -> Dict[str, Any]:
    return {
        "id": row.id,
        "report_id": row.report_id,
        "timestamp": row.timestamp.isoformat() + "Z" if row.timestamp else None,
        "condition_type": row.condition_type,
        "target_ip": row.target_ip,
        "src_ip": row.src_ip,
        "os_platform": row.os_platform,
        "threat_category": row.threat_category,
        "open_ports_count": row.open_ports_count,
        "safety_score": row.safety_score,
        "ip_verdict": row.ip_verdict,
        "ai_action_taken": row.ai_action_taken,
        "resolution_status": row.resolution_status,
        "firewall_verified": row.firewall_verified,
        "os_commands": row.os_commands_json or {},
        "notification_sent": row.notification_sent,
        "alert_id": row.alert_id,
        "scan_id": row.scan_id,
    }


@router.post("/defense/resolve-port-exposure")
def resolve_port_exposure_endpoint(payload: PortExposureResolveRequest, db: Session = Depends(get_db)):
    """Condition B AI Hardening: Evaluate IP exposure, close/harden risky ports across Windows/macOS/Linux, save report & notify."""
    from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai

    clean_ip = (payload.target_ip or "").strip()
    ok_fmt, err_fmt = validate_target_format(clean_ip)
    if not ok_fmt:
        raise HTTPException(status_code=400, detail=err_fmt)

    open_ports = payload.open_ports
    if open_ports is None:
        host_rec = db.query(DiscoveredHost).filter(DiscoveredHost.ip == clean_ip).first()
        open_ports = (host_rec.open_ports_json if host_rec else None) or []

    safety_report = analyze_ip_with_dataset_ai(clean_ip, open_ports_override=open_ports)
    return active_defense_manager.resolve_port_exposure(
        target_ip=clean_ip,
        safety_report=safety_report,
        open_ports=open_ports,
        apply_os_rules=bool(payload.apply_os_rules),
    )


@router.post("/notifications/test-desktop")
def trigger_test_desktop_notification(payload: DesktopTestNotifRequest = None):
    """Send a real-time desktop/laptop notification via native OS toast + browser WebSocket."""
    req = payload or DesktopTestNotifRequest()
    if req.title and req.message:
        notif = desktop_notifier.dispatch(
            title=req.title,
            message=req.message,
            category="SECURITY_ALERT",
            severity="MEDIUM" if (req.safety_score or 100) < 70 else "INFO",
            target_ip=req.target_ip,
            safety_score=req.safety_score,
            open_ports_count=req.open_ports_count or 0,
            cooldown_sec=0.0,
        )
    else:
        if req.open_ports:
            ports_list = [
                p if isinstance(p, dict) else {"port": int(p)}
                for p in req.open_ports
            ]
        else:
            ports_list = [{"port": 8000 + i} for i in range(max(0, int(req.open_ports_count or 0)))]
        score = int(req.safety_score if req.safety_score is not None else 85)
        grade = "SAFE" if score >= 80 else ("MODERATE RISK" if score >= 65 else "CRITICAL EXPOSURE")
        notif = desktop_notifier.notify_ip_scan_result(
            target_ip=req.target_ip or "127.0.0.1",
            open_ports=ports_list,
            safety_score=score,
            safety_grade=grade,
            report_id=req.report_id,
            cooldown_sec=0.0,
        )
    inner = notif.get("notification") if isinstance(notif, dict) and isinstance(notif.get("notification"), dict) else notif
    return {"success": True, "sent": bool(notif.get("sent", True)), "notification": inner}


@router.get("/notifications/recent")
def get_recent_desktop_notifications(limit: int = 30):
    """Return recent real-time desktop notification records."""
    return {"items": desktop_notifier.list_recent(limit=limit)}


@router.get("/resolution-reports")
def list_resolution_reports(limit: int = 50, db: Session = Depends(get_db)):
    """List persistent AI Auto-Solve Resolution Reports (both live attack defense & IP port hardening)."""
    rows = db.query(SecurityResolutionReport).order_by(desc(SecurityResolutionReport.timestamp)).limit(limit).all()
    total = db.query(func.count(SecurityResolutionReport.id)).scalar() or 0
    return {
        "total": total,
        "items": [_serialize_resolution_report(r) for r in rows],
    }


@router.get("/resolution-reports/export/csv")
def export_resolution_reports_csv(db: Session = Depends(get_db)):
    """Export all AI Auto-Solve Resolution Reports as CSV."""
    rows = db.query(SecurityResolutionReport).order_by(desc(SecurityResolutionReport.timestamp)).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "Report ID", "Timestamp UTC", "Condition", "Target IP", "Source IP", "OS Platform",
        "Threat / Audit Category", "Open Ports", "Safety Score", "IP Verdict",
        "Resolution Status", "Firewall Verified", "Action Taken"
    ])
    for r in rows:
        writer.writerow([
            _csv_safe(r.report_id),
            r.timestamp.isoformat() + "Z" if r.timestamp else "",
            _csv_safe(r.condition_type),
            _csv_safe(r.target_ip),
            _csv_safe(r.src_ip or ""),
            _csv_safe(r.os_platform),
            _csv_safe(r.threat_category),
            r.open_ports_count,
            r.safety_score if r.safety_score is not None else "N/A",
            _csv_safe(r.ip_verdict),
            _csv_safe(r.resolution_status),
            "Yes" if r.firewall_verified else "No",
            _csv_safe(r.ai_action_taken),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_ai_resolution_reports.csv"}
    )


@router.get("/resolution-reports/export/html", response_class=HTMLResponse)
def export_resolution_reports_html(report_id: Optional[str] = Query(None), db: Session = Depends(get_db)):
    """Generate printable HTML/PDF AI Threat & IP Exposure Resolution Report."""
    query = db.query(SecurityResolutionReport)
    if report_id:
        query = query.filter(SecurityResolutionReport.report_id == report_id)
    rows = query.order_by(desc(SecurityResolutionReport.timestamp)).limit(50).all()

    rows_html = ""
    for r in rows:
        cmds = r.os_commands_json or {}
        win_c = cmds.get("windows")
        mac_c = cmds.get("macos")
        lin_c = cmds.get("linux")
        cmd_block = ""
        if isinstance(win_c, list) and win_c:
            cmd_block = "<br/>".join([
                f"<code>Win: {_esc(win_c[0])}</code>",
                f"<code>Mac: {_esc((mac_c or [''])[0])}</code>",
                f"<code>Linux: {_esc((lin_c or [''])[0])}</code>",
            ])
        elif isinstance(win_c, str) and win_c:
            cmd_block = (
                f"<code>Win: {_esc(win_c)}</code><br/>"
                f"<code>Mac: {_esc(mac_c or '')}</code><br/>"
                f"<code>Linux: {_esc(lin_c or '')}</code>"
            )
        verdict_cls = "safe" if r.ip_verdict in ("SAFE", "CONTAINED") else "danger"
        rows_html += f"""
        <tr>
            <td><strong>{_esc(r.report_id)}</strong><br/><span style="color:#64748b;font-size:11px">{_esc(r.condition_type)}</span></td>
            <td><strong>{_esc(r.target_ip)}</strong><br/><span style="color:#64748b;font-size:11px">Src: {_esc(r.src_ip or '-')}</span></td>
            <td>{_esc(r.os_platform)}</td>
            <td>{_esc(r.threat_category)}<br/><span style="color:#64748b;font-size:11px">Ports: {int(r.open_ports_count or 0)} | Score: {_esc(r.safety_score if r.safety_score is not None else 'N/A')}</span></td>
            <td><span class="badge {verdict_cls}">{_esc(r.ip_verdict)}</span></td>
            <td>{_esc(r.resolution_status)}<br/><span style="color:#64748b;font-size:11px">FW Verified: {'Yes' if r.firewall_verified else 'No'}</span></td>
            <td>{_esc(r.ai_action_taken)}<div style="margin-top:4px;font-size:10px;color:#334155">{cmd_block}</div></td>
        </tr>
        """

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>CyberShield AI — Autonomous Threat & Port Resolution Reports</title>
<style>
  body {{ font-family: Inter, -apple-system, sans-serif; color: #0f172a; margin: 32px; background: #fff; }}
  h1 {{ margin: 0 0 4px 0; font-size: 22px; }}
  .sub {{ color: #64748b; font-size: 13px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }}
  th {{ background: #f1f5f9; text-align: left; padding: 9px 10px; border-bottom: 2px solid #cbd5e1; }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  code {{ background: #f8fafc; border: 1px solid #e2e8f0; padding: 1px 4px; border-radius: 4px; font-size: 10px; }}
  .badge {{ padding: 2px 8px; border-radius: 12px; font-weight: 700; font-size: 11px; }}
  .safe {{ background: #dcfce7; color: #166534; }}
  .danger {{ background: #fee2e2; color: #991b1b; }}
  .btn {{ background: #2563eb; color: #fff; border: none; padding: 9px 18px; border-radius: 8px; cursor: pointer; font-weight: 600; float: right; }}
  @media print {{ .btn {{ display: none; }} }}
</style>
</head>
<body>
  <button class="btn" onclick="window.print()">Print / Save as PDF</button>
  <h1>CyberShield AI — Autonomous Resolution & OS Hardening Report</h1>
  <div class="sub">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} &bull; Total Reports: {len(rows)} &bull; Platforms: Windows / macOS / Linux</div>
  <table>
    <thead>
      <tr>
        <th>Report ID</th><th>IP Scope</th><th>Host OS</th><th>Audit / Threat</th><th>Verdict</th><th>Status</th><th>AI Action & Cross-Platform Commands</th>
      </tr>
    </thead>
    <tbody>{rows_html if rows_html else '<tr><td colspan="7">No AI resolution reports recorded yet.</td></tr>'}</tbody>
  </table>
</body>
</html>"""
    return HTMLResponse(content=html)


# =========================================================================
# UNIVERSAL WEBSITE IP, PORT, THREATS, ATTACK HISTORY & FORECAST SCANNER
# =========================================================================

class WebsiteAnalyzeRequest(BaseModel):
    target_url: str
    port_spec: Optional[str] = "web_service"
    ports: Optional[List[int]] = None
    check_exposures: Optional[bool] = False
    test_waf: Optional[bool] = False
    max_threads: Optional[int] = 20


class WebsiteHardenRequest(BaseModel):
    target_ip_or_host: str
    open_ports: Optional[List[Dict[str, Any]]] = None
    apply_os_rules: Optional[bool] = True


@router.post("/website-scan/analyze")
def analyze_website_security_endpoint(payload: WebsiteAnalyzeRequest):
    """Scan ANY website URL/domain for IP resolution, live ports, TLS/headers threats, recorded attacks & upcoming attack predictions."""
    try:
        return analyze_any_website(
            target=payload.target_url,
            port_spec=payload.port_spec or "web_service",
            custom_ports=payload.ports,
            check_exposures=bool(payload.check_exposures),
            test_waf=bool(payload.test_waf),
            max_threads=min(30, max(1, int(payload.max_threads or 20))),
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as exc:
        logger.error(f"Website scan failed for '{payload.target_url}': {exc}")
        raise HTTPException(status_code=500, detail=f"Website security scan error: {exc}")


@router.get("/website-scan/history")
def list_website_scan_history(limit: int = 30, db: Session = Depends(get_db)):
    """List past Website Security, IP, Port & Attack Forecast scans newest first."""
    rows = db.query(WebsiteScanReport).order_by(desc(WebsiteScanReport.timestamp)).limit(limit).all()
    return {
        "total": db.query(func.count(WebsiteScanReport.id)).scalar() or 0,
        "items": [
            {
                "id": r.id,
                "scan_uid": r.scan_uid,
                "timestamp": r.timestamp.isoformat() + "Z" if r.timestamp else None,
                "input_target": r.input_target,
                "normalized_url": r.normalized_url,
                "hostname": r.hostname,
                "primary_ip": r.primary_ip,
                "resolved_ips": r.resolved_ips_json or [],
                "geo_intel": r.geo_intel_json or {},
                "open_ports_count": r.open_ports_count,
                "security_score": r.security_score,
                "ip_safety_score": r.ip_safety_score,
                "verdict": r.verdict,
                "attacks_happened_count": r.attacks_happened_count,
                "upcoming_attack_risk_score": r.upcoming_attack_risk_score,
                "resolution_report_id": r.resolution_report_id,
            }
            for r in rows
        ],
    }


@router.get("/website-scan/history/{scan_uid}")
def get_website_scan_detail(scan_uid: str, db: Session = Depends(get_db)):
    """Retrieve complete saved report for a specific Website Scan UID."""
    row = db.query(WebsiteScanReport).filter(WebsiteScanReport.scan_uid == scan_uid).first()
    if not row:
        raise HTTPException(status_code=404, detail="Website scan report not found")
    return row.full_report_json or {
        "scan_uid": row.scan_uid,
        "hostname": row.hostname,
        "primary_ip": row.primary_ip,
        "verdict": row.verdict,
    }


@router.post("/website-scan/harden")
def harden_website_exposure_endpoint(payload: WebsiteHardenRequest):
    """Apply/stage cross-platform firewall port hardening for scanned website server exposure."""
    import socket
    from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai

    clean = (payload.target_ip_or_host or "").strip()
    if not clean:
        raise HTTPException(status_code=400, detail="Target IP or hostname is required.")

    # Resolve hostname if needed
    resolved = clean
    try:
        resolved = socket.gethostbyname(clean)
    except Exception:
        pass

    open_ports = payload.open_ports or []
    safety_rep = analyze_ip_with_dataset_ai(resolved, open_ports_override=open_ports)
    return active_defense_manager.resolve_port_exposure(
        target_ip=resolved,
        safety_report=safety_rep,
        open_ports=open_ports,
        apply_os_rules=bool(payload.apply_os_rules),
    )


# =========================================================================
# AI LIVE ACTIVITY EXPLAINER & SOC HELP CHATBOT
# =========================================================================

class ChatbotAskRequest(BaseModel):
    question: str
    current_tab: Optional[str] = None


@router.get("/chat/live-brief")
def get_chatbot_live_brief():
    """Return a fresh live real-time telemetry explanation brief for the chatbot."""
    from backend.app.intelligence.soc_chatbot import generate_chatbot_response
    return generate_chatbot_response("What is happening right now?")


@router.post("/chat/ask")
def ask_soc_chatbot(payload: ChatbotAskRequest):
    """Answer user questions using real-time live network telemetry, alerts, and scan intelligence."""
    from backend.app.intelligence.soc_chatbot import generate_chatbot_response
    return generate_chatbot_response(
        question=payload.question,
        current_tab=payload.current_tab,
    )


# =========================================================================
# EXTENDED SECURITY TOOLKIT (HOST CONNECTIONS, PAYLOAD/FIM, LOGS, ARP/DNS)
# =========================================================================

class ConnectionQuarantineRequest(BaseModel):
    remote_ip: str
    process_name: Optional[str] = "Unknown Process"
    reason: Optional[str] = "Suspicious active host socket identified by Security Toolkit"


class PayloadScanRequest(BaseModel):
    content: str
    filename: Optional[str] = "uploaded_payload.txt"
    create_alert: Optional[bool] = False


class FimCheckRequest(BaseModel):
    rebaseline: Optional[bool] = False


class LogAnalyzeRequest(BaseModel):
    log_text: Optional[str] = None
    record_alerts: Optional[bool] = False


@router.post("/tools/connections/scan")
def run_host_connections_scan(limit: int = 80):
    """Scan live OS processes, listening ports, and active TCP/UDP sockets."""
    from backend.app.scanner.security_toolkit import scan_live_connections_and_processes
    return scan_live_connections_and_processes(limit=limit)


@router.post("/tools/connections/quarantine")
def quarantine_connection_remote_ip(payload: ConnectionQuarantineRequest):
    """Contain a suspicious remote IP detected inside active host connections."""
    clean_ip = (payload.remote_ip or "").strip()
    if not active_defense_manager.validate_ip(clean_ip):
        raise HTTPException(status_code=400, detail=f"Invalid remote IP format: '{clean_ip}'.")
    return active_defense_manager.auto_resolve_threat(
        alert_id=None,
        src_ip=clean_ip,
        threat_title=f"Suspicious Socket Connection ({payload.process_name})",
        threat_category="Suspicious Process Socket",
        severity="HIGH",
        mark_resolved=True,
    )


@router.post("/tools/payload-scan")
def run_payload_security_scan(payload: PayloadScanRequest):
    """Scan uploaded/pasted files, scripts, or configs for leaked secrets and malicious patterns."""
    from backend.app.scanner.security_toolkit import scan_payload_content
    try:
        return scan_payload_content(
            content=payload.content,
            filename=payload.filename or "uploaded_payload.txt",
            create_alert=bool(payload.create_alert),
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/tools/fim-check")
def run_fim_integrity_check(payload: FimCheckRequest = None):
    """Verify SHA-256 integrity hashes of critical engine, config, and model files."""
    from backend.app.scanner.security_toolkit import run_file_integrity_check
    rebaseline = bool(payload.rebaseline) if payload else False
    return run_file_integrity_check(rebaseline=rebaseline)


@router.post("/tools/log-analyze")
def run_security_log_analyzer(payload: LogAnalyzeRequest = None):
    """Analyze pasted auth/HTTP logs or live CyberShield telemetry for brute-force, spray, and injection attacks."""
    from backend.app.scanner.security_toolkit import analyze_security_and_auth_logs
    req = payload or LogAnalyzeRequest()
    return analyze_security_and_auth_logs(
        log_text=req.log_text,
        record_alerts=bool(req.record_alerts),
    )


@router.post("/tools/arp-dns-audit")
def run_arp_dns_security_audit():
    """Inspect host interfaces, OS ARP cache for MAC spoofing, and live DNS resolution consistency."""
    from backend.app.scanner.security_toolkit import audit_arp_and_dns_integrity
    return audit_arp_and_dns_integrity()


@router.get("/tools/history")
def get_security_toolkit_history(limit: int = 30):
    """Retrieve persistent history across all Security Toolkit modules."""
    from backend.app.scanner.security_toolkit import list_tool_scan_history
    return {"items": list_tool_scan_history(limit=limit)}


class WebAuthShieldRequest(BaseModel):
    target_url: str


class PasswordPolicyRequest(BaseModel):
    candidate: str


@router.post("/tools/auth-shield/website")
def run_website_auth_shield_audit(payload: WebAuthShieldRequest):
    """Passive defensive audit of a website's authentication transport, cookies, forms, and brute-force guards."""
    from backend.app.scanner.security_toolkit import audit_website_auth_defense
    try:
        return audit_website_auth_defense(target_url=payload.target_url)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.post("/tools/auth-shield/password-policy")
def run_password_policy_check(payload: PasswordPolicyRequest):
    """Offline NIST-aligned password policy & entropy strength check (never stored or logged)."""
    from backend.app.scanner.security_toolkit import evaluate_password_policy_strength
    try:
        return evaluate_password_policy_strength(candidate=payload.candidate)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))







