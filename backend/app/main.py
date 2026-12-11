"""FastAPI Main Application Entry Point.

Orchestrates packet capture, flow aggregation, AI detection engine,
rule-based threat detection, SQLite persistence, and WebSocket real-time feeds.
"""

import asyncio
import logging
import time
from datetime import datetime
from typing import Optional
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from backend.app.config import settings, BASE_DIR
from backend.app.database.connection import init_db, SessionLocal
from backend.app.database.models import NetworkEvent, ThreatAlert, SystemLog
from backend.app.ml.detector import AIDetectionEngine
from backend.app.rules.rule_engine import RuleBasedDetectionEngine
from backend.app.capture.flow import FlowAggregator
from backend.app.capture.sniffer import PacketSniffer
from backend.app.api.routes import router as api_router
from backend.app.api.websockets import ws_router, ws_manager
from backend.app.defense.firewall import active_defense_manager, build_os_firewall_commands
from backend.app.notifications.webhook import notification_dispatcher
from backend.app.notifications.desktop_notifier import desktop_notifier
from backend.app.scanner.network_scanner import seed_authorized_lab_targets
from backend.app.security.middleware import CyberShieldTelemetryMiddleware

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("SOC_Core")


class SOCApplicationState:
    """Singleton holder for application services."""
    def __init__(self):
        self.ai_engine: Optional[AIDetectionEngine] = None
        self.rule_engine: Optional[RuleBasedDetectionEngine] = None
        self.flow_aggregator: Optional[FlowAggregator] = None
        self.sniffer: Optional[PacketSniffer] = None
        self.pulse_task: Optional[asyncio.Task] = None


app_state = SOCApplicationState()


def handle_completed_flow(flow_dict: dict):
    """Callback invoked when a live network flow completes or expires."""
    try:
        # 1. Run AI Inference & measure genuine detection latency
        ai_res = app_state.ai_engine.predict_flow(flow_dict)
        latency_ms = float(ai_res.get("inference_latency_ms", 0.0) or 0.0)

        # 2. Persist to Database
        db = SessionLocal()
        try:
            event_obj = NetworkEvent(
                src_ip=flow_dict.get("src_ip", "0.0.0.0"),
                dst_ip=flow_dict.get("dst_ip", "0.0.0.0"),
                src_port=int(flow_dict.get("src_port", 0)),
                dst_port=int(flow_dict.get("dst_port", 0)),
                protocol=flow_dict.get("protocol", "TCP"),
                flow_duration=float(flow_dict.get("flow_duration", 0.0)),
                total_packets=int(flow_dict.get("total_packets", 0)),
                total_bytes=int(flow_dict.get("total_bytes", 0)),
                bytes_per_sec=float(flow_dict.get("flow_bytes_per_sec", 0.0)),
                packets_per_sec=float(flow_dict.get("flow_pkts_per_sec", 0.0)),
                prediction=ai_res["prediction"],
                confidence=float(ai_res.get("confidence") or 0.0),
                is_malicious=ai_res["is_malicious"],
                severity=ai_res["severity"],
                event_source="LIVE_NETWORK",
                detection_latency_ms=latency_ms
            )
            db.add(event_obj)

            alert_dict = None
            if ai_res.get("is_threat_alert", False):
                is_unknown = bool(ai_res.get("is_unknown_anomaly", False))
                init_status = "UNDER_INVESTIGATION" if is_unknown else "DETECTED"
                mitigation_status = "NONE"
                quarantine_rule = None
                firewall_verified = False
                verification_note = "Detected by ML engine; pending analyst triage."

                src_ip = event_obj.src_ip.strip() if event_obj.src_ip else ""
                os_cmds = build_os_firewall_commands(ip=src_ip or event_obj.dst_ip, action="BLOCK")
                ip_verdict = "PROTECTED_ADVISORY"
                if active_defense_manager.ai_auto_resolve_enabled and not is_unknown and src_ip:
                    if active_defense_manager.is_protected(src_ip):
                        init_status = "MITIGATION_RECOMMENDED"
                        mitigation_status = "MITIGATION_RECOMMENDED"
                        verification_note = f"Source {src_ip} is protected infrastructure; mitigation recommended only."
                    elif active_defense_manager.validate_ip(src_ip):
                        block_res = active_defense_manager.block_ip(
                            ip=src_ip,
                            reason=f"ML Detection: {ai_res['prediction']}",
                            threat_category=ai_res["prediction"],
                            auto_blocked=True,
                            admin_user="CYBERSHIELD_ML_ENGINE"
                        )
                        firewall_verified = bool(block_res.get("firewall_verified"))
                        quarantine_rule = block_res.get("rule_name")
                        os_cmds = block_res.get("os_commands", os_cmds)
                        verification_note = block_res.get("verification_note", "")
                        if firewall_verified:
                            mitigation_status = "MITIGATION_VERIFIED"
                            init_status = "MITIGATION_VERIFIED"
                            ip_verdict = "CONTAINED"
                        else:
                            mitigation_status = "AI_CONTAINED"
                            init_status = "RESOLVED_BY_AI"
                            ip_verdict = "CONTAINED"

                details_data = {
                    "probabilities": ai_res.get("probabilities"),
                    "probability_margin": ai_res.get("probability_margin"),
                    "status": ai_res.get("status"),
                    "outlier_score": ai_res.get("feature_outlier_score"),
                    "os_commands": os_cmds,
                    "mitigation_evidence": {
                        "firewall_verified": firewall_verified,
                        "mitigation_status": mitigation_status,
                        "quarantine_rule": quarantine_rule,
                        "verification_note": verification_note
                    }
                }

                conf_str = f"{ai_res['confidence']*100:.1f}%" if ai_res.get("confidence") is not None else "Anomaly Score"
                title_prefix = "Suspicious Anomaly" if is_unknown else "AI Threat Detected"
                threat_alert = ThreatAlert(
                    title=f"{title_prefix}: {ai_res['prediction']}",
                    description=(
                        f"{ai_res.get('detection_type', 'ML')} flagged {ai_res['prediction']} ({conf_str}, latency: {latency_ms}ms) "
                        f"from {event_obj.src_ip} to {event_obj.dst_ip}:{event_obj.dst_port}."
                    ),
                    src_ip=event_obj.src_ip,
                    dst_ip=event_obj.dst_ip,
                    dst_port=event_obj.dst_port,
                    protocol=event_obj.protocol,
                    detection_type=ai_res.get("detection_type", "MACHINE_LEARNING"),
                    threat_category=ai_res["prediction"],
                    severity=ai_res["severity"],
                    confidence=ai_res.get("confidence"),
                    event_source="LIVE_NETWORK",
                    detection_latency_ms=latency_ms,
                    status=init_status,
                    mitigation_status=mitigation_status,
                    details_json=details_data
                )
                db.add(threat_alert)
                db.commit()
                db.refresh(threat_alert)

                if active_defense_manager.ai_auto_resolve_enabled and not is_unknown:
                    action_summary = f"AI resolved live {ai_res['prediction']} from {src_ip} targeting {event_obj.dst_ip}:{event_obj.dst_port}. {verification_note}"
                    rep = active_defense_manager._persist_resolution_report(
                        db=db,
                        condition_type="LIVE_THREAT_INTRUSION",
                        target_ip=event_obj.dst_ip or "127.0.0.1",
                        src_ip=src_ip,
                        threat_category=ai_res["prediction"],
                        open_ports_count=0,
                        safety_score=None,
                        ip_verdict=ip_verdict,
                        ai_action_taken=action_summary,
                        resolution_status=init_status,
                        firewall_verified=firewall_verified,
                        os_commands=os_cmds,
                        notification_sent=True,
                        alert_id=threat_alert.id,
                    )
                    desktop_notifier.notify_threat_solved(
                        src_ip=src_ip or (event_obj.dst_ip or "0.0.0.0"),
                        target_ip=event_obj.dst_ip or "127.0.0.1",
                        threat_category=ai_res["prediction"],
                        action_taken=action_summary,
                        resolution_status=init_status,
                        report_id=rep.get("report_id"),
                    )

                alert_dict = {
                    "id": threat_alert.id,
                    "timestamp": threat_alert.timestamp.isoformat() + "Z",
                    "title": threat_alert.title,
                    "description": threat_alert.description,
                    "src_ip": threat_alert.src_ip,
                    "dst_ip": threat_alert.dst_ip,
                    "dst_port": threat_alert.dst_port,
                    "protocol": threat_alert.protocol,
                    "detection_type": threat_alert.detection_type,
                    "threat_category": threat_alert.threat_category,
                    "severity": threat_alert.severity,
                    "confidence": threat_alert.confidence,
                    "event_source": "LIVE_NETWORK",
                    "detection_latency_ms": latency_ms,
                    "status": threat_alert.status,
                    "mitigation_status": threat_alert.mitigation_status,
                    "details": threat_alert.details_json
                }
            else:
                db.commit()

            db.refresh(event_obj)

            event_dict = {
                "id": event_obj.id,
                "timestamp": event_obj.timestamp.isoformat() + "Z",
                "src_ip": event_obj.src_ip,
                "dst_ip": event_obj.dst_ip,
                "src_port": event_obj.src_port,
                "dst_port": event_obj.dst_port,
                "protocol": event_obj.protocol,
                "prediction": event_obj.prediction,
                "confidence": event_obj.confidence,
                "is_malicious": event_obj.is_malicious,
                "severity": event_obj.severity,
                "event_source": "LIVE_NETWORK",
                "detection_latency_ms": latency_ms,
                "total_packets": event_obj.total_packets,
                "total_bytes": event_obj.total_bytes
            }
            ws_manager.dispatch_from_thread("NEW_EVENT", event_dict)

            if alert_dict:
                ws_manager.dispatch_from_thread("NEW_ALERT", alert_dict)
                if notification_dispatcher.enabled:
                    notification_dispatcher.send_alert(alert_dict)

        finally:
            db.close()

    except Exception as e:
        logger.error(f"Error processing completed flow: {e}")


def handle_live_packet(packet_dict: dict):
    """Callback for individual packets to evaluate fast rule-based detections."""
    if not app_state.rule_engine:
        return

    t0 = time.perf_counter()
    rule_alerts = app_state.rule_engine.evaluate_packet(packet_dict)
    rule_latency_ms = round((time.perf_counter() - t0) * 1000, 2)

    if rule_alerts:
        db = SessionLocal()
        try:
            for ra in rule_alerts:
                init_status = "DETECTED"
                mitigation_status = "NONE"
                quarantine_rule = None
                firewall_verified = False
                verification_note = "Rule trigger detected; pending mitigation review."

                src_ip = ra["src_ip"].strip() if ra.get("src_ip") else ""
                dst_ip = ra["dst_ip"].strip() if ra.get("dst_ip") else "127.0.0.1"
                threat_category = ra.get("threat_category", "PortScan" if "PORT" in ra.get("rule_name", "") else "DoS")
                os_cmds = build_os_firewall_commands(ip=src_ip or dst_ip, action="BLOCK")
                ip_verdict = "PROTECTED_ADVISORY"

                if active_defense_manager.ai_auto_resolve_enabled and src_ip:
                    if active_defense_manager.is_protected(src_ip):
                        init_status = "MITIGATION_RECOMMENDED"
                        mitigation_status = "MITIGATION_RECOMMENDED"
                        verification_note = f"Source {src_ip} is protected/local; manual verification recommended."
                    elif active_defense_manager.validate_ip(src_ip):
                        block_res = active_defense_manager.block_ip(
                            ip=src_ip,
                            reason=f"Rule Detection: {threat_category}",
                            threat_category=threat_category,
                            auto_blocked=True,
                            admin_user="CYBERSHIELD_RULE_ENGINE"
                        )
                        firewall_verified = bool(block_res.get("firewall_verified"))
                        quarantine_rule = block_res.get("rule_name")
                        os_cmds = block_res.get("os_commands", os_cmds)
                        verification_note = block_res.get("verification_note", "")
                        if firewall_verified:
                            mitigation_status = "MITIGATION_VERIFIED"
                            init_status = "MITIGATION_VERIFIED"
                            ip_verdict = "CONTAINED"
                        else:
                            mitigation_status = "AI_CONTAINED"
                            init_status = "RESOLVED_BY_AI"
                            ip_verdict = "CONTAINED"

                details = ra.get("details") or {}
                if not isinstance(details, dict):
                    details = {"raw": details}
                details["os_commands"] = os_cmds
                details["mitigation_evidence"] = {
                    "firewall_verified": firewall_verified,
                    "mitigation_status": mitigation_status,
                    "quarantine_rule": quarantine_rule,
                    "verification_note": verification_note
                }

                alert_obj = ThreatAlert(
                    title=ra["title"],
                    description=ra["description"],
                    src_ip=ra["src_ip"],
                    dst_ip=ra["dst_ip"],
                    dst_port=ra.get("dst_port"),
                    protocol=ra.get("protocol"),
                    detection_type=ra["detection_type"],
                    threat_category=threat_category,
                    severity=ra["severity"],
                    confidence=ra.get("confidence"),
                    event_source="LIVE_NETWORK",
                    detection_latency_ms=rule_latency_ms,
                    status=init_status,
                    mitigation_status=mitigation_status,
                    details_json=details
                )
                db.add(alert_obj)
                db.commit()
                db.refresh(alert_obj)

                if active_defense_manager.ai_auto_resolve_enabled:
                    action_summary = f"AI resolved rule-triggered {threat_category} from {src_ip} targeting {dst_ip}. {verification_note}"
                    rep = active_defense_manager._persist_resolution_report(
                        db=db,
                        condition_type="LIVE_THREAT_INTRUSION",
                        target_ip=dst_ip,
                        src_ip=src_ip,
                        threat_category=threat_category,
                        open_ports_count=0,
                        safety_score=None,
                        ip_verdict=ip_verdict,
                        ai_action_taken=action_summary,
                        resolution_status=init_status,
                        firewall_verified=firewall_verified,
                        os_commands=os_cmds,
                        notification_sent=True,
                        alert_id=alert_obj.id,
                    )
                    desktop_notifier.notify_threat_solved(
                        src_ip=src_ip or dst_ip,
                        target_ip=dst_ip,
                        threat_category=threat_category,
                        action_taken=action_summary,
                        resolution_status=init_status,
                        report_id=rep.get("report_id"),
                    )

                alert_dict = {
                    "id": alert_obj.id,
                    "timestamp": alert_obj.timestamp.isoformat() + "Z",
                    "title": alert_obj.title,
                    "description": alert_obj.description,
                    "src_ip": alert_obj.src_ip,
                    "dst_ip": alert_obj.dst_ip,
                    "dst_port": alert_obj.dst_port,
                    "protocol": alert_obj.protocol,
                    "detection_type": alert_obj.detection_type,
                    "threat_category": alert_obj.threat_category,
                    "severity": alert_obj.severity,
                    "confidence": alert_obj.confidence,
                    "event_source": "LIVE_NETWORK",
                    "detection_latency_ms": rule_latency_ms,
                    "status": alert_obj.status,
                    "mitigation_status": alert_obj.mitigation_status,
                    "details": alert_obj.details_json
                }
                ws_manager.dispatch_from_thread("NEW_ALERT", alert_dict)
                if notification_dispatcher.enabled:
                    notification_dispatcher.send_alert(alert_dict)
        finally:
            db.close()


async def traffic_pulse_broadcaster():
    """Broadcasts 1-second pulse telemetry with UTC ISO timestamps for live charts and status sync."""
    prev_packets = 0
    prev_bytes = 0

    while True:
        await asyncio.sleep(1.0)
        if app_state.sniffer:
            metrics = app_state.sniffer.get_metrics()
            curr_packets = metrics["total_packets"]
            curr_bytes = metrics["total_bytes"]

            pps = max(0, curr_packets - prev_packets)
            bps = max(0, curr_bytes - prev_bytes)

            prev_packets = curr_packets
            prev_bytes = curr_bytes

            avg_latency = app_state.ai_engine.get_average_latency_ms() if app_state.ai_engine else 0.0

            pulse_data = {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "display_time": time.strftime("%H:%M:%S"),
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "total_packets": curr_packets,
                "total_bytes": curr_bytes,
                "interface": metrics.get("interface_display", metrics.get("interface", "DEFAULT")),
                "interface_display": metrics.get("interface_display", metrics.get("interface", "DEFAULT")),
                "interface_id": metrics.get("interface", "DEFAULT"),
                "is_running": metrics.get("is_running", True),
                "active_flows": metrics["active_flows"],
                "completed_flows": metrics["completed_flows"],
                "tcp_packets": metrics["tcp_packets"],
                "udp_packets": metrics["udp_packets"],
                "icmp_packets": metrics["icmp_packets"],
                "avg_detection_latency_ms": avg_latency,
                "ai_model_loaded": bool(app_state.ai_engine and app_state.ai_engine.is_loaded),
                "ws_health": ws_manager.get_health()
            }
            await ws_manager.broadcast_json({
                "type": "TRAFFIC_PULSE",
                "data": pulse_data
            })


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan setup and teardown."""
    logger.info("Initializing SOC Detection Engine and Database...")
    init_db()

    # Seed Authorized Lab Targets + clean legacy broadcast & HTTPS false positives
    _seed_db = SessionLocal()
    try:
        seed_authorized_lab_targets(_seed_db)
        # Clean legacy subnet broadcast false positives (*.255, port 137/138)
        # and uncalibrated live-capture "Unknown Anomaly" false-positive floods
        deleted_fp = _seed_db.query(ThreatAlert).filter(
            (ThreatAlert.dst_ip.like("%.255"))
            | (ThreatAlert.dst_port.in_([137, 138]))
            | (
                (ThreatAlert.event_source == "LIVE_NETWORK")
                & (ThreatAlert.threat_category == "Unknown Anomaly")
                & (ThreatAlert.status == "UNDER_INVESTIGATION")
            )
        ).delete(synchronize_session=False)
        if deleted_fp:
            logger.info(f"Removed {deleted_fp} legacy broadcast/HTTPS anomaly false-positive alerts from DB.")
            _seed_db.commit()
    finally:
        _seed_db.close()

    # Register event loop with WS manager
    loop = asyncio.get_running_loop()
    ws_manager.set_loop(loop)

    # Instantiate Engines
    app_state.ai_engine = AIDetectionEngine()
    app_state.rule_engine = RuleBasedDetectionEngine()
    app_state.flow_aggregator = FlowAggregator(
        flow_timeout=settings.FLOW_TIMEOUT,
        on_flow_complete=handle_completed_flow
    )
    app_state.sniffer = PacketSniffer(
        interface=settings.NETWORK_INTERFACE,
        flow_aggregator=app_state.flow_aggregator,
        packet_callback=handle_live_packet
    )

    # Start Sniffer Service
    app_state.sniffer.start()

    # Start live telemetry pulse task
    app_state.pulse_task = asyncio.create_task(traffic_pulse_broadcaster())

    # Log operational start
    db = SessionLocal()
    try:
        db.add(SystemLog(source="SOC_SYSTEM", level="INFO", message="CyberShield AI IDS & SOC Engine started cleanly."))
        db.commit()
    finally:
        db.close()

    logger.info("SOC Detection Engine is fully operational.")

    yield

    # Shutdown
    logger.info("Shutting down SOC Detection Services...")
    if app_state.pulse_task:
        app_state.pulse_task.cancel()
    if app_state.sniffer:
        app_state.sniffer.stop()


app = FastAPI(
    title="AI-Based SOC Intrusion Detection System",
    description="Real-time Network Threat Detection API combining Random Forest ML & Rule-Based Analytics",
    version="1.0.0",
    lifespan=lifespan
)

# CORS: strict local dashboard origins only (avoid wildcard + credentials vulnerability)
ALLOWED_LOCAL_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_LOCAL_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "Authorization"],
)

# CyberShield Real-Time Security Telemetry Middleware
app.add_middleware(CyberShieldTelemetryMiddleware)

# Register Routers
app.include_router(api_router)
app.include_router(ws_router)


@app.get("/api/health")
def health():
    return {
        "service": "AI-Based Network Intrusion Detection SOC System",
        "status": "ONLINE",
        "version": "1.0.0"
    }


# Mount frontend production build if available
frontend_dist = BASE_DIR / "frontend" / "dist"
if frontend_dist.exists():
    from fastapi.staticfiles import StaticFiles
    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")
else:
    @app.get("/")
    def root():
        return {
            "service": "AI-Based Network Intrusion Detection SOC System",
            "status": "ONLINE",
            "docs": "/docs",
            "version": "1.0.0"
        }
