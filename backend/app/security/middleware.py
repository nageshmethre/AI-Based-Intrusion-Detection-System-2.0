"""CyberShield Real-Time Security Telemetry Middleware.

Non-intrusively monitors all incoming HTTP transactions, buffers request bodies safely,
executes hybrid threat evaluation, blocks quarantined IPs, and broadcasts live alerts to the SOC.
"""

import time
import json
import logging
from typing import Callable
from datetime import datetime
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response, JSONResponse
from starlette.types import Message

from backend.app.database.connection import SessionLocal
from backend.app.database.models import SecurityEvent, ThreatAlert, SystemLog
from backend.app.detection.web_ids import web_threat_detector
from backend.app.defense.firewall import active_defense_manager
from backend.app.api.websockets import ws_manager

logger = logging.getLogger("CyberShield_MW")

# Endpoints excluded from heavy payload analysis
BYPASS_PREFIXES = ("/assets", "/favicon.ico", "/docs", "/openapi.json")


class CyberShieldTelemetryMiddleware(BaseHTTPMiddleware):
    """Real-time HTTP telemetry collector and intrusion prevention interceptor."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        # Fast path for static assets
        if any(path.startswith(prefix) for prefix in BYPASS_PREFIXES):
            return await call_next(request)

        t_start = time.perf_counter()
        client_ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "127.0.0.1")
        if "," in client_ip:
            client_ip = client_ip.split(",")[0].strip()

        # -----------------------------------------------------------------
        # 1. ACTIVE DEFENSE QUARANTINE ENFORCEMENT
        # -----------------------------------------------------------------
        if active_defense_manager.is_blocked(client_ip):
            block_info = active_defense_manager.get_block_info(client_ip)
            logger.warning(f"[CYBERSHIELD IPS] Request from quarantined IP {client_ip} to {path} rejected.")
            return JSONResponse(
                status_code=403,
                content={
                    "error": "ACCESS_DENIED_CYBERSHIELD_DEFENSE",
                    "detail": "Host IP has been quarantined by CyberShield Autonomous AI Defender due to malicious activity.",
                    "quarantined_ip": client_ip,
                    "reason": block_info.get("reason", "Active Threat Incident Isolation"),
                    "expires_at": block_info.get("expires_at", "5 minutes")
                }
            )

        # -----------------------------------------------------------------
        # 2. SAFELY BUFFER REQUEST BODY FOR THREAT INSPECTION
        # -----------------------------------------------------------------
        body_bytes = await request.body()

        # Re-populate receive channel so downstream route handlers can still read request body
        async def receive() -> Message:
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = receive

        body_text = ""
        try:
            body_text = body_bytes.decode("utf-8", errors="ignore")
        except Exception:
            pass

        # -----------------------------------------------------------------
        # 3. HYBRID THREAT DETECTION SCAN (SQLi, XSS, Anomaly, Flood)
        # -----------------------------------------------------------------
        query_params = dict(request.query_params)
        headers_dict = dict(request.headers)

        threat_finding = web_threat_detector.evaluate_request(
            src_ip=client_ip,
            endpoint=path,
            method=request.method,
            query_params=query_params,
            body_text=body_text,
            headers=headers_dict
        )

        detected_alert_id = None
        if threat_finding:
            is_auto_resolve = active_defense_manager.ai_auto_resolve_enabled
            quarantine_rule = None

            # Autonomous Host Firewall Quarantine
            if is_auto_resolve and not active_defense_manager.is_protected(client_ip):
                block_res = active_defense_manager.block_ip(
                    ip=client_ip,
                    reason=f"CyberShield Inbuilt AI: Neutralized {threat_finding['threat_category']}",
                    threat_category=threat_finding["threat_category"],
                    auto_blocked=True,
                    admin_user="CYBERSHIELD_AI_DEFENDER"
                )
                if block_res.get("success"):
                    quarantine_rule = block_res.get("rule_name")

            # Persist Incident to ThreatAlerts table
            db = SessionLocal()
            try:
                alert = ThreatAlert(
                    title=f"Web Threat Detected: {threat_finding['title']}",
                    description=f"{threat_finding['description']} Autonomously neutralized by CyberShield Inbuilt AI Defender." if is_auto_resolve else threat_finding['description'],
                    src_ip=client_ip,
                    dst_ip="127.0.0.1",
                    dst_port=8000,
                    protocol="HTTP",
                    detection_type=threat_finding.get("detection_engine", "RULE_BASED"),
                    threat_category=threat_finding["threat_category"],
                    severity=threat_finding["severity"],
                    confidence=threat_finding["confidence"],
                    status="RESOLVED" if is_auto_resolve else "OPEN",
                    details_json={
                        "endpoint": path,
                        "method": request.method,
                        "evidence": threat_finding.get("evidence", {}),
                        "recommended_action": threat_finding.get("recommended_action"),
                        "quarantine_rule": quarantine_rule or "SAFEGUARD_PROTECTED"
                    }
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)
                detected_alert_id = alert.id

                # Broadcast live event to WebSocket SOC feeds
                ws_manager.dispatch_from_thread("NEW_ALERT", {
                    "id": alert.id,
                    "timestamp": alert.timestamp.isoformat(),
                    "title": alert.title,
                    "description": alert.description,
                    "src_ip": client_ip,
                    "dst_ip": "127.0.0.1",
                    "dst_port": 8000,
                    "protocol": "HTTP",
                    "detection_type": alert.detection_type,
                    "threat_category": alert.threat_category,
                    "severity": alert.severity,
                    "confidence": alert.confidence,
                    "status": alert.status,
                    "details": alert.details_json
                })
            finally:
                db.close()

        # -----------------------------------------------------------------
        # 4. EXECUTE DOWNSTREAM HANDLER
        # -----------------------------------------------------------------
        try:
            response = await call_next(request)
        except Exception as exc:
            logger.error(f"Handler exception: {exc}")
            response = JSONResponse(status_code=500, content={"detail": "Internal server error."})

        duration_ms = round((time.perf_counter() - t_start) * 1000, 2)

        # -----------------------------------------------------------------
        # 5. AUTHENTICATION FAILURE & BRUTE FORCE MONITORING
        # -----------------------------------------------------------------
        if path == "/api/lms/auth/login" and response.status_code == 401:
            try:
                body_json = json.loads(body_text) if body_text else {}
                username = body_json.get("username_or_email", "unknown_user")
                bf_alert = web_threat_detector.record_auth_failure(src_ip=client_ip, username=username)
                if bf_alert:
                    db = SessionLocal()
                    try:
                        bf_record = ThreatAlert(
                            title=f"Brute Force Detected: {bf_alert['title']}",
                            description=bf_alert["description"],
                            src_ip=client_ip,
                            dst_ip="127.0.0.1",
                            dst_port=8000,
                            protocol="HTTP",
                            detection_type="RULE_BASED",
                            threat_category="BruteForce",
                            severity="HIGH",
                            confidence=0.98,
                            status="RESOLVED" if active_defense_manager.ai_auto_resolve_enabled else "OPEN",
                            details_json=bf_alert.get("evidence")
                        )
                        db.add(bf_record)
                        db.commit()
                        db.refresh(bf_record)
                        ws_manager.dispatch_from_thread("NEW_ALERT", {
                            "id": bf_record.id,
                            "timestamp": datetime.utcnow().isoformat(),
                            "title": bf_record.title,
                            "description": bf_record.description,
                            "src_ip": client_ip,
                            "dst_ip": "127.0.0.1",
                            "protocol": "HTTP",
                            "threat_category": "BruteForce",
                            "severity": "HIGH",
                            "confidence": 0.98,
                            "status": bf_record.status
                        })
                    finally:
                        db.close()
            except Exception:
                pass

        # -----------------------------------------------------------------
        # 6. PERSIST TELEMETRY IN SECURITY_EVENTS TABLE
        # -----------------------------------------------------------------
        db = SessionLocal()
        try:
            sec_ev = SecurityEvent(
                src_ip=client_ip,
                endpoint=path,
                http_method=request.method,
                status_code=response.status_code,
                response_time_ms=duration_ms,
                user_agent=headers_dict.get("user-agent", "Unknown")[:250],
                payload_size=len(body_bytes),
                is_suspicious=threat_finding is not None,
                threat_indicator=threat_finding["threat_category"] if threat_finding else "NORMAL",
                detection_engine=threat_finding["detection_engine"] if threat_finding else "RULE_BASED"
            )
            db.add(sec_ev)
            db.commit()
        finally:
            db.close()

        # Add defensive headers
        response.headers["X-CyberShield-Protection"] = "Active"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"

        return response
