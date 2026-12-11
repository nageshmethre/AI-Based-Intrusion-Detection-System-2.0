"""CyberShield Real-Time Security Telemetry Middleware.

Non-intrusively monitors incoming HTTP transactions, buffers request bodies safely,
evaluates hybrid threats, applies honest mitigation statuses, and broadcasts live SOC events.
Plaintext passwords and auth tokens are never recorded in telemetry logs.
"""

import ipaddress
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
from backend.app.database.models import SecurityEvent, ThreatAlert
from backend.app.detection.web_ids import web_threat_detector
from backend.app.defense.firewall import active_defense_manager
from backend.app.api.websockets import ws_manager

logger = logging.getLogger("CyberShield_MW")

# Endpoints excluded from heavy body buffering (static assets & long-lived streams)
BYPASS_PREFIXES = ("/assets", "/favicon.ico", "/docs", "/openapi.json", "/ws", "/api/stream")


class CyberShieldTelemetryMiddleware(BaseHTTPMiddleware):
    """Real-time HTTP telemetry collector and intrusion prevention interceptor."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        if any(path.startswith(prefix) for prefix in BYPASS_PREFIXES):
            return await call_next(request)

        t_start = time.perf_counter()
        peer_ip = request.client.host if request.client else "127.0.0.1"
        client_ip = peer_ip
        if peer_ip in ("127.0.0.1", "::1", "testclient"):
            xff = request.headers.get("X-Forwarded-For", "")
            if xff:
                candidate = xff.split(",")[0].strip()
                try:
                    ipaddress.ip_address(candidate)
                    client_ip = candidate
                except ValueError:
                    pass

        # -----------------------------------------------------------------
        # 1. ACTIVE DEFENSE HTTP APPLICATION QUARANTINE ENFORCEMENT
        # -----------------------------------------------------------------
        if active_defense_manager.is_blocked(client_ip):
            block_info = active_defense_manager.get_block_info(client_ip)
            logger.warning(f"[CYBERSHIELD IPS] Request from quarantined IP {client_ip} to {path} rejected.")
            return JSONResponse(
                status_code=403,
                content={
                    "error": "ACCESS_DENIED_CYBERSHIELD_DEFENSE",
                    "detail": "Source IP is currently quarantined due to detected malicious activity.",
                    "quarantined_ip": client_ip,
                    "reason": block_info.get("reason", "Active Threat Incident Isolation"),
                    "mitigation_status": block_info.get("mitigation_status", "MITIGATION_ATTEMPTED"),
                    "expires_at": block_info.get("expires_at", "5 minutes")
                }
            )

        # -----------------------------------------------------------------
        # 2. SAFELY BUFFER REQUEST BODY FOR THREAT INSPECTION
        # -----------------------------------------------------------------
        body_bytes = await request.body()

        async def receive() -> Message:
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = receive

        body_text = ""
        try:
            body_text = body_bytes.decode("utf-8", errors="ignore")
        except Exception:
            pass

        # Sanitize sensitive auth fields from telemetry payload snippet
        inspect_body_text = body_text
        if path in ("/api/auth/login", "/api/auth/register") and body_text:
            try:
                parsed_body = json.loads(body_text)
                if isinstance(parsed_body, dict) and "password" in parsed_body:
                    sanitized = {k: ("[REDACTED]" if "password" in k.lower() or "token" in k.lower() else v) for k, v in parsed_body.items()}
                    inspect_body_text = json.dumps(sanitized)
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
            body_text=inspect_body_text,
            headers=headers_dict
        )

        if threat_finding:
            # Separate Detection from Mitigation: attempt mitigation only if auto-resolve enabled AND not unknown anomaly
            is_unknown_anomaly = threat_finding.get("detection_engine") == "ANOMALY_DETECTION"
            incident_status = "UNDER_INVESTIGATION" if is_unknown_anomaly else "DETECTED"
            mitigation_status = "NONE"
            verification_note = "Detected and logged for investigation."
            quarantine_rule = None
            firewall_verified = False

            if active_defense_manager.ai_auto_resolve_enabled and not is_unknown_anomaly:
                if active_defense_manager.is_protected(client_ip):
                    incident_status = "MITIGATION_RECOMMENDED"
                    mitigation_status = "MITIGATION_RECOMMENDED"
                    verification_note = f"Source {client_ip} is protected (loopback/gateway); mitigation action recommended only."
                else:
                    block_res = active_defense_manager.block_ip(
                        ip=client_ip,
                        reason=f"Web IDS Detection: {threat_finding['threat_category']}",
                        threat_category=threat_finding["threat_category"],
                        auto_blocked=True,
                        admin_user="CYBERSHIELD_WEB_IDS"
                    )
                    firewall_verified = bool(block_res.get("firewall_verified"))
                    quarantine_rule = block_res.get("rule_name")
                    verification_note = block_res.get("verification_note", "")
                    if firewall_verified:
                        mitigation_status = "MITIGATION_VERIFIED"
                        incident_status = "MITIGATION_VERIFIED"
                    else:
                        mitigation_status = "AI_CONTAINED"
                        incident_status = "RESOLVED_BY_AI"

            db = SessionLocal()
            try:
                alert = ThreatAlert(
                    title=f"Web Threat: {threat_finding['title']}",
                    description=threat_finding["description"],
                    src_ip=client_ip,
                    dst_ip="127.0.0.1",
                    dst_port=8000,
                    protocol="HTTP",
                    detection_type=threat_finding.get("detection_engine", "RULE_BASED"),
                    threat_category=threat_finding["threat_category"],
                    severity=threat_finding["severity"],
                    confidence=threat_finding.get("confidence"),
                    event_source="WEB_APPLICATION",
                    detection_latency_ms=threat_finding.get("detection_latency_ms", 0.0),
                    status=incident_status,
                    mitigation_status=mitigation_status,
                    details_json={
                        "endpoint": path,
                        "method": request.method,
                        "evidence": threat_finding.get("evidence", {}),
                        "recommended_action": threat_finding.get("recommended_action"),
                        "mitigation_evidence": {
                            "firewall_verified": firewall_verified,
                            "mitigation_status": mitigation_status,
                            "quarantine_rule": quarantine_rule,
                            "verification_note": verification_note
                        }
                    }
                )
                db.add(alert)
                db.commit()
                db.refresh(alert)

                if active_defense_manager.ai_auto_resolve_enabled and not is_unknown_anomaly:
                    from backend.app.defense.firewall import build_os_firewall_commands
                    from backend.app.notifications.desktop_notifier import desktop_notifier
                    os_cmds = build_os_firewall_commands(ip=client_ip, action="BLOCK")
                    ip_verdict = "PROTECTED_ADVISORY" if active_defense_manager.is_protected(client_ip) else "CONTAINED"
                    action_summary = f"AI Web-IDS solved {threat_finding['threat_category']} targeting {path} from {client_ip}. {verification_note}"
                    rep = active_defense_manager._persist_resolution_report(
                        db=db,
                        condition_type="LIVE_THREAT_INTRUSION",
                        target_ip="127.0.0.1",
                        src_ip=client_ip,
                        threat_category=threat_finding["threat_category"],
                        open_ports_count=0,
                        safety_score=None,
                        ip_verdict=ip_verdict,
                        ai_action_taken=action_summary,
                        resolution_status=incident_status,
                        firewall_verified=firewall_verified,
                        os_commands=os_cmds,
                        notification_sent=True,
                        alert_id=alert.id,
                    )
                    desktop_notifier.notify_threat_solved(
                        src_ip=client_ip,
                        target_ip="127.0.0.1",
                        threat_category=threat_finding["threat_category"],
                        action_taken=action_summary,
                        resolution_status=incident_status,
                        report_id=rep.get("report_id"),
                    )

                ws_manager.dispatch_from_thread("NEW_ALERT", {
                    "id": alert.id,
                    "timestamp": alert.timestamp.isoformat() + "Z",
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
                    "event_source": "WEB_APPLICATION",
                    "detection_latency_ms": alert.detection_latency_ms,
                    "status": alert.status,
                    "mitigation_status": alert.mitigation_status,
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
        if path == "/api/auth/login" and response.status_code == 401:
            try:
                body_json = json.loads(body_text) if body_text else {}
                username = body_json.get("username_or_email", "unknown_user")
                bf_alert = web_threat_detector.record_auth_failure(src_ip=client_ip, username=username)
                if bf_alert:
                    db = SessionLocal()
                    try:
                        bf_status = "MITIGATION_RECOMMENDED" if active_defense_manager.is_protected(client_ip) else "DETECTED"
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
                            confidence=bf_alert.get("confidence"),
                            event_source="WEB_APPLICATION",
                            detection_latency_ms=bf_alert.get("detection_latency_ms", 0.0),
                            status=bf_status,
                            mitigation_status=bf_status,
                            details_json=bf_alert.get("evidence")
                        )
                        db.add(bf_record)
                        db.commit()
                        db.refresh(bf_record)
                        ws_manager.dispatch_from_thread("NEW_ALERT", {
                            "id": bf_record.id,
                            "timestamp": bf_record.timestamp.isoformat() + "Z",
                            "title": bf_record.title,
                            "description": bf_record.description,
                            "src_ip": client_ip,
                            "dst_ip": "127.0.0.1",
                            "dst_port": 8000,
                            "protocol": "HTTP",
                            "detection_type": "RULE_BASED",
                            "threat_category": "BruteForce",
                            "severity": "HIGH",
                            "confidence": bf_record.confidence,
                            "event_source": "WEB_APPLICATION",
                            "status": bf_record.status,
                            "mitigation_status": bf_record.mitigation_status
                        })
                    finally:
                        db.close()
            except Exception:
                pass

        # -----------------------------------------------------------------
        # 6. PERSIST TELEMETRY IN SECURITY_EVENTS & BROADCAST REAL-TIME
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
                detection_engine=threat_finding["detection_engine"] if threat_finding else "RULE_BASED",
                event_source="WEB_APPLICATION",
                confidence=threat_finding.get("confidence") if threat_finding else None
            )
            db.add(sec_ev)
            db.commit()
            db.refresh(sec_ev)

            if not path.startswith("/api/overview") and not path.startswith("/api/settings"):
                ws_manager.dispatch_from_thread("NEW_SECURITY_EVENT", {
                    "id": sec_ev.id,
                    "timestamp": sec_ev.timestamp.isoformat() + "Z",
                    "src_ip": sec_ev.src_ip,
                    "endpoint": sec_ev.endpoint,
                    "method": sec_ev.http_method,
                    "status_code": sec_ev.status_code,
                    "response_time_ms": duration_ms,
                    "is_suspicious": sec_ev.is_suspicious,
                    "threat_indicator": sec_ev.threat_indicator,
                    "event_source": "WEB_APPLICATION"
                })
        finally:
            db.close()

        response.headers["X-CyberShield-Protection"] = "Active"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        return response
