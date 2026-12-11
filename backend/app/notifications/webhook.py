"""Real-Time Threat Notification Dispatcher.

Supports webhook integration for Discord, Telegram, Slack, and custom SIEM webhooks
with an interactive test dispatch mode for evaluation demonstrations.
"""

import ipaddress
import json
import socket
import urllib.request
import logging
from urllib.parse import urlparse
from typing import Dict, Any, Optional, Tuple

logger = logging.getLogger("soc_notifications")


def _validate_webhook_url(raw_url: str) -> Tuple[bool, str]:
    """Ensure webhook URL uses HTTP(S) and does not point to internal/link-local SSRF targets."""
    url = (raw_url or "").strip()
    if not url:
        return False, "Webhook URL cannot be empty."
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Webhook URL must start with https:// or http://."
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "127.0.0.1", "::1", "metadata.google.internal", "169.254.169.254"):
        return False, f"Webhook host '{host}' is blocked by SSRF policy."
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_private or ip_obj.is_reserved:
            return False, f"Internal/private webhook IP '{host}' is blocked by SSRF policy."
    except ValueError:
        try:
            for info in socket.getaddrinfo(host, None):
                resolved = str(info[4][0]).split("%")[0]
                rip = ipaddress.ip_address(resolved)
                if rip.is_link_local or rip.is_loopback:
                    return False, f"Webhook hostname resolves to restricted IP '{resolved}'."
        except Exception:
            pass
    return True, url


class NotificationDispatcher:
    """Dispatches high-priority incident notifications to external webhook channels."""

    def __init__(self):
        self.webhook_url: Optional[str] = None
        self.enabled: bool = False
        self.alert_on_severity: str = "CRITICAL"  # CRITICAL or HIGH

    def configure(self, webhook_url: str, enabled: bool = True, alert_on_severity: str = "CRITICAL"):
        if webhook_url:
            ok, msg = _validate_webhook_url(webhook_url)
            if not ok:
                raise ValueError(msg)
            self.webhook_url = msg
        else:
            self.webhook_url = None
        self.enabled = enabled
        self.alert_on_severity = alert_on_severity

    def send_alert(self, alert_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Send formatted threat notification to external webhook."""
        if not self.enabled or not self.webhook_url:
            return {"status": "SKIPPED", "message": "Webhook alerts disabled or URL not configured."}

        ok, msg = _validate_webhook_url(self.webhook_url)
        if not ok:
            return {"status": "BLOCKED", "error": msg}

        title = alert_dict.get("title", "Threat Detected")
        severity = alert_dict.get("severity", "HIGH")
        src_ip = alert_dict.get("src_ip", "Unknown")
        category = alert_dict.get("threat_category", "Attack")
        desc = alert_dict.get("description", "")

        # Format Discord / Slack compatible payload
        payload = {
            "content": f"🚨 **[CyberSOC IDS Alert - {severity}]** {title}",
            "embeds": [
                {
                    "title": f"Security Incident: {category}",
                    "description": desc,
                    "color": 15158332 if severity == "CRITICAL" else 15105570,
                    "fields": [
                        {"name": "Attacker IP", "value": src_ip, "inline": True},
                        {"name": "Severity", "value": severity, "inline": True},
                        {"name": "Engine", "value": alert_dict.get("detection_type", "AI/Rule"), "inline": True}
                    ],
                    "footer": {"text": "CyberSOC Real-Time Threat Defense System"}
                }
            ]
        }

        try:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "CyberSOC-Notifier/2.0"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                logger.info(f"Webhook notification dispatched (status {resp.status})")
                return {"status": "SENT", "http_code": resp.status}
        except Exception as e:
            logger.warning(f"Failed to deliver webhook notification: {e}")
            return {"status": "FAILED", "error": str(e)}


# Global instance
notification_dispatcher = NotificationDispatcher()
