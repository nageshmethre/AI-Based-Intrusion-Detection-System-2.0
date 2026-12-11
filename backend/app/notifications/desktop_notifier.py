"""Cross-Platform Real-Time Laptop / Desktop Notification Dispatcher.

Delivers instant notifications across:
1. Native Desktop OS toast/alert channels (Windows WinRT Toast, macOS osascript, Linux notify-send)
2. Live WebSocket / SSE `DESKTOP_NOTIFICATION` events so the web dashboard triggers
   browser-level Desktop Notification popups and interactive toast banners.
"""

import html
import os
import platform
import re
import subprocess
import threading
import time
import logging
from datetime import datetime
from typing import Dict, Any, Optional

from backend.app.api.websockets import ws_manager

logger = logging.getLogger("DesktopNotifier")


def _sanitize_msg(text: str, max_len: int = 220) -> str:
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or ""))
    clean = clean.replace('"', "'").replace("\\", " ").strip()
    return clean[:max_len]


def _send_windows_toast(title: str, message: str):
    """Show native Windows 10/11 desktop notification via PowerShell WinRT Toast API without inline script interpolation."""
    t = _sanitize_msg(title, 90)
    m = _sanitize_msg(message, 220)
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$escTitle = [System.Security.SecurityElement]::Escape($env:CYBERSHIELD_TOAST_TITLE)
$escMsg = [System.Security.SecurityElement]::Escape($env:CYBERSHIELD_TOAST_MSG)
$template = @"
<toast>
  <visual>
    <binding template="ToastGeneric">
      <text>$escTitle</text>
      <text>$escMsg</text>
    </binding>
  </visual>
</toast>
"@
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($template)
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("CyberShield AI").Show($toast)
"""
    env = os.environ.copy()
    env["CYBERSHIELD_TOAST_TITLE"] = html.escape(t, quote=False)
    env["CYBERSHIELD_TOAST_MSG"] = html.escape(m, quote=False)
    subprocess.run(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
        capture_output=True,
        timeout=4,
        env=env,
    )


def _send_macos_notification(title: str, message: str):
    """Show native macOS desktop notification via AppleScript without command injection."""
    t = _sanitize_msg(title, 90)
    m = _sanitize_msg(message, 220)
    script = (
        'on run argv\n'
        'display notification (item 2 of argv) with title (item 1 of argv) sound name "Submarine"\n'
        'end run'
    )
    subprocess.run(["osascript", "-e", script, "--", t, m], capture_output=True, timeout=3)


def _send_linux_notification(title: str, message: str, urgency: str = "normal"):
    """Show native Linux desktop notification via notify-send."""
    t = _sanitize_msg(title, 90)
    m = _sanitize_msg(message, 220)
    subprocess.run(["notify-send", "-u", urgency, t, m], capture_output=True, timeout=3)


class DesktopNotificationService:
    """Thread-safe debounced cross-platform notification coordinator."""

    def __init__(self):
        self.os_name = platform.system()  # Windows, Darwin, Linux
        self.enabled: bool = True
        self.native_os_popup_enabled: bool = True
        self._last_sent_by_key: Dict[str, float] = {}
        self._lock = threading.Lock()
        self.recent_notifications = []

    def list_recent(self, limit: int = 30) -> list:
        """Return recent real-time desktop notification records newest first."""
        with self._lock:
            return list(self.recent_notifications[:max(1, int(limit))])

    def dispatch(
        self,
        title: str,
        message: str,
        category: str = "SECURITY_ALERT",
        severity: str = "INFO",
        target_ip: Optional[str] = None,
        safety_score: Optional[int] = None,
        open_ports_count: Optional[int] = None,
        report_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        cooldown_sec: float = 4.0,
    ) -> Dict[str, Any]:
        """Dispatch both native OS desktop notification (async) and live WebSocket notification."""
        if not self.enabled:
            return {"sent": False, "reason": "Notifications disabled"}

        now = time.time()
        key = dedup_key or f"{category}:{target_ip or 'global'}:{title[:30]}"
        with self._lock:
            last = self._last_sent_by_key.get(key, 0.0)
            if cooldown_sec > 0 and (now - last) < cooldown_sec:
                return {
                    "sent": False,
                    "debounced": True,
                    "title": title,
                    "message": message,
                    "reason": "Debounced within cooldown window",
                }
            self._last_sent_by_key[key] = now

        payload = {
            "id": f"NOTIF-{int(now * 1000)}",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "title": title,
            "message": message,
            "category": category,
            "severity": severity,
            "target_ip": target_ip,
            "safety_score": safety_score,
            "open_ports_count": open_ports_count,
            "report_id": report_id,
            "os_platform": self.os_name,
        }

        with self._lock:
            self.recent_notifications.insert(0, payload)
            self.recent_notifications = self.recent_notifications[:50]

        # 1. Always dispatch real-time WebSocket/SSE event for Browser Push & In-App Desktop Toast
        ws_manager.dispatch_from_thread("DESKTOP_NOTIFICATION", payload)

        # 2. Fire native OS desktop notification in daemon thread when not running under pytest
        is_test_env = bool(os.environ.get("PYTEST_CURRENT_TEST"))
        native_dispatched = False
        if self.native_os_popup_enabled and not is_test_env:
            native_dispatched = True

            def _bg_notify():
                try:
                    if self.os_name == "Windows":
                        _send_windows_toast(title, message)
                    elif self.os_name == "Darwin":
                        _send_macos_notification(title, message)
                    elif self.os_name == "Linux":
                        urg = "critical" if severity in ("CRITICAL", "HIGH", "DANGER") else "normal"
                        _send_linux_notification(title, message, urg)
                except Exception as exc:
                    logger.debug(f"Native desktop toast skipped ({self.os_name}): {exc}")

            threading.Thread(target=_bg_notify, daemon=True, name="DesktopToastWorker").start()

        return {
            "sent": True,
            "os_platform": self.os_name,
            "native_os_dispatched": native_dispatched,
            "websocket_dispatched": True,
            "title": payload["title"],
            "message": payload["message"],
            "report_id": payload["report_id"],
            "notification": payload,
        }

    def notify_ip_scan_result(
        self,
        target_ip: str,
        open_ports: list,
        safety_score: int,
        safety_grade: str,
        report_id: Optional[str] = None,
        cooldown_sec: float = 1.0,
    ) -> Dict[str, Any]:
        """Notify user laptop/desktop with exact open ports and Safe vs In Danger IP verdict."""
        is_danger = safety_score < 80
        status_phrase = "IN DANGER" if is_danger else "SAFE"
        port_nums = ", ".join(str(p.get("port")) for p in (open_ports or [])[:8])
        ports_desc = f"[{port_nums}]" if port_nums else "none"
        title = f"CyberShield IP Scan: {target_ip} is {status_phrase} ({safety_score}/100)"
        grade_note = f" ({safety_grade})" if safety_grade and safety_grade.upper() != status_phrase else ""
        message = (
            f"Your IP {target_ip} has {len(open_ports or [])} open port(s) {ports_desc}. "
            f"Status: {status_phrase}{grade_note}. "
            + (f"Report {report_id} saved." if report_id else "Check CyberShield AI for details.")
        )
        return self.dispatch(
            title=title,
            message=message,
            category="IP_SCAN_STATUS",
            severity="HIGH" if is_danger else "INFO",
            target_ip=target_ip,
            safety_score=safety_score,
            open_ports_count=len(open_ports or []),
            report_id=report_id,
            dedup_key=f"SCAN:{target_ip}",
            cooldown_sec=cooldown_sec,
        )

    def notify_threat_solved(
        self,
        src_ip: str,
        target_ip: str,
        threat_category: str,
        action_taken: str,
        resolution_status: str,
        report_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Notify laptop/desktop that AI detected and resolved a threat targeting the IP."""
        title = f"CyberShield AI Solved {threat_category}"
        message = (
            f"Threat on IP {target_ip} from {src_ip} resolved ({resolution_status}). "
            f"Action: {action_taken}. "
            + (f"Report {report_id} generated." if report_id else "")
        )
        return self.dispatch(
            title=title,
            message=message,
            category="THREAT_AI_SOLVED",
            severity="HIGH",
            target_ip=target_ip,
            report_id=report_id,
            dedup_key=f"SOLVE:{src_ip}:{threat_category}",
            cooldown_sec=3.0,
        )


desktop_notifier = DesktopNotificationService()
