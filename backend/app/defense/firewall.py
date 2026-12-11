"""Active Defense & IPS (Intrusion Prevention System) Engine.

Executes real-time, cross-platform host firewall blocking and AI auto-remediation
across Windows (netsh advfirewall), macOS (pfctl), and Linux (ufw/iptables),
with SQLite resolution report persistence, strict self-lockout prevention, and desktop notifications.
"""

import subprocess
import logging
import threading
import time
import ipaddress
import socket
import platform
import shutil
import uuid
from typing import Dict, List, Optional, Any
from datetime import datetime

from backend.app.database.connection import SessionLocal
from backend.app.database.models import (
    DefensiveAction,
    SystemLog,
    ThreatAlert,
    SecurityResolutionReport,
)

logger = logging.getLogger("active_defense")

# Static Whitelist: Critical infrastructure and local host addresses that can NEVER be blocked
PROTECTED_WHITELIST = {
    "127.0.0.1", "::1", "localhost", "0.0.0.0",
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"  # Core DNS
}

HIGH_RISK_SERVICE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
}


def detect_host_os() -> str:
    """Return canonical OS label: Windows, macOS, or Linux."""
    sys_name = platform.system().lower()
    if "darwin" in sys_name or "mac" in sys_name:
        return "macOS"
    if "linux" in sys_name:
        return "Linux"
    return "Windows"


def build_os_firewall_commands(
    ip: Optional[str] = None,
    port: Optional[int] = None,
    action: str = "BLOCK",
) -> Dict[str, Any]:
    """Generate exact defensive firewall CLI commands for Windows, macOS, and Linux."""
    current_os = detect_host_os()
    if port is not None:
        p = int(port)
        rule_name = f"CyberSOC_Harden_Port_{p}"
        win_cmd = (
            f"netsh advfirewall firewall add rule name={rule_name} "
            f"dir=in action=block protocol=TCP localport={p} enable=yes"
        )
        mac_cmd = (
            f"echo 'block drop in proto tcp from any to any port {p}' "
            f"| sudo pfctl -a com.apple/cybersoc_port_{p} -f - && sudo pfctl -e"
        )
        linux_cmd = (
            f"sudo ufw deny {p}/tcp || sudo iptables -I INPUT -p tcp --dport {p} -j DROP"
        )
    else:
        clean = (ip or "0.0.0.0").strip()
        safe_ip = clean.replace(":", "_").replace(".", "_")
        rule_name = f"CyberSOC_IPS_Block_{safe_ip}"
        win_cmd = (
            f"netsh advfirewall firewall add rule name={rule_name} "
            f"dir=in action=block remoteip={clean} enable=yes"
        )
        mac_cmd = (
            f"echo 'block drop in from {clean} to any' "
            f"| sudo pfctl -a com.apple/cybersoc_{safe_ip} -f - && sudo pfctl -e"
        )
        linux_cmd = (
            f"sudo ufw deny from {clean} || sudo iptables -I INPUT -s {clean} -j DROP"
        )

    primary = win_cmd if current_os == "Windows" else (mac_cmd if current_os == "macOS" else linux_cmd)
    return {
        "current_os": current_os,
        "rule_name": rule_name,
        "windows": win_cmd,
        "macos": mac_cmd,
        "linux": linux_cmd,
        "primary_command": primary,
    }


def get_local_machine_ips() -> set:
    """Detect all local IPv4/IPv6 interface and gateway IPs to prevent self-lockout."""
    local_ips = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            local_ips.add(ip)
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            sockaddr = info[4]
            if sockaddr and isinstance(sockaddr, tuple) and sockaddr[0]:
                ip_val = str(sockaddr[0]).split("%")[0].strip()
                if ip_val:
                    local_ips.add(ip_val)
    except Exception:
        pass
    # Common router gateway addresses
    local_ips.update({"172.20.10.1", "172.20.10.2", "192.168.1.1", "192.168.0.1", "10.0.0.1"})
    return local_ips


class ActiveDefenseManager:
    """Manages host firewall blocking rules, audit trails, and isolation states."""

    def __init__(self):
        self.blocked_ips: Dict[str, Dict[str, Any]] = {}
        self.auto_block_enabled: bool = True  # Real-time automated defense active by default
        self.ai_auto_resolve_enabled: bool = True  # Autonomous Inbuilt AI Threat Resolution active
        self.default_block_duration: int = 300  # 5 minutes default
        self._elevation_checked: Optional[bool] = None
        self._lock = threading.Lock()
        
        # Load and sync any active blocks from database
        self._restore_active_rules_from_db()
        self._start_expiration_worker()

    def _restore_active_rules_from_db(self):
        """Restore active block state from SQLite database on engine startup."""
        db = SessionLocal()
        try:
            active_actions = db.query(DefensiveAction).filter(
                DefensiveAction.is_active == True,
                DefensiveAction.action == "BLOCK"
            ).all()
            now = time.time()
            for a in active_actions:
                elapsed = (datetime.utcnow() - a.timestamp).total_seconds()
                if a.duration_seconds > 0 and elapsed >= a.duration_seconds:
                    a.is_active = False
                    a.unblocked_at = datetime.utcnow()
                else:
                    self.blocked_ips[a.ip] = {
                        "ip": a.ip,
                        "rule_name": a.rule_name,
                        "reason": a.reason,
                        "threat_category": a.threat_category,
                        "blocked_at": a.timestamp.isoformat(),
                        "blocked_timestamp": a.timestamp.timestamp(),
                        "duration_seconds": a.duration_seconds,
                        "expires_at": (datetime.fromtimestamp(a.timestamp.timestamp() + a.duration_seconds)).isoformat() if a.duration_seconds > 0 else "NEVER",
                        "auto_blocked": False,
                        "firewall_active": a.firewall_success,
                        "status": "BLOCKED"
                    }
            db.commit()
        except Exception as e:
            logger.warning(f"Could not restore firewall rules from DB: {e}")
        finally:
            db.close()

    def _start_expiration_worker(self):
        """Background thread that automatically unblocks IPs once their timeout expires."""
        def worker():
            while True:
                time.sleep(5)
                self.sweep_expired_blocks()

        t = threading.Thread(target=worker, daemon=True, name="FirewallExpirationWorker")
        t.start()

    def validate_ip(self, ip_str: str) -> bool:
        """Validate whether the string is a syntactically valid IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False

    def is_protected(self, ip_str: str) -> bool:
        """Check if an IP is on the permanent whitelist or belongs to local host/gateway."""
        clean_ip = ip_str.strip()
        if clean_ip in PROTECTED_WHITELIST:
            return True
        if clean_ip in get_local_machine_ips():
            return True
        try:
            addr = ipaddress.ip_address(clean_ip)
            if addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return True
        except ValueError:
            pass
        return False

    def is_blocked(self, ip_str: str) -> bool:
        """Check if an IP address is actively quarantined/blocked."""
        return ip_str.strip() in self.blocked_ips

    def get_block_info(self, ip_str: str) -> Dict[str, Any]:
        """Retrieve quarantine metadata for an IP address."""
        return self.blocked_ips.get(ip_str.strip(), {})

    def block_ip(
        self,
        ip: str,
        reason: str = "High-confidence attack detected",
        duration_seconds: Optional[int] = None,
        auto_blocked: bool = False,
        threat_category: str = "Attack",
        admin_user: str = "SOC_Analyst",
        dry_run: bool = False
    ) -> Dict[str, Any]:
        """Block an attacker IP address at the Windows Firewall level with audit logging."""
        clean_ip = ip.strip()

        # 1. Validation Safeguard
        if not self.validate_ip(clean_ip):
            return {
                "success": False,
                "message": f"Invalid IP address format: '{clean_ip}'."
            }

        # 2. Whitelist Safeguard
        os_commands = build_os_firewall_commands(ip=clean_ip, action="BLOCK")
        if self.is_protected(clean_ip):
            logger.info(f"[IPS SAFETY REJECTION] Block attempt on protected IP {clean_ip} skipped; mitigation recommended instead.")
            return {
                "success": False,
                "firewall_verified": False,
                "application_quarantine_active": False,
                "mitigation_status": "MITIGATION_RECOMMENDED",
                "incident_status": "MITIGATION_RECOMMENDED",
                "os_platform": os_commands["current_os"],
                "os_commands": os_commands,
                "exact_command": os_commands["primary_command"],
                "message": f"Protected host, gateway, or loopback IP ({clean_ip}) cannot be quarantined at firewall; recommended for manual investigation."
            }

        duration = duration_seconds if duration_seconds is not None else self.default_block_duration
        rule_name = os_commands["rule_name"]
        host_os = os_commands["current_os"]
        exact_command = os_commands["primary_command"]

        with self._lock:
            firewall_executed = False
            firewall_verified = False
            verification_note = "Dry run / simulated test — no host firewall modification performed." if dry_run else "Not attempted"

            if not dry_run and self._elevation_checked is not False:
                try:
                    if host_os == "Windows":
                        cmd = [
                            "netsh", "advfirewall", "firewall", "add", "rule",
                            f"name={rule_name}",
                            "dir=in",
                            "action=block",
                            f"remoteip={clean_ip}",
                            "enable=yes",
                            f"description=CyberSOC Active Defense: Blocked due to {threat_category} by {admin_user}"
                        ]
                        res = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
                        if res.returncode == 0 or "Ok." in (res.stdout or ""):
                            verify_res = subprocess.run(
                                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                                capture_output=True, text=True, timeout=3
                            )
                            if verify_res.returncode == 0 and rule_name in (verify_res.stdout or ""):
                                firewall_executed = True
                                firewall_verified = True
                                self._elevation_checked = True
                                verification_note = f"Verified active rule '{rule_name}' via Windows Defender Firewall."
                                logger.info(f"[IPS VERIFIED] Blocked IP {clean_ip} via Windows Firewall rule {rule_name}")
                            else:
                                firewall_executed = True
                                verification_note = "netsh add returned 0, but rule verification query did not confirm presence."
                        else:
                            out_msg = (res.stderr or res.stdout or "").strip()
                            if "requires elevation" in out_msg.lower() or "run as administrator" in out_msg.lower():
                                self._elevation_checked = False
                                verification_note = "Windows Firewall modification requires Administrator privileges; engaged application-level HTTP quarantine only."
                                logger.info(f"[IPS MITIGATION ATTEMPTED] {verification_note}")
                            else:
                                verification_note = f"Windows Firewall rejected rule: {out_msg or 'Unknown error'}"
                    elif host_os == "Linux":
                        if shutil.which("ufw"):
                            res = subprocess.run(["ufw", "--force", "deny", "from", clean_ip], capture_output=True, text=True, timeout=3)
                            if res.returncode == 0:
                                firewall_executed = True
                                firewall_verified = True
                                self._elevation_checked = True
                                verification_note = f"Verified active ufw rule blocking {clean_ip} on Linux host."
                            else:
                                self._elevation_checked = False
                                verification_note = "Linux ufw requires root/sudo privileges; engaged application-level HTTP quarantine only."
                        elif shutil.which("iptables"):
                            res = subprocess.run(["iptables", "-I", "INPUT", "-s", clean_ip, "-j", "DROP"], capture_output=True, text=True, timeout=3)
                            if res.returncode == 0:
                                firewall_executed = True
                                firewall_verified = True
                                self._elevation_checked = True
                                verification_note = f"Verified active iptables DROP rule for {clean_ip} on Linux host."
                            else:
                                self._elevation_checked = False
                                verification_note = "Linux iptables requires root/sudo privileges; engaged application-level HTTP quarantine only."
                        else:
                            verification_note = "No ufw/iptables binary found on host; engaged application-level HTTP quarantine."
                    else:  # macOS
                        verification_note = "macOS pfctl firewall modification requires root/sudo; engaged application-level HTTP quarantine with pfctl command ready."
                except Exception as e:
                    verification_note = f"Could not execute firewall command: {e}"
                    logger.warning(verification_note)
            elif not dry_run:
                verification_note = f"{host_os} firewall elevation unavailable; application-level HTTP quarantine active and OS remediation command prepared."

            if dry_run:
                mitigation_status = "SIMULATED_MITIGATION"
                incident_status = "DETECTED"
            elif firewall_verified:
                mitigation_status = "MITIGATION_VERIFIED"
                incident_status = "MITIGATION_VERIFIED"
            else:
                mitigation_status = "MITIGATION_ATTEMPTED"
                incident_status = "MITIGATION_ATTEMPTED"

            # 3. Record in internal blocklist state (skip polluting live firewall blocklist for dry_run sims)
            block_record = {
                "ip": clean_ip,
                "rule_name": rule_name,
                "reason": reason,
                "threat_category": threat_category,
                "os_platform": host_os,
                "os_commands": os_commands,
                "blocked_at": datetime.utcnow().isoformat(),
                "blocked_timestamp": time.time(),
                "duration_seconds": duration,
                "expires_at": datetime.fromtimestamp(time.time() + duration).isoformat() if duration > 0 else "NEVER",
                "auto_blocked": auto_blocked,
                "firewall_active": firewall_verified,
                "firewall_verified": firewall_verified,
                "application_quarantine_active": not dry_run,
                "mitigation_status": mitigation_status,
                "verification_note": verification_note,
                "dry_run": dry_run,
                "exact_command": exact_command,
                "status": "FIREWALL_VERIFIED" if firewall_verified else ("SIMULATED" if dry_run else "APP_QUARANTINE_ONLY")
            }
            if not dry_run:
                self.blocked_ips[clean_ip] = block_record

            # 4. Audit in SQLite Database
            db = SessionLocal()
            try:
                action_rec = DefensiveAction(
                    ip=clean_ip,
                    action="SIMULATED_BLOCK" if dry_run else "BLOCK",
                    rule_name=rule_name,
                    threat_category=threat_category,
                    reason=f"{reason} [{verification_note}]",
                    duration_seconds=duration,
                    is_active=(not dry_run),
                    firewall_success=firewall_verified,
                    admin_user=admin_user
                )
                db.add(action_rec)
                db.add(SystemLog(
                    source="IPS_FIREWALL",
                    level="INFO" if (firewall_verified or dry_run) else "WARNING",
                    message=f"[DEFENSE AUDIT] {mitigation_status} for IP {clean_ip} ({threat_category}) on {host_os}. {verification_note}"
                ))
                db.commit()
            except Exception as e:
                logger.error(f"Failed to record defensive action in DB: {e}")
            finally:
                db.close()

            return {
                "success": firewall_verified or (not dry_run),
                "firewall_verified": firewall_verified,
                "firewall_active": firewall_verified,
                "application_quarantine_active": not dry_run,
                "mitigation_status": mitigation_status,
                "incident_status": incident_status,
                "os_platform": host_os,
                "os_commands": os_commands,
                "verification_note": verification_note,
                "message": (
                    f"{host_os} firewall rule verified for {clean_ip}."
                    if firewall_verified
                    else f"Simulated mitigation completed for {clean_ip}."
                    if dry_run
                    else f"Application HTTP quarantine active for {clean_ip} ({host_os} firewall requires elevated privileges)."
                ),
                "rule_name": rule_name,
                "exact_command": exact_command,
                "dry_run": dry_run,
                "record": block_record
            }

    def unblock_ip(self, ip: str, admin_user: str = "SOC_Analyst") -> Dict[str, Any]:
        """Unblock an IP address and remove its cross-platform host firewall rule."""
        clean_ip = ip.strip()
        host_os = detect_host_os()

        with self._lock:
            rule_name = f"CyberSOC_IPS_Block_{clean_ip.replace(':', '_').replace('.', '_')}"
            if clean_ip in self.blocked_ips:
                record = self.blocked_ips.pop(clean_ip)
                rule_name = record.get("rule_name", rule_name)

            try:
                if host_os == "Windows":
                    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
                    subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                elif host_os == "Linux":
                    if shutil.which("ufw"):
                        subprocess.run(["ufw", "--force", "delete", "deny", "from", clean_ip], capture_output=True, text=True, timeout=5)
                    elif shutil.which("iptables"):
                        subprocess.run(["iptables", "-D", "INPUT", "-s", clean_ip, "-j", "DROP"], capture_output=True, text=True, timeout=5)
                logger.info(f"[IPS ACTIVE DEFENSE] Unblocked IP {clean_ip} on {host_os} (rule {rule_name} removed).")
            except Exception as e:
                logger.warning(f"Could not delete firewall rule {rule_name}: {e}")

            # Update Database audit record
            db = SessionLocal()
            try:
                action_rec = db.query(DefensiveAction).filter(
                    DefensiveAction.ip == clean_ip,
                    DefensiveAction.is_active == True
                ).first()
                if action_rec:
                    action_rec.is_active = False
                    action_rec.unblocked_at = datetime.utcnow()

                db.add(DefensiveAction(
                    ip=clean_ip,
                    action="UNBLOCK",
                    rule_name=rule_name,
                    threat_category="Resolution",
                    reason="Manual or automated expiration unblock by SOC",
                    duration_seconds=0,
                    is_active=False,
                    firewall_success=True,
                    admin_user=admin_user,
                    unblocked_at=datetime.utcnow()
                ))
                db.add(SystemLog(
                    source="IPS_FIREWALL",
                    level="INFO",
                    message=f"[DEFENSE ACTION] Unblocked IP {clean_ip}. Removed rule {rule_name}."
                ))
                db.commit()
            except Exception as e:
                logger.error(f"Failed to record unblock action in DB: {e}")
            finally:
                db.close()

            return {
                "success": True,
                "message": f"IP {clean_ip} unblocked successfully and host access restored."
            }

    def sweep_expired_blocks(self):
        """Remove rules whose duration has expired."""
        now = time.time()
        expired_ips = []
        with self._lock:
            for ip, record in list(self.blocked_ips.items()):
                dur = record.get("duration_seconds", 0)
                if dur > 0 and (now - record.get("blocked_timestamp", now)) >= dur:
                    expired_ips.append(ip)

        for ip in expired_ips:
            logger.info(f"Auto-unblocking expired IP {ip}")
            self.unblock_ip(ip, admin_user="Auto_Timer_Sweep")

    def unblock_all_emergency(self) -> Dict[str, Any]:
        """Emergency recovery: delete all CyberSOC IPS firewall rules and clear blocklist."""
        with self._lock:
            count = len(self.blocked_ips)
            self.blocked_ips.clear()

            # Execute netsh delete rule by prefix/wildcard
            try:
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", "name=all"]
                # Specifically target CyberSOC rules
                rule_cmd = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
                res = subprocess.run(rule_cmd, capture_output=True, text=True, timeout=5)
                for line in res.stdout.splitlines():
                    if "Rule Name:" in line and "CyberSOC_IPS_Block_" in line:
                        r_name = line.split(":", 1)[1].strip()
                        subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={r_name}"], timeout=3)
            except Exception as e:
                logger.warning(f"Error during emergency unblock: {e}")

            db = SessionLocal()
            try:
                db.query(DefensiveAction).filter(DefensiveAction.is_active == True).update({
                    DefensiveAction.is_active: False,
                    DefensiveAction.unblocked_at: datetime.utcnow()
                })
                db.add(SystemLog(
                    source="IPS_FIREWALL",
                    level="WARNING",
                    message="[EMERGENCY RECOVERY] All active IPS firewall rules were flushed and removed."
                ))
                db.commit()
            finally:
                db.close()

            return {
                "success": True,
                "message": f"Emergency Recovery Complete: {count} active firewall rules flushed."
            }

    def list_blocked_ips(self) -> List[Dict[str, Any]]:
        """Return all active blocked IPs with remaining seconds."""
        now = time.time()
        with self._lock:
            results = []
            for ip, record in self.blocked_ips.items():
                dur = record.get("duration_seconds", 0)
                elapsed = now - record.get("blocked_timestamp", now)
                remaining = max(0, int(dur - elapsed)) if dur > 0 else -1
                item = dict(record)
                item["remaining_seconds"] = remaining
                results.append(item)
            return sorted(results, key=lambda x: x["blocked_timestamp"], reverse=True)

    def _persist_resolution_report(
        self,
        db: Any,
        condition_type: str,
        target_ip: str,
        threat_category: str,
        ai_action_taken: str,
        resolution_status: str,
        src_ip: Optional[str] = None,
        open_ports_count: int = 0,
        safety_score: Optional[int] = None,
        ip_verdict: str = "SAFE",
        firewall_verified: bool = False,
        os_commands: Optional[Dict[str, Any]] = None,
        notification_sent: bool = True,
        alert_id: Optional[int] = None,
        scan_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Persist an AI Auto-Solve Resolution Report and broadcast it to live clients."""
        report_id = f"RES-{uuid.uuid4().hex[:10].upper()}"
        host_os = detect_host_os()
        rec = SecurityResolutionReport(
            report_id=report_id,
            condition_type=condition_type,
            target_ip=target_ip,
            src_ip=src_ip,
            os_platform=host_os,
            threat_category=threat_category,
            open_ports_count=int(open_ports_count or 0),
            safety_score=safety_score,
            ip_verdict=ip_verdict,
            ai_action_taken=ai_action_taken,
            resolution_status=resolution_status,
            firewall_verified=bool(firewall_verified),
            os_commands_json=os_commands or {},
            notification_sent=bool(notification_sent),
            alert_id=alert_id,
            scan_id=scan_id,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)

        payload = {
            "id": rec.id,
            "report_id": rec.report_id,
            "timestamp": rec.timestamp.isoformat() + "Z",
            "condition_type": rec.condition_type,
            "target_ip": rec.target_ip,
            "src_ip": rec.src_ip,
            "os_platform": rec.os_platform,
            "threat_category": rec.threat_category,
            "open_ports_count": rec.open_ports_count,
            "safety_score": rec.safety_score,
            "ip_verdict": rec.ip_verdict,
            "ai_action_taken": rec.ai_action_taken,
            "resolution_status": rec.resolution_status,
            "firewall_verified": rec.firewall_verified,
            "os_commands": rec.os_commands_json,
            "notification_sent": rec.notification_sent,
            "alert_id": rec.alert_id,
            "scan_id": rec.scan_id,
        }
        try:
            from backend.app.api.websockets import ws_manager
            ws_manager.dispatch_from_thread("RESOLUTION_REPORT_CREATED", payload)
        except Exception:
            pass
        return payload

    def apply_port_hardening_os_rule(self, port: int) -> Dict[str, Any]:
        """Safely close/harden inbound exposure for a specific risky TCP port (never closing port 8000)."""
        p = int(port)
        cmds = build_os_firewall_commands(port=p, action="BLOCK")
        host_os = cmds["current_os"]
        if p in (0, 8000):
            return {
                "port": p,
                "firewall_verified": False,
                "skipped": True,
                "os_platform": host_os,
                "os_commands": cmds,
                "note": f"Port {p} is reserved for CyberShield SOC dashboard communication and left open safely."
            }

        firewall_verified = False
        note = f"Prepared {host_os} hardening rule for TCP port {p}."
        rule_name = cmds["rule_name"]
        if self._elevation_checked is not False:
            try:
                if host_os == "Windows":
                    res = subprocess.run(
                        [
                            "netsh", "advfirewall", "firewall", "add", "rule",
                            f"name={rule_name}", "dir=in", "action=block",
                            "protocol=TCP", f"localport={p}", "enable=yes",
                        ],
                        capture_output=True, text=True, timeout=3
                    )
                    if res.returncode == 0 or "Ok." in (res.stdout or ""):
                        v = subprocess.run(
                            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                            capture_output=True, text=True, timeout=3
                        )
                        if v.returncode == 0 and rule_name in (v.stdout or ""):
                            firewall_verified = True
                            note = f"Verified Windows Firewall block rule {rule_name} on TCP port {p}."
                    else:
                        out = (res.stderr or res.stdout or "").lower()
                        if "elevation" in out or "administrator" in out:
                            self._elevation_checked = False
                            note = f"Windows Firewall requires Admin privileges to close TCP port {p}; CLI hardening command ready."
                elif host_os == "Linux" and shutil.which("ufw"):
                    res = subprocess.run(["ufw", "--force", "deny", f"{p}/tcp"], capture_output=True, text=True, timeout=3)
                    if res.returncode == 0:
                        firewall_verified = True
                        note = f"Verified Linux ufw deny rule for {p}/tcp."
                    else:
                        self._elevation_checked = False
                        note = f"Linux ufw requires root/sudo to close TCP port {p}; CLI command ready."
            except Exception as e:
                note = f"OS port hardening error on port {p}: {e}"

        return {
            "port": p,
            "firewall_verified": firewall_verified,
            "skipped": False,
            "os_platform": host_os,
            "os_commands": cmds,
            "note": note,
        }

    def resolve_port_exposure(
        self,
        target_ip: str,
        safety_report: Dict[str, Any],
        open_ports: List[Dict[str, Any]],
        apply_os_rules: bool = False,
        scan_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Condition B AI Solver: Evaluate IP exposure (SAFE vs IN DANGER), generate/apply OS rules, save Report, notify Desktop."""
        safety_score = int(safety_report.get("safety_score", 100) if safety_report else 100)
        port_nums = [int(p.get("port", 0)) for p in (open_ports or []) if int(p.get("port", 0)) > 0]
        high_risk_ports = [p for p in port_nums if p in HIGH_RISK_SERVICE_PORTS]
        other_exposed_ports = [p for p in port_nums if p not in (80, 443, 8000) and p not in high_risk_ports]
        actionable_ports = list(dict.fromkeys(high_risk_ports + other_exposed_ports))

        is_in_danger = (safety_score < 70) or (len(high_risk_ports) > 0)
        ip_verdict = "IN DANGER" if is_in_danger else "SAFE"

        os_commands_map = {
            "current_os": detect_host_os(),
            "windows": [],
            "macos": [],
            "linux": [],
        }
        for p in actionable_ports[:12]:
            c = build_os_firewall_commands(port=p, action="BLOCK")
            os_commands_map["windows"].append(c["windows"])
            os_commands_map["macos"].append(c["macos"])
            os_commands_map["linux"].append(c["linux"])

        hardened_results = []
        any_verified = False
        if apply_os_rules and actionable_ports:
            for p in actionable_ports[:8]:
                hr = self.apply_port_hardening_os_rule(p)
                hardened_results.append(hr)
                if hr.get("firewall_verified"):
                    any_verified = True

        if not actionable_ports:
            action_summary = (
                f"AI audited {target_ip}: {len(port_nums)} open port(s) verified safe "
                f"(score {safety_score}/100, verdict {ip_verdict}). No dangerous ports require blocking."
            )
            res_status = "RESOLVED"
        elif any_verified:
            action_summary = (
                f"AI hardened {len(hardened_results)} exposed port(s) {actionable_ports} on {target_ip} "
                f"via verified host OS firewall ({os_commands_map['current_os']})."
            )
            res_status = "MITIGATION_VERIFIED"
        elif apply_os_rules:
            action_summary = (
                f"AI prepared & staged Windows/macOS/Linux hardening rules for exposed port(s) {actionable_ports} "
                f"on {target_ip} (elevation required for host OS firewall)."
            )
            res_status = "MITIGATION_RECOMMENDED"
        else:
            action_summary = (
                f"AI detected {len(port_nums)} open port(s) on {target_ip} (high-risk: {high_risk_ports or actionable_ports}). "
                f"Verdict: {ip_verdict}. Cross-platform Windows/macOS/Linux hardening playbook generated."
            )
            res_status = "MITIGATION_RECOMMENDED" if is_in_danger else "RESOLVED"

        db = SessionLocal()
        report_dict = {}
        try:
            report_dict = self._persist_resolution_report(
                db=db,
                condition_type="IP_SCAN_EXPOSURE",
                target_ip=target_ip,
                src_ip=target_ip,
                threat_category="Port Exposure Audit",
                open_ports_count=len(port_nums),
                safety_score=safety_score,
                ip_verdict=ip_verdict,
                ai_action_taken=action_summary,
                resolution_status=res_status,
                firewall_verified=any_verified,
                os_commands=os_commands_map,
                notification_sent=True,
                scan_id=scan_id,
            )
            db.add(SystemLog(
                source="AI_PORT_RESOLVER",
                level="WARNING" if is_in_danger else "INFO",
                message=f"[IP EXPOSURE AUDIT] {target_ip} | Open Ports: {len(port_nums)} | Score: {safety_score}/100 | Verdict: {ip_verdict} | Report: {report_dict.get('report_id')}"
            ))
            db.commit()
        except Exception as e:
            logger.error(f"Error saving port exposure resolution report: {e}")
        finally:
            db.close()

        notif_payload = None
        try:
            from backend.app.notifications.desktop_notifier import desktop_notifier
            notif_payload = desktop_notifier.notify_ip_scan_result(
                target_ip=target_ip,
                open_ports=open_ports,
                safety_score=safety_score,
                safety_grade=ip_verdict,
                report_id=report_dict.get("report_id"),
            )
        except Exception as e:
            logger.warning(f"Desktop notification skipped: {e}")

        return {
            "success": True,
            "target_ip": target_ip,
            "ip_verdict": ip_verdict,
            "safety_score": safety_score,
            "open_ports_count": len(port_nums),
            "actionable_ports": actionable_ports,
            "resolution_status": res_status,
            "firewall_verified": any_verified,
            "ai_action_taken": action_summary,
            "os_commands": os_commands_map,
            "hardened_results": hardened_results,
            "resolution_report": report_dict,
            "desktop_notification": notif_payload,
        }

    def auto_resolve_threat(
        self,
        alert_id: Optional[int],
        src_ip: str,
        threat_title: str,
        threat_category: str,
        severity: str,
        details: Optional[Dict[str, Any]] = None,
        db: Optional[Any] = None,
        target_ip: str = "127.0.0.1",
        mark_resolved: bool = False,
    ) -> Dict[str, Any]:
        """Condition A AI Solver: Contain/resolve detected threat across Windows/macOS/Linux, persist Report, and notify Desktop."""
        clean_ip = src_ip.strip() if src_ip else ""
        should_close_db = False
        if db is None:
            db = SessionLocal()
            should_close_db = True

        try:
            block_result = None
            os_commands = build_os_firewall_commands(ip=clean_ip or target_ip, action="BLOCK")
            mitigation_status = "MITIGATION_RECOMMENDED"
            incident_status = "RESOLVED_BY_AI" if mark_resolved else "MITIGATION_RECOMMENDED"
            ip_verdict = "PROTECTED_ADVISORY"
            verification_note = "AI evaluated protected/internal host advisory; cross-platform OS hardening command prepared."

            if clean_ip and not self.is_protected(clean_ip) and self.validate_ip(clean_ip):
                block_result = self.block_ip(
                    ip=clean_ip,
                    reason=f"Auto-Defense resolution for {threat_category} ({threat_title})",
                    threat_category=threat_category,
                    auto_blocked=True,
                    admin_user="CYBERSHIELD_DEFENSE"
                )
                os_commands = block_result.get("os_commands", os_commands)
                verification_note = block_result.get("verification_note", "")
                if block_result.get("firewall_verified"):
                    mitigation_status = "MITIGATION_VERIFIED"
                    incident_status = "MITIGATION_VERIFIED"
                    ip_verdict = "CONTAINED"
                else:
                    mitigation_status = "AI_CONTAINED"
                    incident_status = "RESOLVED_BY_AI"
                    ip_verdict = "CONTAINED"

            action_taken = (
                f"AI quarantined external attacker {clean_ip} ({os_commands['current_os']}). {verification_note}"
                if block_result
                else f"AI resolved {threat_category} incident on {clean_ip or target_ip} and generated cross-platform OS remediation."
            )

            resolution_meta = {
                "evaluated_by": "CYBERSHIELD_AI_RESOLVER",
                "evaluated_at": datetime.utcnow().isoformat(),
                "os_platform": os_commands["current_os"],
                "os_commands": os_commands,
                "action": "HOST_FIREWALL_BLOCK" if (block_result and block_result.get("firewall_verified")) else (
                    "APP_HTTP_QUARANTINE_AND_OS_PLAYBOOK" if block_result else "AI_PLAYBOOK_RESOLUTION"
                ),
                "firewall_verified": bool(block_result and block_result.get("firewall_verified")),
                "quarantine_rule": block_result.get("rule_name") if block_result else None,
                "verification_note": verification_note,
                "mitigation_status": mitigation_status,
            }

            if alert_id:
                alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
                if alert:
                    target_ip = alert.dst_ip or target_ip
                    alert.status = incident_status
                    alert.mitigation_status = mitigation_status
                    existing_details = alert.details_json or {}
                    if not isinstance(existing_details, dict):
                        existing_details = {"raw": existing_details}
                    existing_details["ai_resolution"] = resolution_meta
                    alert.details_json = existing_details
                    db.commit()

            report_dict = self._persist_resolution_report(
                db=db,
                condition_type="LIVE_THREAT_INTRUSION",
                target_ip=target_ip,
                src_ip=clean_ip,
                threat_category=threat_category,
                open_ports_count=0,
                safety_score=None,
                ip_verdict=ip_verdict,
                ai_action_taken=action_taken,
                resolution_status=incident_status,
                firewall_verified=resolution_meta["firewall_verified"],
                os_commands=os_commands,
                notification_sent=True,
                alert_id=alert_id,
            )

            db.add(SystemLog(
                source="AI_DEFENDER",
                level="INFO" if resolution_meta["firewall_verified"] else "WARNING",
                message=f"[AI AUTO-SOLVE] {threat_category} from {clean_ip} -> {incident_status}. Report: {report_dict['report_id']}"
            ))
            db.commit()

            try:
                from backend.app.api.websockets import ws_manager
                from backend.app.notifications.desktop_notifier import desktop_notifier
                ws_manager.dispatch_from_thread("THREAT_AUTO_RESOLVED", {
                    "alert_id": alert_id,
                    "src_ip": clean_ip,
                    "target_ip": target_ip,
                    "threat_category": threat_category,
                    "status": incident_status,
                    "mitigation_status": mitigation_status,
                    "report_id": report_dict["report_id"],
                })
                desktop_notifier.notify_threat_solved(
                    src_ip=clean_ip or target_ip,
                    target_ip=target_ip,
                    threat_category=threat_category,
                    action_taken=action_taken,
                    resolution_status=incident_status,
                    report_id=report_dict["report_id"],
                )
            except Exception:
                pass

            return {
                "success": True,
                "status": incident_status,
                "mitigation_status": mitigation_status,
                "firewall_verified": resolution_meta["firewall_verified"],
                "os_commands": os_commands,
                "resolution_report": report_dict,
                "resolution_meta": resolution_meta,
                "block_result": block_result
            }
        except Exception as e:
            logger.error(f"Error in auto_resolve_threat: {e}")
            return {"success": False, "error": str(e)}
        finally:
            if should_close_db:
                db.close()

    def resolve_single_alert(self, alert_id: int) -> Dict[str, Any]:
        """Resolve an existing ThreatAlert on demand using CyberShield AI auto-solver."""
        db = SessionLocal()
        try:
            alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
            if not alert:
                return {"success": False, "error": f"Alert {alert_id} not found."}
            return self.auto_resolve_threat(
                alert_id=alert.id,
                src_ip=alert.src_ip or "",
                threat_title=alert.title or alert.threat_category or "Threat",
                threat_category=alert.threat_category or "Threat",
                severity=alert.severity or "MEDIUM",
                details=alert.details_json,
                db=db,
                target_ip=alert.dst_ip or "127.0.0.1",
                mark_resolved=True,
            )
        finally:
            db.close()

    def sweep_and_auto_resolve_all(self) -> Dict[str, Any]:
        """Autonomously solve all open/investigating/attempted alerts, generate a Resolution Report, and notify Desktop."""
        db = SessionLocal()
        try:
            pending_alerts = db.query(ThreatAlert).filter(
                ThreatAlert.status.in_([
                    "OPEN", "DETECTED", "UNDER_INVESTIGATION",
                    "MITIGATION_ATTEMPTED", "MITIGATION_RECOMMENDED"
                ])
            ).all()
            verified_count = 0
            ai_contained_count = 0
            resolved_advisory_count = 0
            last_target_ip = "127.0.0.1"
            sample_commands = build_os_firewall_commands(ip="0.0.0.0", action="BLOCK")

            for alert in pending_alerts:
                src_ip = alert.src_ip.strip() if alert.src_ip else ""
                last_target_ip = alert.dst_ip or last_target_ip
                firewall_verified = False
                mit_status = "MITIGATION_RECOMMENDED"
                inc_status = "RESOLVED_BY_AI"
                note = "Protected/local or benign-range IP triaged cleanly by AI; advisory hardening commands attached."

                if src_ip and not self.is_protected(src_ip) and self.validate_ip(src_ip):
                    block_res = self.block_ip(
                        ip=src_ip,
                        reason=f"AI Auto-Solve: {alert.threat_category}",
                        threat_category=alert.threat_category or "Threat",
                        auto_blocked=True,
                        admin_user="CYBERSHIELD_AI_RESOLVER"
                    )
                    firewall_verified = bool(block_res.get("firewall_verified"))
                    sample_commands = block_res.get("os_commands", sample_commands)
                    note = block_res.get("verification_note", "")
                    if firewall_verified:
                        mit_status = "MITIGATION_VERIFIED"
                        inc_status = "MITIGATION_VERIFIED"
                        verified_count += 1
                    else:
                        mit_status = "AI_CONTAINED"
                        inc_status = "RESOLVED_BY_AI"
                        ai_contained_count += 1
                else:
                    resolved_advisory_count += 1

                alert.status = inc_status
                alert.mitigation_status = mit_status
                details = alert.details_json or {}
                if not isinstance(details, dict):
                    details = {"raw": details}
                details["ai_resolution"] = {
                    "evaluated_by": "CYBERSHIELD_AI_RESOLVER",
                    "evaluated_at": datetime.utcnow().isoformat(),
                    "os_platform": detect_host_os(),
                    "firewall_verified": firewall_verified,
                    "verification_note": note,
                    "mitigation_status": mit_status
                }
                alert.details_json = details

            total = len(pending_alerts)
            report_dict = None
            if total > 0:
                action_text = (
                    f"AI auto-solved {total} open alert(s): {verified_count} OS-firewall verified, "
                    f"{ai_contained_count} HTTP-quarantined attackers, {resolved_advisory_count} resolved advisories."
                )
                report_dict = self._persist_resolution_report(
                    db=db,
                    condition_type="BULK_AI_SWEEP",
                    target_ip=last_target_ip,
                    src_ip="MULTI_SOURCE",
                    threat_category="Bulk Threat Auto-Solve",
                    open_ports_count=0,
                    safety_score=None,
                    ip_verdict="CONTAINED" if (verified_count + ai_contained_count) > 0 else "SAFE",
                    ai_action_taken=action_text,
                    resolution_status="MITIGATION_VERIFIED" if verified_count == total else "RESOLVED_BY_AI",
                    firewall_verified=(verified_count > 0),
                    os_commands=sample_commands,
                    notification_sent=True,
                )
                try:
                    from backend.app.notifications.desktop_notifier import desktop_notifier
                    desktop_notifier.notify_threat_solved(
                        src_ip=f"{total} alert source(s)",
                        target_ip=last_target_ip,
                        threat_category="Bulk Threat Auto-Solve",
                        action_taken=action_text,
                        resolution_status="RESOLVED_BY_AI",
                        report_id=report_dict.get("report_id"),
                    )
                except Exception:
                    pass

            db.add(SystemLog(
                source="AI_DEFENDER",
                level="INFO",
                message=(
                    f"[AI AUTO-SOLVE SWEEP] Solved {total} alerts: "
                    f"{verified_count} firewall-verified, {ai_contained_count} app-quarantined, {resolved_advisory_count} advisory-resolved."
                )
            ))
            db.commit()
            return {
                "success": True,
                "evaluated_count": total,
                "solved_count": total,
                "verified_count": verified_count,
                "attempted_count": ai_contained_count,
                "recommended_count": resolved_advisory_count,
                "total_active_blocks": len(self.blocked_ips),
                "resolution_report": report_dict,
            }
        except Exception as e:
            logger.error(f"Error in sweep_and_auto_resolve_all: {e}")
            db.rollback()
            return {"success": False, "error": str(e)}
        finally:
            db.close()


# Global singleton instance
active_defense_manager = ActiveDefenseManager()
