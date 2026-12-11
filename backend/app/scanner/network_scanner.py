"""Authorized Network Inventory and Security Port Scanner Module.

Performs host discovery on authorized local subnets or admin-approved lab targets,
TCP connect port scanning, genuine service banner inspection (explicitly separating
observed banners from conventional IANA port labels), and detailed SQLite reporting.
"""

import socket
import subprocess
import threading
import time
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime

from backend.app.database.connection import SessionLocal
from backend.app.database.models import ScanHistory, DiscoveredHost, SystemLog, AuthorizedLabTarget
from backend.app.api.websockets import ws_manager

COMMON_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 8000, 8080, 8443
]

EXTENDED_TCP_PORTS = [
    20, 21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 137, 139, 143, 389,
    443, 445, 465, 587, 631, 636, 993, 995, 1080, 1433, 1521, 2049, 2181,
    3000, 3306, 3389, 5000, 5432, 5672, 5900, 6379, 8000, 8080, 8081,
    8443, 8888, 9000, 9090, 9200, 11211, 27017
]

PORT_SERVICE_MAP = {
    20: "FTP Data",
    21: "FTP (File Transfer)",
    22: "SSH (Secure Shell)",
    23: "Telnet",
    25: "SMTP (Mail Transfer)",
    53: "DNS (Domain Name Service)",
    80: "HTTP (Web Server)",
    88: "Kerberos Authentication",
    110: "POP3",
    111: "RPCBind",
    135: "Microsoft RPC Endpoint Mapper",
    137: "NetBIOS Name Service",
    139: "NetBIOS Session Service",
    143: "IMAP",
    389: "LDAP Directory",
    443: "HTTPS (TLS Web Server)",
    445: "SMB / Microsoft-DS",
    465: "SMTPS",
    587: "SMTP Submission",
    631: "IPP Printing",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS Proxy",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database Listener",
    2049: "NFS",
    2181: "Apache ZooKeeper",
    3000: "Node.js / Dev Web Service",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop)",
    5000: "Flask / UPnP / Alt HTTP",
    5432: "PostgreSQL Database",
    5672: "RabbitMQ AMQP",
    5900: "VNC Remote Desktop",
    6379: "Redis Cache",
    8000: "HTTP-Alt / Dev App Server",
    8080: "HTTP-Proxy / Tomcat",
    8081: "HTTP Admin / Proxy",
    8443: "HTTPS-Alt",
    8888: "Jupyter / Alt HTTP",
    9000: "SonarQube / FastCGI / API",
    9090: "Prometheus / Cockpit",
    9200: "Elasticsearch HTTP",
    11211: "Memcached",
    27017: "MongoDB Database"
}


def parse_port_spec(port_spec: Optional[str] = None, ports: Optional[List[int]] = None) -> List[int]:
    """
    Parse flexible port expressions (e.g., '22,80,443,8000-8020') or integer lists
    into a validated sorted list of unique TCP ports (capped safely at 512 ports per scan).
    """
    if ports is not None and len(ports) > 0:
        parsed = []
        for p in ports:
            pi = int(p)
            if not (1 <= pi <= 65535):
                raise ValueError(f"Invalid TCP port '{p}'. Must be between 1 and 65535.")
            if pi not in parsed:
                parsed.append(pi)
        if len(parsed) > 512:
            raise ValueError(f"Requested {len(parsed)} ports; maximum allowed per single scan is 512.")
        return sorted(parsed)

    spec = (port_spec or "").strip().lower()
    if not spec or spec == "common":
        return list(COMMON_TCP_PORTS)
    if spec == "extended":
        return list(EXTENDED_TCP_PORTS)
    if spec == "web_db":
        return [80, 443, 1433, 1521, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 27017]

    result = set()
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                raise ValueError(f"Invalid port range syntax: '{token}'. Example valid range: '8000-8020'.")
            start_p, end_p = int(bounds[0].strip()), int(bounds[1].strip())
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535) or start_p > end_p:
                raise ValueError(f"Invalid port bounds '{token}'. Ports must be 1-65535 with start <= end.")
            if (end_p - start_p + 1) > 512:
                raise ValueError(f"Port range '{token}' exceeds 512-port cap per scan.")
            for p in range(start_p, end_p + 1):
                result.add(p)
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid port number: '{token}'. Enter digits (e.g. '22,80,443,8000-8010').")
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port {p} out of valid TCP range (1-65535).")
            result.add(p)

    if not result:
        raise ValueError("No valid TCP ports specified.")
    if len(result) > 512:
        raise ValueError(f"Parsed {len(result)} ports; maximum allowed per single scan is 512.")
    return sorted(result)


def seed_authorized_lab_targets(db):
    """Ensure baseline loopback & RFC1918 lab entries exist in AuthorizedLabTarget."""
    defaults = [
        ("127.0.0.1", "Localhost Loopback", "Local system loopback target hosting CyberShield web & API services", "SYSTEM"),
        ("localhost", "Localhost Hostname", "Standard loopback hostname", "SYSTEM"),
        ("172.20.10.0/28", "Local Wi-Fi Lab Subnet", "Authorized local mobile hotspot / lab Wi-Fi subnet", "Administrator"),
        ("192.168.1.0/24", "Private LAN Lab Subnet", "Authorized RFC1918 Class-C local laboratory network", "Administrator"),
    ]
    for target, label, desc, added_by in defaults:
        if not db.query(AuthorizedLabTarget).filter(AuthorizedLabTarget.target == target).first():
            db.add(AuthorizedLabTarget(
                target=target,
                label=label,
                description=desc,
                is_active=True,
                added_by=added_by
            ))
    db.commit()


def validate_target_format(target_str: str) -> Tuple[bool, str]:
    """Validate whether input is a valid IP address, CIDR network, or localhost."""
    clean = (target_str or "").strip()
    if not clean:
        return False, "Target address cannot be empty."
    if clean.lower() == "localhost":
        return True, "localhost"
    try:
        ipaddress.ip_address(clean)
        return True, "IP_ADDRESS"
    except ValueError:
        pass
    try:
        ipaddress.ip_network(clean, strict=False)
        return True, "CIDR_NETWORK"
    except ValueError:
        pass
    return False, f"Invalid IP address or CIDR format: '{clean}'. Example valid inputs: 127.0.0.1 or 192.168.1.0/24."


def check_target_authorization(
    target_ip_or_cidr: str,
    confirm_authorized: bool = False
) -> Tuple[bool, str]:
    """
    Strictly enforce target authorization:
    - Always rejects invalid, unspecified, multicast, or subnet broadcast targets.
    - Loopback, RFC1918 Private, and Approved Lab Targets pass automatically.
    - Other/external unicast targets require explicit operator authorization confirmation (`confirm_authorized=True`).
    """
    clean = (target_ip_or_cidr or "").strip()
    is_valid, fmt_msg = validate_target_format(clean)
    if not is_valid:
        return False, fmt_msg

    # Block dangerous unspecified/multicast/broadcast addresses even with confirmation
    if clean.lower() != "localhost" and fmt_msg == "IP_ADDRESS":
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_multicast or ip_obj.is_unspecified or clean.endswith(".255"):
            return False, f"Target '{clean}' is a multicast/broadcast/unspecified address and cannot be scanned."

    # 1. Administrator-managed lab inventory check
    db = SessionLocal()
    try:
        approved_rows = db.query(AuthorizedLabTarget).filter(AuthorizedLabTarget.is_active == True).all()
        for row in approved_rows:
            if row.target.strip().lower() == clean.lower():
                return True, f"Approved via Lab Inventory ({row.label})"
            try:
                allowed_net = ipaddress.ip_network(row.target.strip(), strict=False)
                if fmt_msg == "IP_ADDRESS":
                    if ipaddress.ip_address(clean) in allowed_net:
                        return True, f"Contained in approved lab range {row.target} ({row.label})"
                elif fmt_msg == "CIDR_NETWORK":
                    req_net = ipaddress.ip_network(clean, strict=False)
                    if req_net.subnet_of(allowed_net):
                        return True, f"Subnet of approved lab range {row.target} ({row.label})"
            except Exception:
                continue
    finally:
        db.close()

    # 2. Standard RFC1918 Private / Loopback checks
    if clean.lower() == "localhost":
        return True, "Authorized loopback hostname"
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return True, "Authorized private/loopback RFC1918 address"
        if confirm_authorized:
            return True, f"Explicit Operator Authorization Confirmed for external/other IP ({clean})"
        return False, (
            f"Target '{clean}' is an external/public IP address and is NOT an authorized laboratory test host. "
            "Confirm owner permission ('Authorize & Scan Target') to scan other IP addresses, or choose Localhost / a private lab host."
        )
    except ValueError:
        pass

    try:
        net = ipaddress.ip_network(clean, strict=False)
        if net.is_private or net.is_loopback:
            return True, "Authorized private/loopback network"
        return False, (
            f"Subnet '{clean}' is outside private/authorized lab network boundaries and is blocked by policy."
        )
    except ValueError:
        return False, f"Unrecognized target format: '{clean}'."


def is_target_authorized(target_ip_or_cidr: str, allow_override: bool = False) -> bool:
    ok, _ = check_target_authorization(target_ip_or_cidr, confirm_authorized=allow_override)
    return ok


def get_windows_arp_table() -> Dict[str, str]:
    """Extract genuine local IP to MAC address mappings from Windows ARP cache."""
    arp_map = {}
    try:
        res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2:
                    ip_match = re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parts[0])
                    mac_match = re.match(r"^([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})$", parts[1])
                    if ip_match and mac_match:
                        arp_map[parts[0]] = parts[1].replace("-", ":").upper()
    except Exception:
        pass
    return arp_map


def ping_host_socket(ip_str: str, timeout_sec: float = 0.4) -> Optional[Dict[str, Any]]:
    """Test if a host is active by probing common TCP ports or ICMP echo."""
    t0 = time.time()
    mac_map = get_windows_arp_table()

    test_ports = [80, 443, 135, 445, 22, 53, 8000]
    for port in test_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout_sec)
        try:
            res = s.connect_ex((ip_str, port))
            if res == 0:
                s.close()
                latency = round((time.time() - t0) * 1000, 2)
                hostname = None
                try:
                    hostname = socket.gethostbyaddr(ip_str)[0]
                except Exception:
                    pass
                return {
                    "ip": ip_str,
                    "is_alive": True,
                    "latency_ms": latency,
                    "hostname": hostname,
                    "mac": mac_map.get(ip_str, "N/A"),
                    "confirmed_by": f"TCP Port {port} Open",
                    "observed_at": datetime.utcnow().isoformat() + "Z"
                }
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass

    try:
        cmd = ["ping", "-n", "1", "-w", "300", ip_str]
        ping_res = subprocess.run(cmd, capture_output=True, text=True, timeout=1.0)
        if ping_res.returncode == 0 and "TTL=" in ping_res.stdout.upper():
            latency = 1.0
            match = re.search(r"time[<=](\d+)ms", ping_res.stdout, re.IGNORECASE)
            if match:
                latency = float(match.group(1))
            hostname = None
            try:
                hostname = socket.gethostbyaddr(ip_str)[0]
            except Exception:
                pass
            return {
                "ip": ip_str,
                "is_alive": True,
                "latency_ms": latency,
                "hostname": hostname,
                "mac": mac_map.get(ip_str, "N/A"),
                "confirmed_by": "ICMP Echo Reply",
                "observed_at": datetime.utcnow().isoformat() + "Z"
            }
    except Exception:
        pass

    return None


def grab_service_banner(ip_str: str, port: int, timeout_sec: float = 0.8) -> Tuple[Optional[str], bool]:
    """
    Safely inspect genuine service response banner.
    Returns (banner_text, banner_identified_bool). Never returns a fake/guessed banner.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_sec)
    try:
        s.connect((ip_str, port))
        if port in [80, 8080, 8000, 8443]:
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip_str.encode() + b"\r\n\r\n")
        elif port in [21, 22, 25, 110, 143]:
            pass  # Banner-on-connect protocols
        else:
            s.sendall(b"\r\n")

        banner = s.recv(256).decode(errors="ignore").strip()
        if banner:
            first_line = banner.splitlines()[0].strip()[:80]
            return first_line, True
        return None, False
    except Exception:
        return None, False
    finally:
        try:
            s.close()
        except Exception:
            pass


def scan_single_port(ip_str: str, port: int, timeout_sec: float = 0.5) -> Dict[str, Any]:
    """Scan an individual TCP port and distinguish observed banners from conventional port names."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_sec)
    t0 = time.time()
    observed_at = datetime.utcnow().isoformat() + "Z"
    conventional = PORT_SERVICE_MAP.get(port, f"Unassigned TCP/{port}")

    try:
        code = s.connect_ex((ip_str, port))
        latency = round((time.time() - t0) * 1000, 2)
        if code == 0:
            s.close()
            banner_text, banner_confirmed = grab_service_banner(ip_str, port, timeout_sec=0.6)
            return {
                "port": port,
                "protocol": "TCP",
                "state": "OPEN",
                "conventional_service": conventional,
                "identified_service": banner_text if banner_confirmed else None,
                "service_source": "Identified Banner" if banner_confirmed else "Port Convention Only",
                "service": banner_text if banner_confirmed else f"{conventional} (port label)",
                "banner": banner_text or "No banner returned by service",
                "latency_ms": latency,
                "observed_at": observed_at
            }
        elif code in [10061, 111]:
            return {
                "port": port,
                "protocol": "TCP",
                "state": "CLOSED",
                "conventional_service": conventional,
                "identified_service": None,
                "service_source": "Port Convention Only",
                "service": conventional,
                "banner": "Connection refused (Closed)",
                "latency_ms": latency,
                "observed_at": observed_at
            }
        else:
            return {
                "port": port,
                "protocol": "TCP",
                "state": "FILTERED",
                "conventional_service": conventional,
                "identified_service": None,
                "service_source": "Port Convention Only",
                "service": conventional,
                "banner": "No response (Filtered/Timed out)",
                "latency_ms": latency,
                "observed_at": observed_at
            }
    except Exception as exc:
        return {
            "port": port,
            "protocol": "TCP",
            "state": "ERROR",
            "conventional_service": conventional,
            "identified_service": None,
            "service_source": "Error",
            "service": conventional,
            "banner": str(exc),
            "latency_ms": 0.0,
            "observed_at": observed_at
        }
    finally:
        try:
            s.close()
        except Exception:
            pass


class NetworkSecurityScanner:
    """Coordinates authorized host discovery and TCP port scans."""

    def __init__(self):
        self.is_scanning = False
        self._lock = threading.Lock()

    def discover_subnet_hosts(self, target_subnet: str = "127.0.0.1/32", max_threads: int = 20) -> Dict[str, Any]:
        authorized, auth_reason = check_target_authorization(target_subnet)
        if not authorized:
            raise ValueError(auth_reason)

        start_time = datetime.utcnow()
        active_hosts = []

        try:
            net = ipaddress.ip_network(target_subnet.strip(), strict=False)
            hosts_to_test = [str(ip) for ip in net.hosts()]
            if not hosts_to_test and net.num_addresses == 1:
                hosts_to_test = [str(net.network_address)]
            hosts_to_test = hosts_to_test[:64]
        except Exception as e:
            raise ValueError(f"Invalid subnet specification '{target_subnet}': {e}")

        ws_manager.dispatch_from_thread("SCAN_PROGRESS", {
            "scan_type": "HOST_DISCOVERY",
            "target": target_subnet,
            "status": "RUNNING",
            "progress_percent": 15
        })

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_ip = {executor.submit(ping_host_socket, ip): ip for ip in hosts_to_test}
            done_count = 0
            for future in as_completed(future_to_ip):
                done_count += 1
                res = future.result()
                if res:
                    active_hosts.append(res)

        active_hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
        duration_sec = round((datetime.utcnow() - start_time).total_seconds(), 2)

        db = SessionLocal()
        try:
            scan_rec = ScanHistory(
                target=target_subnet,
                scan_type="HOST_DISCOVERY",
                hosts_found=len(active_hosts),
                open_ports_count=0,
                duration_seconds=duration_sec,
                status="COMPLETED",
                summary_json={
                    "hosts": active_hosts,
                    "total_probed": len(hosts_to_test),
                    "authorization_basis": auth_reason,
                    "duration_seconds": duration_sec
                }
            )
            db.add(scan_rec)
            db.commit()
            db.refresh(scan_rec)

            for h in active_hosts:
                db.add(DiscoveredHost(
                    scan_id=scan_rec.id,
                    ip=h["ip"],
                    mac=h.get("mac"),
                    hostname=h.get("hostname"),
                    is_alive=True,
                    latency_ms=h.get("latency_ms", 0.0),
                    open_ports_json=[]
                ))
            db.add(SystemLog(
                source="NETWORK_SCANNER",
                level="INFO",
                message=f"Subnet discovery completed for {target_subnet} ({auth_reason}). Discovered {len(active_hosts)} active hosts."
            ))
            db.commit()

            ws_manager.dispatch_from_thread("SCAN_PROGRESS", {
                "scan_id": scan_rec.id,
                "scan_type": "HOST_DISCOVERY",
                "target": target_subnet,
                "status": "COMPLETED",
                "progress_percent": 100,
                "hosts_found": len(active_hosts)
            })

            from backend.app.intelligence.ip_analyzer import dataset_profile_manager
            dataset_reload_info = dataset_profile_manager.reload_after_scan(
                scan_summary={"scan_id": scan_rec.id, "resolved_ip": target_subnet, "open_ports": []},
                broadcast=True
            )

            return {
                "scan_id": scan_rec.id,
                "target": target_subnet,
                "authorization_basis": auth_reason,
                "status": "COMPLETED",
                "hosts_found": len(active_hosts),
                "probed_count": len(hosts_to_test),
                "duration_seconds": duration_sec,
                "scanned_at": scan_rec.timestamp.isoformat() + "Z",
                "hosts": active_hosts,
                "dataset_reload": dataset_reload_info
            }
        finally:
            db.close()

    def scan_target_ports(
        self,
        target_ip: str,
        ports: Optional[List[int]] = None,
        port_spec: Optional[str] = None,
        max_threads: int = 15,
        confirm_authorized: bool = False
    ) -> Dict[str, Any]:
        """Perform real-time streaming TCP connect scan, Dataset-AI IP safety scoring, and post-scan dataset reload."""
        import uuid
        from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai, dataset_profile_manager

        authorized, auth_reason = check_target_authorization(target_ip, confirm_authorized=confirm_authorized)
        if not authorized:
            raise ValueError(auth_reason)

        clean_target = target_ip.strip()
        try:
            resolved_ip = socket.gethostbyname(clean_target)
        except Exception:
            resolved_ip = clean_target

        ports_to_scan = parse_port_spec(port_spec=port_spec, ports=ports)
        scan_session_id = uuid.uuid4().hex[:10].upper()
        start_time = datetime.utcnow()
        results = []
        open_so_far = 0

        ws_manager.dispatch_from_thread("SCAN_PROGRESS", {
            "scan_session": scan_session_id,
            "scan_type": "TCP_PORT_SCAN",
            "target": clean_target,
            "resolved_ip": resolved_ip,
            "status": "RUNNING",
            "progress_percent": 5,
            "scanned_ports": 0,
            "total_ports": len(ports_to_scan),
            "open_ports_count": 0,
            "latest_port": None
        })

        stream_every = 1 if len(ports_to_scan) <= 60 else 4
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            future_to_port = {
                executor.submit(scan_single_port, resolved_ip, p): p
                for p in ports_to_scan
            }
            done_ports = 0
            for future in as_completed(future_to_port):
                done_ports += 1
                res = future.result()
                if res:
                    results.append(res)
                    if res["state"] == "OPEN":
                        open_so_far += 1
                # Broadcast immediately when an OPEN port is discovered or every stream_every probes
                if res and (res["state"] == "OPEN" or done_ports % stream_every == 0 or done_ports == len(ports_to_scan)):
                    ws_manager.dispatch_from_thread("SCAN_PROGRESS", {
                        "scan_session": scan_session_id,
                        "scan_type": "TCP_PORT_SCAN",
                        "target": clean_target,
                        "resolved_ip": resolved_ip,
                        "status": "RUNNING",
                        "progress_percent": min(92, int((done_ports / len(ports_to_scan)) * 90) + 5),
                        "scanned_ports": done_ports,
                        "total_ports": len(ports_to_scan),
                        "open_ports_count": open_so_far,
                        "open_port_discovered": bool(res["state"] == "OPEN"),
                        "latest_port": res
                    })

        results.sort(key=lambda r: r["port"])
        open_ports = [r for r in results if r["state"] == "OPEN"]
        closed_ports = [r for r in results if r["state"] == "CLOSED"]
        filtered_ports = [r for r in results if r["state"] == "FILTERED"]
        duration_sec = round((datetime.utcnow() - start_time).total_seconds(), 2)

        # Compute Dataset-AI IP Safety & Exposure analysis using freshly scanned open ports
        from backend.app.intelligence.ip_analyzer import (
            collect_port_and_ip_attack_history,
            predict_future_port_and_ip_attacks,
        )
        ip_safety_report = analyze_ip_with_dataset_ai(resolved_ip, open_ports_override=open_ports)
        past_attacks = collect_port_and_ip_attack_history(
            target_ip=resolved_ip,
            scanned_ports=ports_to_scan,
            all_ips=[clean_target, resolved_ip],
        )
        future_forecast = predict_future_port_and_ip_attacks(
            target_ip=resolved_ip,
            open_ports=open_ports,
            ip_safety=ip_safety_report,
            past_history=past_attacks,
        )

        db = SessionLocal()
        try:
            scan_rec = ScanHistory(
                target=f"{clean_target} ({resolved_ip})",
                scan_type="TCP_PORT_SCAN",
                hosts_found=1 if open_ports or closed_ports else 0,
                open_ports_count=len(open_ports),
                duration_seconds=duration_sec,
                status="COMPLETED",
                summary_json={
                    "target": clean_target,
                    "resolved_ip": resolved_ip,
                    "authorization_basis": auth_reason,
                    "confirm_authorized": bool(confirm_authorized),
                    "port_spec": port_spec or f"{len(ports_to_scan)} selected ports",
                    "duration_seconds": duration_sec,
                    "open": open_ports,
                    "closed_count": len(closed_ports),
                    "filtered_count": len(filtered_ports),
                    "total_scanned": len(ports_to_scan),
                    "all_results": results,
                    "ip_safety": ip_safety_report,
                    "past_attacks": past_attacks,
                    "future_forecast": future_forecast,
                }
            )
            db.add(scan_rec)
            db.commit()
            db.refresh(scan_rec)

            existing_host = db.query(DiscoveredHost).filter(DiscoveredHost.ip == resolved_ip).first()
            if existing_host:
                existing_host.open_ports_json = open_ports
                existing_host.timestamp = datetime.utcnow()
            else:
                hostname = None
                try:
                    hostname = socket.gethostbyaddr(resolved_ip)[0]
                except Exception:
                    pass
                mac_map = get_windows_arp_table()
                db.add(DiscoveredHost(
                    scan_id=scan_rec.id,
                    ip=resolved_ip,
                    mac=mac_map.get(resolved_ip, "N/A"),
                    hostname=hostname,
                    is_alive=True,
                    latency_ms=open_ports[0]["latency_ms"] if open_ports else 0.0,
                    open_ports_json=open_ports
                ))

            db.add(SystemLog(
                source="PORT_SCANNER",
                level="INFO" if not confirm_authorized else "WARNING",
                message=(
                    f"TCP Port scan #{scan_rec.id} completed for {clean_target} [{auth_reason}]. "
                    f"{len(open_ports)} OPEN / {len(ports_to_scan)} scanned | Safety Score: {ip_safety_report['safety_score']}/100 ({ip_safety_report['safety_grade']})."
                )
            ))
            db.commit()
            scan_id_val = scan_rec.id
            scanned_at_iso = scan_rec.timestamp.isoformat() + "Z"
        finally:
            db.close()

        # Reload Dataset cleanly AFTER closing outer SQLite session to avoid nested DB locks
        scan_response_stub = {
            "scan_id": scan_id_val,
            "target": clean_target,
            "resolved_ip": resolved_ip,
            "open_ports": open_ports,
        }
        dataset_reload_info = dataset_profile_manager.reload_after_scan(
            scan_summary=scan_response_stub,
            safety_report=ip_safety_report,
            broadcast=True
        )

        # Condition B AI Solver: Evaluate SAFE vs IN DANGER verdict, build Windows/macOS/Linux
        # hardening commands, persist SecurityResolutionReport, and send real-time Desktop Notification
        from backend.app.defense.firewall import active_defense_manager
        port_resolution = active_defense_manager.resolve_port_exposure(
            target_ip=clean_target,
            safety_report=ip_safety_report,
            open_ports=open_ports,
            apply_os_rules=False,
            scan_id=scan_id_val,
        )

        # Persist dataset_reload + AI resolution summary back to ScanHistory record in a clean short session
        with SessionLocal() as db2:
            rec2 = db2.query(ScanHistory).filter(ScanHistory.id == scan_id_val).first()
            if rec2:
                updated_summary = dict(rec2.summary_json or {})
                updated_summary["dataset_reload"] = dataset_reload_info
                updated_summary["ip_verdict"] = port_resolution.get("ip_verdict")
                updated_summary["resolution_report_id"] = (port_resolution.get("resolution_report") or {}).get("report_id")
                rec2.summary_json = updated_summary
                db2.commit()

        ws_manager.dispatch_from_thread("SCAN_PROGRESS", {
            "scan_session": scan_session_id,
            "scan_id": scan_id_val,
            "scan_type": "TCP_PORT_SCAN",
            "target": clean_target,
            "resolved_ip": resolved_ip,
            "status": "COMPLETED",
            "progress_percent": 100,
            "scanned_ports": len(ports_to_scan),
            "total_ports": len(ports_to_scan),
            "open_ports_count": len(open_ports),
            "ip_safety_score": ip_safety_report["safety_score"],
            "safety_grade": ip_safety_report["safety_grade"],
            "ip_verdict": port_resolution.get("ip_verdict"),
            "resolution_report_id": (port_resolution.get("resolution_report") or {}).get("report_id"),
            "dataset_reloaded": True
        })

        present_status = {
            "target_ip": resolved_ip,
            "verdict": port_resolution.get("ip_verdict") or ip_safety_report.get("safety_grade"),
            "safety_score": ip_safety_report.get("safety_score"),
            "risk_score": ip_safety_report.get("risk_score"),
            "open_ports_count": len(open_ports),
            "open_port_numbers": [p["port"] for p in open_ports],
            "active_alerts_count": (ip_safety_report.get("observed_telemetry") or {}).get("active_alerts_count", 0),
            "summary": (
                f"{resolved_ip} is currently {port_resolution.get('ip_verdict') or ip_safety_report.get('safety_grade')} "
                f"(Safety {ip_safety_report.get('safety_score')}/100) with {len(open_ports)} OPEN port(s)."
            ),
        }

        return {
            "scan_id": scan_id_val,
            "scan_session": scan_session_id,
            "target": clean_target,
            "resolved_ip": resolved_ip,
            "authorization_basis": auth_reason,
            "status": "COMPLETED",
            "open_ports_count": len(open_ports),
            "closed_ports_count": len(closed_ports),
            "filtered_ports_count": len(filtered_ports),
            "total_scanned": len(ports_to_scan),
            "duration_seconds": duration_sec,
            "scanned_at": scanned_at_iso,
            "open_ports": open_ports,
            "all_results": results,
            "ip_safety": ip_safety_report,
            "ip_verdict": port_resolution.get("ip_verdict"),
            "present_status": present_status,
            "past_attacks": past_attacks,
            "future_forecast": future_forecast,
            "os_commands": port_resolution.get("os_commands"),
            "resolution_report": port_resolution.get("resolution_report"),
            "desktop_notification": port_resolution.get("desktop_notification"),
            "dataset_reload": dataset_reload_info
        }


network_scanner = NetworkSecurityScanner()
