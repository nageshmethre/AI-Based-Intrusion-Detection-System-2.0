"""Advanced Deterministic Intrusion Detection Rules.

Covers:
- Distributed Denial-of-Service (DDoS) multi-source flood indicators
- Stealth TCP scans (NULL scan, XMAS scan, SYN-FIN scan)
- Botnet C2 periodic beaconing indicators
"""

import ipaddress
import time
from collections import defaultdict
from typing import Dict, List, Optional, Any


BACKGROUND_SERVICE_PORTS = {
    0, 53, 67, 68, 123, 137, 138, 139, 445, 1900, 3702, 5353, 5355
}


def is_broadcast_or_multicast(ip_str: str) -> bool:
    """Return True if IP is multicast, link-local, unspecified, or IPv4 subnet broadcast."""
    if not ip_str:
        return True
    clean = ip_str.strip()
    if clean.endswith(".255") or clean.endswith(".0"):
        return True
    if clean.startswith(("224.", "239.", "255.", "ff0", "ff1", "fe80:")):
        return True
    try:
        addr = ipaddress.ip_address(clean)
        if addr.is_multicast or addr.is_link_local or addr.is_unspecified:
            return True
    except ValueError:
        return True
    return False


class AdvancedRuleEngine:
    """Evaluates advanced packet and flow-level indicators."""

    def __init__(self):
        # DDoS multi-source tracking: dst_ip:port -> list of (timestamp, src_ip)
        self.ddos_history: Dict[str, List[tuple]] = defaultdict(list)
        self.ddos_last_alert: Dict[str, float] = {}

        # Botnet beacon tracking: (src_ip, dst_ip) -> list of timestamps
        self.beacon_history: Dict[tuple, List[float]] = defaultdict(list)
        self.beacon_last_alert: Dict[tuple, float] = {}

        # Stealth scan alert suppression: src_ip -> timestamp
        self.stealth_last_alert: Dict[str, float] = {}

    def check_stealth_scan(
        self, src_ip: str, dst_ip: str, dst_port: int, protocol: str, tcp_flags: Dict[str, bool]
    ) -> Optional[Dict[str, Any]]:
        """Identify stealth port scanning techniques (NULL, XMAS, SYN-FIN scans)."""
        if protocol != "TCP":
            return None
        if is_broadcast_or_multicast(dst_ip) or dst_port in BACKGROUND_SERVICE_PORTS:
            return None

        now = time.time()
        f = tcp_flags.get("F", False)
        s = tcp_flags.get("S", False)
        r = tcp_flags.get("R", False)
        p = tcp_flags.get("P", False)
        a = tcp_flags.get("A", False)
        u = tcp_flags.get("U", False)

        stealth_type = None
        if not (f or s or r or p or a or u):
            stealth_type = "TCP NULL Stealth Scan"
        elif f and p and u and not (s or r or a):
            stealth_type = "TCP XMAS Tree Stealth Scan"
        elif s and f:
            stealth_type = "TCP SYN-FIN Anomalous Probe"

        if stealth_type:
            last = self.stealth_last_alert.get(src_ip, 0.0)
            if (now - last) >= 10.0:
                self.stealth_last_alert[src_ip] = now
                return {
                    "rule_name": "STEALTH_SCAN_DETECTED",
                    "title": f"Stealth Reconnaissance: {stealth_type}",
                    "description": f"Source {src_ip} sent anomalous TCP probe ({stealth_type}) to {dst_ip}:{dst_port}.",
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": "TCP",
                    "severity": "HIGH",
                    "detection_type": "RULE_BASED",
                    "threat_category": "PortScan",
                    "confidence": None,
                    "details": {
                        "stealth_type": stealth_type,
                        "tcp_flags": tcp_flags
                    },
                    "timestamp": now
                }
        return None

    def check_ddos_distributed(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        window_sec: float = 5.0,
        min_unique_sources: int = 8,
        min_packets: int = 150
    ) -> Optional[Dict[str, Any]]:
        """Identify multi-source distributed traffic floods targeting a single unicast service."""
        # Ignore subnet broadcast (*.255), NetBIOS/SSDP/mDNS/DHCP discovery ports, multicast, and link-local
        if (
            is_broadcast_or_multicast(dst_ip)
            or is_broadcast_or_multicast(src_ip)
            or dst_port in BACKGROUND_SERVICE_PORTS
        ):
            return None

        target_key = f"{dst_ip}:{dst_port}"
        now = time.time()
        cutoff = now - window_sec

        recent = [entry for entry in self.ddos_history[target_key] if entry[0] >= cutoff]
        recent.append((now, src_ip))
        self.ddos_history[target_key] = recent

        unique_sources = {entry[1] for entry in recent}

        if len(unique_sources) >= min_unique_sources and len(recent) >= min_packets:
            last = self.ddos_last_alert.get(target_key, 0.0)
            if (now - last) >= 15.0:
                self.ddos_last_alert[target_key] = now
                return {
                    "rule_name": "DDOS_DISTRIBUTED_FLOOD_SUSPECTED",
                    "title": "DDoS-Like Distributed Traffic Surge Suspected",
                    "description": (
                        f"Unicast service {target_key} received {len(recent)} packets from "
                        f"{len(unique_sources)} distinct source IPs in {window_sec}s (threshold: {min_packets} pkts / {min_unique_sources} sources)."
                    ),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": "TCP",
                    "severity": "HIGH",
                    "detection_type": "RULE_BASED",
                    "threat_category": "DDoS",
                    "confidence": None,
                    "details": {
                        "distinct_sources_count": len(unique_sources),
                        "total_packets_window": len(recent),
                        "sources_sample": list(unique_sources)[:8],
                        "window_seconds": window_sec,
                        "calibrated_thresholds": {
                            "min_packets": min_packets,
                            "min_unique_sources": min_unique_sources
                        }
                    },
                    "timestamp": now
                }
        return None

    def check_botnet_beaconing(
        self, src_ip: str, dst_ip: str, dst_port: int, interval_tolerance: float = 0.25
    ) -> Optional[Dict[str, Any]]:
        """Identify highly regular periodic C2 beaconing intervals while excluding standard web/background ports."""
        if src_ip in ["127.0.0.1", "::1"] or dst_ip in ["127.0.0.1", "::1"]:
            return None
        if (
            dst_port in (80, 443, 8080, 8443, 53, 853, 123, 137, 138, 139, 445, 5353, 1900)
            or is_broadcast_or_multicast(dst_ip)
            or is_broadcast_or_multicast(src_ip)
        ):
            return None

        pair = (src_ip, dst_ip)
        now = time.time()
        timestamps = self.beacon_history[pair]
        # Avoid counting sub-second packet bursts within the same TCP flight as separate beacons
        if timestamps and (now - timestamps[-1]) < 0.8:
            return None
        timestamps.append(now)

        if len(timestamps) > 10:
            timestamps.pop(0)

        if len(timestamps) >= 8:
            intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
            avg_interval = sum(intervals) / len(intervals)
            if 2.0 <= avg_interval <= 60.0:
                variance = sum((x - avg_interval) ** 2 for x in intervals) / len(intervals)
                std_dev = variance ** 0.5
                if std_dev <= interval_tolerance:
                    last = self.beacon_last_alert.get(pair, 0.0)
                    if (now - last) >= 60.0:
                        self.beacon_last_alert[pair] = now
                        return {
                            "rule_name": "BOTNET_BEACON_DETECTED",
                            "title": "Potential Botnet C2 Periodic Beaconing Suspected",
                            "description": f"Repeated low-jitter periodic connection interval ({avg_interval:.2f}s +/- {std_dev:.2f}s) between {src_ip} and {dst_ip}:{dst_port}.",
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                            "protocol": "TCP",
                            "severity": "MEDIUM",
                            "detection_type": "RULE_BASED",
                            "threat_category": "Botnet",
                            "confidence": None,
                            "details": {
                                "average_interval_seconds": round(avg_interval, 2),
                                "jitter_std_dev": round(std_dev, 3),
                                "samples_count": len(timestamps)
                            },
                            "timestamp": now
                        }
        return None
