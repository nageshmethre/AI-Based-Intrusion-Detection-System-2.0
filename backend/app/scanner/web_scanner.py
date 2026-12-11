"""Web Application Attack Scanner & Defensive Security Posture Inspector.

Performs defensive web application auditing, security header analysis,
sensitive file exposure checks, and WAF / attack vector resistance tests.
"""

import ipaddress
import time
import re
import socket
import ssl
import uuid
import logging
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin
from typing import Dict, Any, List, Optional, Tuple
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger("WebScanner")

SENSITIVE_PATHS = [
    {"path": "/.env", "name": "Environment Config File", "severity": "CRITICAL", "desc": "Contains secrets, database credentials, and API keys."},
    {"path": "/.git/HEAD", "name": "Git Repository Metadata", "severity": "CRITICAL", "desc": "Exposes full internal repository and source code."},
    {"path": "/config.json", "name": "Application Configuration", "severity": "HIGH", "desc": "May leak internal database connection strings or settings."},
    {"path": "/wp-config.php", "name": "WordPress Config", "severity": "CRITICAL", "desc": "Exposes database passwords and auth salt keys."},
    {"path": "/backup.sql", "name": "Database Backup File", "severity": "CRITICAL", "desc": "Full database dump publicly accessible."},
    {"path": "/phpinfo.php", "name": "PHP Diagnostic Info", "severity": "HIGH", "desc": "Reveals complete PHP runtime environment and server paths."},
    {"path": "/admin/", "name": "Administrative Interface", "severity": "LOW", "desc": "Exposed admin login gateway discovered."},
    {"path": "/robots.txt", "name": "Robots Exclusion File", "severity": "INFO", "desc": "Inspect disallowed directories for sensitive endpoints."}
]

SECURITY_HEADERS = [
    {
        "header": "Content-Security-Policy",
        "name": "Content Security Policy (CSP)",
        "severity": "HIGH",
        "desc": "Mitigates Cross-Site Scripting (XSS) and data injection attacks by restricting sources of executable scripts.",
        "remediation": "Add 'Content-Security-Policy: default-src \\'self\\'; script-src \\'self\\';' header."
    },
    {
        "header": "Strict-Transport-Security",
        "name": "HTTP Strict Transport Security (HSTS)",
        "severity": "HIGH",
        "desc": "Enforces secure HTTPS connections and prevents SSL-stripping man-in-the-middle attacks.",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header."
    },
    {
        "header": "X-Frame-Options",
        "name": "Anti-Clickjacking (X-Frame-Options)",
        "severity": "MEDIUM",
        "desc": "Prevents the website from being rendered inside an invisible iframe by malicious third-party sites.",
        "remediation": "Configure 'X-Frame-Options: DENY' or 'SAMEORIGIN'."
    },
    {
        "header": "X-Content-Type-Options",
        "name": "MIME Sniffing Prevention",
        "severity": "LOW",
        "desc": "Instructs browsers to strictly honor the declared Content-Type header and not sniff MIME types.",
        "remediation": "Configure 'X-Content-Type-Options: nosniff'."
    },
    {
        "header": "Referrer-Policy",
        "name": "Referrer Leak Protection",
        "severity": "LOW",
        "desc": "Controls how much referrer information (paths, query parameters) is included with outgoing requests.",
        "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin'."
    },
    {
        "header": "Permissions-Policy",
        "name": "Browser Feature Permissions Policy",
        "severity": "LOW",
        "desc": "Restricts browser access to hardware APIs such as camera, microphone, and geolocation.",
        "remediation": "Set 'Permissions-Policy: camera=(), microphone=(), geolocation=()'."
    }
]

ATTACK_VECTOR_PAYLOADS = [
    {
        "type": "SQL_INJECTION",
        "name": "SQL Injection (SQLi) Probe",
        "payload": "' OR '1'='1' --",
        "category": "Injection Attack",
        "severity": "CRITICAL"
    },
    {
        "type": "XSS",
        "name": "Cross-Site Scripting (XSS) Probe",
        "payload": "<script>alert('SOC_TEST')</script>",
        "category": "Client-Side Injection",
        "severity": "HIGH"
    },
    {
        "type": "PATH_TRAVERSAL",
        "name": "Directory Path Traversal Probe",
        "payload": "../../../../etc/passwd",
        "category": "Arbitrary File Disclosure",
        "severity": "CRITICAL"
    },
    {
        "type": "COMMAND_INJECTION",
        "name": "OS Command Injection Probe",
        "payload": "; echo CYBERSOC_TEST_CMD ;",
        "category": "Remote Code Execution",
        "severity": "CRITICAL"
    }
]


def _assert_safe_web_target(raw_url: str, host_only: str) -> None:
    """Block SSRF against cloud instance metadata or link-local endpoints and non-HTTP schemes."""
    low = (raw_url or "").strip().lower()
    if "://" in low and not low.startswith(("http://", "https://")):
        raise ValueError("Only http:// and https:// URLs are permitted for security scanning.")
    h = (host_only or "").strip().lower()
    if h in ("metadata.google.internal", "metadata", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"):
        raise ValueError(f"Target host '{h}' is blocked by SSRF metadata protection policy.")
    try:
        ip_obj = ipaddress.ip_address(h)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            raise ValueError(f"Link-local or multicast IP '{h}' is blocked by SSRF protection policy.")
    except ValueError as ve:
        if "SSRF" in str(ve):
            raise
    try:
        for info in socket.getaddrinfo(h, None):
            resolved = str(info[4][0]).split("%")[0]
            rip = ipaddress.ip_address(resolved)
            if rip.is_link_local or str(rip) in ("169.254.169.254", "100.100.100.200"):
                raise ValueError(f"Target hostname '{h}' resolved to restricted link-local metadata IP '{resolved}'.")
    except ValueError as ve:
        if "SSRF" in str(ve) or "restricted" in str(ve):
            raise
    except Exception:
        pass


def audit_website(target_url: str, check_exposures: bool = True, test_waf: bool = True) -> Dict[str, Any]:
    """Execute a comprehensive web security & attack posture audit on a target URL."""
    start_time = time.time()
    
    # Normalize URL
    raw_in = (target_url or "").strip()
    if not raw_in:
        raise ValueError("Target URL cannot be empty.")
    if "://" in raw_in and not raw_in.lower().startswith(("http://", "https://")):
        raise ValueError("Only http:// and https:// URLs are permitted.")
    if not raw_in.startswith(("http://", "https://")):
        target_url = "http://" + raw_in
    else:
        target_url = raw_in

    parsed = urlparse(target_url)
    _assert_safe_web_target(target_url, parsed.hostname or "")
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    is_https = parsed.scheme.lower() == "https"

    findings = []
    headers_analyzed = {}
    exposure_results = []
    attack_test_results = []
    server_info = {
        "target_url": target_url,
        "base_url": base_url,
        "host": parsed.netloc,
        "is_https": is_https,
        "status_code": None,
        "response_time_ms": None,
        "server_banner": "Unknown",
        "powered_by": "None",
        "cookies_analyzed": 0
    }

    session = requests.Session()
    session.headers.update({
        "User-Agent": "CyberSOC-WebAttackScanner/2.0 (Security Audit; https://cybersoc.local)"
    })

    # --- Phase 1: Baseline Request & Server Fingerprint ---
    try:
        t0 = time.time()
        resp = session.get(target_url, timeout=5, allow_redirects=True, verify=False)
        latency = round((time.time() - t0) * 1000, 2)
        
        server_info["status_code"] = resp.status_code
        server_info["response_time_ms"] = latency
        server_info["final_url"] = resp.url
        
        # Check banners
        server_hdr = resp.headers.get("Server")
        if server_hdr:
            server_info["server_banner"] = server_hdr
            if re.search(r"\d+\.\d+", server_hdr):
                findings.append({
                    "id": "SERVER_VERSION_LEAK",
                    "title": f"Server Banner Leaks Exact Version ({server_hdr})",
                    "severity": "LOW",
                    "category": "Information Disclosure",
                    "description": f"The web server exposes detailed software version string '{server_hdr}'. Attackers use this to identify known CVEs.",
                    "evidence": f"Server: {server_hdr}",
                    "remediation": "Disable detailed server tokens in server configuration (e.g., ServerTokens Prod in Apache, server_tokens off in Nginx)."
                })

        powered_hdr = resp.headers.get("X-Powered-By")
        if powered_hdr:
            server_info["powered_by"] = powered_hdr
            findings.append({
                "id": "X_POWERED_BY_LEAK",
                "title": f"Technology Stack Disclosure via X-Powered-By ({powered_hdr})",
                "severity": "LOW",
                "category": "Information Disclosure",
                "description": f"The response header discloses backend framework '{powered_hdr}'.",
                "evidence": f"X-Powered-By: {powered_hdr}",
                "remediation": "Remove the 'X-Powered-By' header in backend application middleware."
            })

        # --- Phase 2: Security Headers Audit ---
        for sec in SECURITY_HEADERS:
            hdr_name = sec["header"]
            val = resp.headers.get(hdr_name)
            if val:
                headers_analyzed[hdr_name] = {
                    "status": "PRESENT",
                    "value": val,
                    "name": sec["name"]
                }
            else:
                # If site is HTTP and testing HSTS, skip or mark appropriately
                if hdr_name == "Strict-Transport-Security" and not is_https:
                    headers_analyzed[hdr_name] = {
                        "status": "NOT_APPLICABLE",
                        "value": None,
                        "name": sec["name"]
                    }
                    continue

                headers_analyzed[hdr_name] = {
                    "status": "MISSING",
                    "value": None,
                    "name": sec["name"]
                }
                findings.append({
                    "id": f"MISSING_{hdr_name.replace('-', '_').upper()}",
                    "title": f"Missing Security Header: {sec['name']}",
                    "severity": sec["severity"],
                    "category": "Security Misconfiguration",
                    "description": sec["desc"],
                    "evidence": f"{hdr_name} header not returned by server.",
                    "remediation": sec["remediation"]
                })

        # Check HTTPS
        if not is_https:
            findings.append({
                "id": "INSECURE_HTTP_TRANSPORT",
                "title": "Cleartext HTTP Transport in Use",
                "severity": "HIGH",
                "category": "Cryptographic Failures",
                "description": "The target website is operating over unencrypted HTTP. All data, credentials, and cookies are transmitted in cleartext.",
                "evidence": f"Protocol: {parsed.scheme.upper()}://",
                "remediation": "Deploy a valid TLS/SSL certificate and configure 301 redirection to HTTPS."
            })

        # Cookie security
        cookies = resp.cookies
        server_info["cookies_analyzed"] = len(cookies)
        for cookie in cookies:
            cookie_issues = []
            if not cookie.secure and is_https:
                cookie_issues.append("Missing 'Secure' flag")
            if not cookie.has_nonstandard_attr("HttpOnly") and not getattr(cookie, "httponly", False):
                cookie_issues.append("Missing 'HttpOnly' flag")
            if cookie_issues:
                findings.append({
                    "id": f"INSECURE_COOKIE_{cookie.name}",
                    "title": f"Insecure Cookie Flags on '{cookie.name}'",
                    "severity": "MEDIUM",
                    "category": "Session Management",
                    "description": f"Cookie '{cookie.name}' is missing security flags: {', '.join(cookie_issues)}.",
                    "evidence": f"Cookie: {cookie.name}={cookie.value[:10]}...",
                    "remediation": "Set 'Secure' and 'HttpOnly' flags on all session and sensitive cookies."
                })

    except Exception as e:
        return {
            "target_url": target_url,
            "status": "FAILED",
            "error": f"Failed to connect to target website: {str(e)}",
            "findings": [],
            "overall_score": 0,
            "grade": "N/A"
        }

    # --- Phase 3: Dangerous Path & Sensitive File Exposure Check ---
    if check_exposures:
        for path_entry in SENSITIVE_PATHS:
            test_path = path_entry["path"]
            check_url = urljoin(base_url, test_path)
            try:
                head_resp = session.get(check_url, timeout=3, allow_redirects=False, verify=False)
                # Check if it returned 200 OK with actual content
                is_exposed = head_resp.status_code == 200 and len(head_resp.content) > 10
                
                exposure_results.append({
                    "path": test_path,
                    "tested_url": check_url,
                    "status_code": head_resp.status_code,
                    "exposed": is_exposed,
                    "name": path_entry["name"]
                })

                if is_exposed:
                    findings.append({
                        "id": f"EXPOSED_PATH_{test_path.replace('/', '_').replace('.', '_')}",
                        "title": f"Exposed Sensitive Resource: {path_entry['name']} ({test_path})",
                        "severity": path_entry["severity"],
                        "category": "Security Exposure",
                        "description": f"The file '{test_path}' returned HTTP 200 OK without authentication. {path_entry['desc']}",
                        "evidence": f"HTTP {head_resp.status_code} at {check_url} ({len(head_resp.content)} bytes)",
                        "remediation": f"Block public access to '{test_path}' via web server configuration or move files outside document root."
                    })
            except Exception:
                exposure_results.append({
                    "path": test_path,
                    "tested_url": check_url,
                    "status_code": 0,
                    "exposed": False,
                    "name": path_entry["name"]
                })

    # --- Phase 4: Web Attack Vector & WAF Defense Audit ---
    if test_waf:
        for atk in ATTACK_VECTOR_PAYLOADS:
            test_url = f"{target_url}{'&' if '?' in target_url else '?'}sec_probe={requests.utils.quote(atk['payload'])}"
            try:
                atk_resp = session.get(test_url, timeout=3, verify=False)
                # Check status: if 403 / 400 / 406, WAF is actively dropping or filtering the request!
                is_blocked_by_waf = atk_resp.status_code in [400, 403, 406, 429]
                reflected = atk["payload"] in atk_resp.text if atk["type"] == "XSS" else False

                attack_test_results.append({
                    "attack_type": atk["type"],
                    "name": atk["name"],
                    "category": atk["category"],
                    "payload": atk["payload"],
                    "status_code": atk_resp.status_code,
                    "waf_blocked": is_blocked_by_waf,
                    "reflected": reflected
                })

                if reflected:
                    findings.append({
                        "id": f"REFLECTED_{atk['type']}",
                        "title": f"Potential XSS: Unfiltered Script Reflection Detected",
                        "severity": "CRITICAL",
                        "category": "Client-Side Injection",
                        "description": "The test script payload was reflected back in the HTTP response body without HTML sanitization.",
                        "evidence": f"Reflected in response from {test_url}",
                        "remediation": "Apply context-aware output encoding (e.g., OWASP Java Encoder or React JSX sanitization) before rendering user input."
                    })
                elif not is_blocked_by_waf and atk_resp.status_code == 200:
                    findings.append({
                        "id": f"UNFILTERED_{atk['type']}",
                        "title": f"No Active WAF Filtering for {atk['name']}",
                        "severity": "LOW",
                        "category": "Defense in Depth",
                        "description": f"The web endpoint processed the {atk['name']} payload with HTTP 200 OK. An active WAF/IPS rule was not triggered at the reverse proxy layer.",
                        "evidence": f"Server returned HTTP 200 to probe '{atk['payload']}'",
                        "remediation": "Ensure parameterized queries and deploy a Web Application Firewall (ModSecurity, Cloudflare, or AWS WAF) to block malicious inputs."
                    })

            except Exception as e:
                attack_test_results.append({
                    "attack_type": atk["type"],
                    "name": atk["name"],
                    "category": atk["category"],
                    "payload": atk["payload"],
                    "status_code": 0,
                    "waf_blocked": False,
                    "error": str(e)
                })

    # --- Phase 5: Score Calculation & Grading ---
    score = 100
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        if sev == "CRITICAL":
            score -= 25
        elif sev == "HIGH":
            score -= 15
        elif sev == "MEDIUM":
            score -= 8
        elif sev == "LOW":
            score -= 3

    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
        risk_level = "LOW"
    elif score >= 75:
        grade = "B"
        risk_level = "MODERATE"
    elif score >= 60:
        grade = "C"
        risk_level = "ELEVATED"
    elif score >= 40:
        grade = "D"
        risk_level = "HIGH"
    else:
        grade = "F"
        risk_level = "CRITICAL"

    duration = round(time.time() - start_time, 2)

    return {
        "status": "COMPLETED",
        "target_url": target_url,
        "scan_timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_seconds": duration,
        "overall_score": score,
        "grade": grade,
        "risk_level": risk_level,
        "summary": severity_counts,
        "total_findings": len(findings),
        "server_info": server_info,
        "headers_analyzed": headers_analyzed,
        "exposure_results": exposure_results,
        "attack_test_results": attack_test_results,
        "findings": findings
    }


WEBSITE_DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445,
    587, 993, 995, 1433, 3000, 3306, 3389, 5432, 6379, 8000, 8080, 8443
]


def _normalize_website_input(raw_target: str) -> Dict[str, Any]:
    """Normalize any user website input (domain, URL, host:port, IP) safely."""
    raw = (raw_target or "").strip()
    if not raw:
        raise ValueError("Website URL or domain cannot be empty.")

    had_scheme = raw.startswith(("http://", "https://"))
    candidate = raw if had_scheme else f"http://{raw}"
    parsed_tmp = urlparse(candidate)
    host_only = (parsed_tmp.hostname or raw.split("/")[0].split(":")[0]).strip().lower()
    if not host_only:
        raise ValueError(f"Could not extract a valid hostname from '{raw}'.")

    is_local_hint = (
        host_only in ("localhost", "127.0.0.1", "::1")
        or host_only.startswith(("192.168.", "10.", "172."))
    )
    if not had_scheme:
        scheme = "http" if is_local_hint else "https"
        normalized_url = f"{scheme}://{raw}"
    else:
        normalized_url = raw

    parsed = urlparse(normalized_url)
    _assert_safe_web_target(normalized_url, host_only)
    explicit_port = parsed.port
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    return {
        "input_target": raw,
        "normalized_url": normalized_url,
        "base_url": base_url,
        "scheme": parsed.scheme.lower(),
        "hostname": host_only,
        "explicit_port": explicit_port,
        "is_local_hint": is_local_hint,
        "had_scheme": had_scheme,
    }


def _resolve_website_ips(hostname: str) -> Dict[str, Any]:
    """Resolve IPv4/IPv6 addresses, reverse PTR, and GeoIP intelligence for a website hostname."""
    from backend.app.intelligence.geoip import get_ip_intel

    ipv4_list: List[str] = []
    ipv6_list: List[str] = []
    dns_error = None

    try:
        infos = socket.getaddrinfo(hostname, None)
        for family, _, _, _, sockaddr in infos:
            ip_val = str(sockaddr[0]).split("%")[0].strip()
            if family == socket.AF_INET and ip_val not in ipv4_list:
                ipv4_list.append(ip_val)
            elif family == socket.AF_INET6 and ip_val not in ipv6_list:
                ipv6_list.append(ip_val)
    except Exception as e:
        dns_error = str(e)

    all_ips = ipv4_list + ipv6_list
    primary_ip = ipv4_list[0] if ipv4_list else (ipv6_list[0] if ipv6_list else None)
    reverse_dns = None
    if primary_ip:
        try:
            reverse_dns = socket.gethostbyaddr(primary_ip)[0]
        except Exception:
            reverse_dns = None

    geo_intel = get_ip_intel(primary_ip) if primary_ip else {
        "ip": "Unresolved",
        "type": "UNRESOLVED",
        "country": "DNS Lookup Failed",
        "country_code": "ERR",
        "city": "N/A",
        "isp": dns_error or "Unknown",
    }

    return {
        "hostname": hostname,
        "resolved": bool(all_ips),
        "primary_ip": primary_ip,
        "ipv4_addresses": ipv4_list,
        "ipv6_addresses": ipv6_list,
        "all_ips": all_ips,
        "reverse_dns": reverse_dns,
        "geo_intel": geo_intel,
        "dns_error": dns_error,
    }


def _inspect_tls_certificate(hostname: str, port: int = 443) -> Dict[str, Any]:
    """Inspect real TLS/SSL handshake certificate details for a website."""
    result: Dict[str, Any] = {
        "has_tls": False,
        "port": int(port),
        "tls_version": None,
        "cipher": None,
        "issuer": None,
        "subject_cn": None,
        "valid_until": None,
        "days_remaining": None,
        "expired": False,
        "expiring_soon": False,
        "verified": False,
        "error": None,
    }
    try:
        try:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            ctx = ssl.create_default_context()
        with socket.create_connection((hostname, int(port)), timeout=3.0) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                result["has_tls"] = True
                result["verified"] = True
                result["tls_version"] = ssock.version()
                cipher_info = ssock.cipher()
                result["cipher"] = cipher_info[0] if cipher_info else None

                issuer_dict = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
                subject_dict = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}
                result["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA"
                result["subject_cn"] = subject_dict.get("commonName") or hostname

                not_after = cert.get("notAfter")
                if not_after:
                    result["valid_until"] = not_after
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (exp_dt - datetime.utcnow()).days
                    result["days_remaining"] = days_left
                    result["expired"] = days_left < 0
                    result["expiring_soon"] = 0 <= days_left <= 21
    except ssl.SSLCertVerificationError as e:
        result["has_tls"] = True
        result["verified"] = False
        result["error"] = f"Certificate verification warning: {e.verify_message}"
        try:
            unverified_ctx = ssl._create_unverified_context()
            with socket.create_connection((hostname, int(port)), timeout=3.0) as s2:
                with unverified_ctx.wrap_socket(s2, server_hostname=hostname) as ss2:
                    result["tls_version"] = ss2.version()
                    c2 = ss2.cipher()
                    result["cipher"] = c2[0] if c2 else None
        except Exception:
            pass
    except Exception as e:
        result["error"] = str(e)
    return result


def _collect_website_attack_history(
    hostname: str,
    normalized_url: str,
    all_ips: List[str],
) -> Dict[str, Any]:
    """Query CyberShield SQLite telemetry for real recorded attacks and past scans on this website/IP."""
    from sqlalchemy import or_, desc
    from backend.app.database.connection import SessionLocal
    from backend.app.database.models import (
        ThreatAlert, NetworkEvent, SecurityEvent, WebsiteScanReport
    )

    host_l = (hostname or "").lower()
    url_l = (normalized_url or "").lower()
    ip_set = set(all_ips or [])

    alerts_matched = []
    malicious_net_count = 0
    suspicious_web_count = 0
    previous_scans_count = 0
    category_counts: Dict[str, int] = {}
    recent_incidents: List[Dict[str, Any]] = []

    with SessionLocal() as db:
        if ip_set:
            malicious_net_count = (
                db.query(NetworkEvent)
                .filter(
                    NetworkEvent.is_malicious == True,
                    or_(NetworkEvent.src_ip.in_(ip_set), NetworkEvent.dst_ip.in_(ip_set)),
                )
                .count()
            )
            net_cats = (
                db.query(NetworkEvent.prediction)
                .filter(
                    NetworkEvent.is_malicious == True,
                    or_(NetworkEvent.src_ip.in_(ip_set), NetworkEvent.dst_ip.in_(ip_set)),
                )
                .limit(200)
                .all()
            )
            for (pred,) in net_cats:
                lbl = pred or "Network Threat"
                category_counts[lbl] = category_counts.get(lbl, 0) + 1

        sec_rows = db.query(SecurityEvent).filter(SecurityEvent.is_suspicious == True).order_by(desc(SecurityEvent.timestamp)).limit(250).all()
        for se in sec_rows:
            meta_s = str(se.metadata_json or "").lower()
            ep_s = (se.endpoint or "").lower()
            if (se.src_ip in ip_set) or (host_l and (host_l in meta_s or host_l in ep_s)):
                suspicious_web_count += 1
                lbl = se.threat_indicator or "Web Attack"
                category_counts[lbl] = category_counts.get(lbl, 0) + 1
                if len(recent_incidents) < 10:
                    recent_incidents.append({
                        "source": "WEB_EVENT",
                        "timestamp": se.timestamp.isoformat() + "Z" if se.timestamp else None,
                        "category": lbl,
                        "severity": "HIGH",
                        "status": f"HTTP {se.status_code}",
                        "summary": f"{se.http_method} {se.endpoint} from {se.src_ip}",
                    })

        alert_rows = db.query(ThreatAlert).order_by(desc(ThreatAlert.timestamp)).limit(300).all()
        for al in alert_rows:
            details_s = str(al.details_json or "").lower()
            text_s = f"{al.title or ''} {al.description or ''} {details_s}".lower()
            matched_ip = (al.src_ip in ip_set) or (al.dst_ip in ip_set)
            matched_host = bool(host_l) and (host_l in text_s or url_l in text_s)
            if matched_ip or matched_host:
                alerts_matched.append(al)
                cat = al.threat_category or "Security Alert"
                category_counts[cat] = category_counts.get(cat, 0) + 1
                if len(recent_incidents) < 12:
                    recent_incidents.append({
                        "source": "THREAT_ALERT",
                        "id": al.id,
                        "timestamp": al.timestamp.isoformat() + "Z" if al.timestamp else None,
                        "category": cat,
                        "severity": al.severity,
                        "status": al.status,
                        "summary": al.title,
                    })

        if ip_set:
            previous_scans_count = (
                db.query(WebsiteScanReport)
                .filter(or_(WebsiteScanReport.hostname == host_l, WebsiteScanReport.primary_ip.in_(ip_set)))
                .count()
            )
        else:
            previous_scans_count = (
                db.query(WebsiteScanReport)
                .filter(WebsiteScanReport.hostname == host_l)
                .count()
            )

    resolved_count = sum(
        1 for a in alerts_matched
        if a.status in ("RESOLVED", "RESOLVED_BY_AI", "MITIGATION_VERIFIED", "FALSE_POSITIVE")
    )
    active_count = len(alerts_matched) - resolved_count
    total_attacks = len(alerts_matched) + malicious_net_count + suspicious_web_count

    breakdown_list = [
        {"category": k, "count": v}
        for k, v in sorted(category_counts.items(), key=lambda x: x[1], reverse=True)
    ]

    return {
        "total_attacks_happened": total_attacks,
        "threat_alerts_count": len(alerts_matched),
        "malicious_network_flows_count": malicious_net_count,
        "suspicious_http_events_count": suspicious_web_count,
        "active_threats_count": max(0, active_count),
        "resolved_or_blocked_count": resolved_count,
        "previous_scans_count": previous_scans_count,
        "breakdown_by_category": breakdown_list,
        "recent_incidents": recent_incidents[:10],
        "telemetry_note": (
            f"Count reflects {total_attacks} authentic incident(s) observed in CyberShield SOC logs & scans for {hostname}"
            + (f" ({', '.join(sorted(ip_set)[:3])})." if ip_set else ".")
        ),
    }


def _predict_upcoming_attacks(
    hostname: str,
    is_https: bool,
    tls_info: Dict[str, Any],
    web_audit: Dict[str, Any],
    open_ports: List[Dict[str, Any]],
    ip_safety: Dict[str, Any],
    attack_history: Dict[str, Any],
) -> Dict[str, Any]:
    """Forecast upcoming cyberattack likelihoods using open ports, web defenses, historical momentum & ML probabilities."""
    open_port_nums = {int(p.get("port", 0)) for p in (open_ports or [])}
    headers = web_audit.get("headers_analyzed", {}) if isinstance(web_audit, dict) else {}
    findings = web_audit.get("findings", []) if isinstance(web_audit, dict) else []
    exposures = web_audit.get("exposure_results", []) if isinstance(web_audit, dict) else []
    waf_tests = web_audit.get("attack_test_results", []) if isinstance(web_audit, dict) else []

    missing_csp = headers.get("Content-Security-Policy", {}).get("status") == "MISSING"
    missing_hsts = headers.get("Strict-Transport-Security", {}).get("status") == "MISSING"
    missing_xfo = headers.get("X-Frame-Options", {}).get("status") == "MISSING"
    unfiltered_waf = any((not w.get("waf_blocked")) and w.get("status_code") == 200 for w in waf_tests)
    reflected_xss = any(w.get("reflected") for w in waf_tests)
    exposed_sensitive = [e.get("path") for e in exposures if e.get("exposed")]
    cookie_weak = any(str(f.get("id", "")).startswith("INSECURE_COOKIE_") for f in findings)
    server_hdr = str((web_audit.get("server_info") or {}).get("server_banner", "")).lower()
    has_edge_cdn = any(cdn in server_hdr for cdn in ("cloudflare", "akamai", "fastly", "cloudfront", "gws", "edge"))

    past_total = int(attack_history.get("total_attacks_happened", 0))
    cat_map = {b["category"].lower(): b["count"] for b in attack_history.get("breakdown_by_category", [])}

    # Query Random Forest engine against a representative service flow for empirical ML prior
    ml_probs: Dict[str, float] = {}
    try:
        from backend.app.main import app_state
        ai_eng = app_state.ai_engine
        if ai_eng and ai_eng.is_loaded:
            rep_port = 443 if 443 in open_port_nums else (80 if 80 in open_port_nums else (next(iter(open_port_nums), 80)))
            lat_ms = float((web_audit.get("server_info") or {}).get("response_time_ms") or 45.0)
            probe_res = ai_eng.predict_flow({
                "src_port": 52400,
                "dst_port": rep_port,
                "destination_port": rep_port,
                "flow_duration": max(1000.0, lat_ms * 1000.0),
                "total_fwd_packets": 8 + len(open_port_nums) * 2,
                "total_bwd_packets": 6,
                "total_fwd_len": 1200.0,
                "total_bwd_len": 4800.0,
                "flow_bytes_per_sec": 60000.0,
                "flow_pkts_per_sec": 120.0 + len(open_port_nums) * 15.0,
                "avg_pkt_size": 420.0,
            })
            ml_probs = probe_res.get("probabilities") or {}
    except Exception:
        ml_probs = {}

    forecasts: List[Dict[str, Any]] = []

    # 1. XSS & Client-Side Injection
    xss_prob = 18 + (24 if missing_csp else 0) + (14 if cookie_weak else 0) + (18 if missing_xfo else 0)
    if reflected_xss:
        xss_prob += 30
    elif unfiltered_waf:
        xss_prob += 12
    if any("xss" in c or "script" in c for c in cat_map):
        xss_prob += 15
    xss_triggers = []
    if missing_csp:
        xss_triggers.append("Missing Content-Security-Policy (CSP)")
    if cookie_weak:
        xss_triggers.append("Session cookies missing HttpOnly/Secure flags")
    if reflected_xss:
        xss_triggers.append("Unfiltered script reflection verified in HTTP response")
    if missing_xfo:
        xss_triggers.append("Missing X-Frame-Options clickjacking guard")
    if not xss_triggers:
        xss_triggers.append("Public HTTP/HTTPS surface exposed to automated browser payload probes")
    xss_p = min(94, max(10, xss_prob))
    forecasts.append({
        "attack_type": "Cross-Site Scripting (XSS) & Clickjacking",
        "probability_percent": xss_p,
        "risk_level": "CRITICAL" if xss_p >= 75 else ("HIGH" if xss_p >= 55 else ("MEDIUM" if xss_p >= 35 else "LOW")),
        "expected_window": "Imminent Probe Risk" if xss_p >= 60 else "Near-Term Exposure",
        "trigger_signals": xss_triggers,
        "preventive_action": "Deploy strict Content-Security-Policy, HttpOnly/Secure cookies, and X-Frame-Options: DENY.",
    })

    # 2. Credential Brute-Force & Account Takeover
    bf_ports = sorted(open_port_nums.intersection({21, 22, 23, 25, 110, 1433, 3306, 3389, 5432, 5900}))
    bf_prob = 15 + len(bf_ports) * 18 + (16 if "/admin/" in exposed_sensitive else 0) + int(ml_probs.get("BruteForce", 0.0) * 30)
    if any("brute" in c or "auth" in c for c in cat_map):
        bf_prob += 20
    bf_triggers = []
    if bf_ports:
        bf_triggers.append(f"Authentication/DB service ports open: {bf_ports}")
    if "/admin/" in exposed_sensitive:
        bf_triggers.append("Exposed /admin/ login gateway detected")
    if not bf_triggers:
        bf_triggers.append("Standard login/API credential stuffing baseline across public websites")
    bf_p = min(94, max(12, bf_prob))
    forecasts.append({
        "attack_type": "Credential Brute-Force & Unauthorized Login Spray",
        "probability_percent": bf_p,
        "risk_level": "CRITICAL" if bf_p >= 75 else ("HIGH" if bf_p >= 55 else ("MEDIUM" if bf_p >= 35 else "LOW")),
        "expected_window": "Immediate Target" if bf_ports else "Moderate Routine Scanning",
        "trigger_signals": bf_triggers,
        "preventive_action": "Enforce MFA, rate limiting, and restrict SSH/RDP/DB ports from untrusted public access.",
    })

    # 3. SQL / File Exposure & Injection Exploits
    sqli_prob = 14 + len(exposed_sensitive) * 20 + (18 if 3306 in open_port_nums or 5432 in open_port_nums or 1433 in open_port_nums else 0)
    if unfiltered_waf:
        sqli_prob += 15
    if any("sql" in c or "injection" in c for c in cat_map):
        sqli_prob += 22
    sqli_triggers = []
    if exposed_sensitive:
        sqli_triggers.append(f"Sensitive paths accessible: {', '.join(exposed_sensitive[:4])}")
    if unfiltered_waf:
        sqli_triggers.append("HTTP 200 returned without WAF filtering on SQLi/LFI test probe")
    if not sqli_triggers:
        sqli_triggers.append("Automated vulnerability bots continuously fuzz query parameters & .env/.git paths")
    sqli_p = min(94, max(10, sqli_prob))
    forecasts.append({
        "attack_type": "SQL Injection & Sensitive Config Harvesting (.env/.git)",
        "probability_percent": sqli_p,
        "risk_level": "CRITICAL" if sqli_p >= 75 else ("HIGH" if sqli_p >= 55 else ("MEDIUM" if sqli_p >= 35 else "LOW")),
        "expected_window": "Imminent Exploitation Risk" if exposed_sensitive else "Routine Crawler Fuzzing",
        "trigger_signals": sqli_triggers,
        "preventive_action": "Remove sensitive config files from web root, parameterize SQL queries, and enable WAF rules.",
    })

    # 4. DDoS / HTTP Layer Flood
    dos_prob = 22 + (14 if 80 in open_port_nums and 443 in open_port_nums else 8) + (-14 if has_edge_cdn else 14) + int(ml_probs.get("DoS", 0.0) * 35)
    if past_total > 0:
        dos_prob += min(25, past_total * 5)
    dos_triggers = [
        f"Public web port(s) accepting traffic ({sorted(open_port_nums.intersection({80, 443, 8000, 8080, 8443})) or ['HTTP/HTTPS']})"
    ]
    if has_edge_cdn:
        dos_triggers.append(f"Edge CDN/WAF banner detected ({server_hdr}) — lowers flood amplification impact")
    else:
        dos_triggers.append("No CDN/Edge WAF mitigation header observed on primary response")
    dos_p = min(94, max(14, dos_prob))
    forecasts.append({
        "attack_type": "HTTP Flood / Distributed Denial-of-Service (DoS/DDoS)",
        "probability_percent": dos_p,
        "risk_level": "CRITICAL" if dos_p >= 75 else ("HIGH" if dos_p >= 55 else ("MEDIUM" if dos_p >= 35 else "LOW")),
        "expected_window": "Ongoing Threat Surface" if not has_edge_cdn else "Mitigated by Edge Layer",
        "trigger_signals": dos_triggers,
        "preventive_action": "Enable rate limiting per IP, SYN cookies, and edge CDN DDoS scrubbing.",
    })

    # 5. Port Reconnaissance, MitM & TLS Downgrade
    infra_ports = sorted(open_port_nums.intersection({135, 139, 445, 6379, 27017}))
    recon_prob = 20 + len(infra_ports) * 18 + (24 if not is_https else 0) + (12 if missing_hsts else 0) + int(ml_probs.get("PortScan", 0.0) * 30)
    if tls_info.get("expired") or tls_info.get("expiring_soon"):
        recon_prob += 18
    recon_triggers = []
    if infra_ports:
        recon_triggers.append(f"Critical lateral/data infrastructure ports open: {infra_ports}")
    if not is_https:
        recon_triggers.append("Cleartext HTTP used (susceptible to MitM interception)")
    if missing_hsts:
        recon_triggers.append("Missing HSTS header permits TLS downgrade attempts")
    if not recon_triggers:
        recon_triggers.append(f"{len(open_port_nums)} reachable TCP port(s) visible to continuous internet port scanners")
    recon_p = min(94, max(12, recon_prob))
    forecasts.append({
        "attack_type": "Port Reconnaissance, SMB/RPC Pivot & TLS Downgrade",
        "probability_percent": recon_p,
        "risk_level": "CRITICAL" if recon_p >= 75 else ("HIGH" if recon_p >= 55 else ("MEDIUM" if recon_p >= 35 else "LOW")),
        "expected_window": "High Recon Activity" if infra_ports or not is_https else "Baseline Scanner Noise",
        "trigger_signals": recon_triggers,
        "preventive_action": "Block unused TCP infrastructure ports at firewall and enforce HTTPS + HSTS preload.",
    })

    forecasts.sort(key=lambda x: x["probability_percent"], reverse=True)
    overall_upcoming = min(95, int(round(forecasts[0]["probability_percent"] * 0.6 + (100 - ip_safety.get("safety_score", 80)) * 0.4)))
    grade = "CRITICAL" if overall_upcoming >= 75 else ("HIGH" if overall_upcoming >= 55 else ("MODERATE" if overall_upcoming >= 35 else "LOW"))

    return {
        "overall_upcoming_risk_score": overall_upcoming,
        "upcoming_risk_grade": grade,
        "predicted_primary_threat": forecasts[0]["attack_type"],
        "forecasts": forecasts,
        "ml_context": {
            "model": "CIC-IDS2017 Random Forest + Rule Heuristic Hybrid",
            "probabilities": ml_probs,
        },
    }


def analyze_any_website(
    target: str,
    port_spec: Optional[str] = "web_service",
    custom_ports: Optional[List[int]] = None,
    check_exposures: bool = False,
    test_waf: bool = False,
    max_threads: int = 20,
) -> Dict[str, Any]:
    """
    Comprehensive real-time security scan for ANY website URL or domain:
    1. DNS & GeoIP IP resolution (IPv4 + IPv6 + PTR + ASN/ISP/Country)
    2. Real-time TCP port scanning & TLS/SSL certificate inspection
    3. OWASP header/cookie threat check (+ active WAF/path audit if local or authorized)
    4. Authentic recorded attack count & breakdown from CyberShield telemetry DB
    5. Dataset-AI IP safety scoring + Upcoming cyberattack probability forecasting
    6. Cross-platform hardening playbook, Resolution Report, and Desktop notification
    """
    from backend.app.scanner.network_scanner import scan_single_port, parse_port_spec
    from backend.app.intelligence.ip_analyzer import analyze_ip_with_dataset_ai
    from backend.app.defense.firewall import active_defense_manager
    from backend.app.database.connection import SessionLocal
    from backend.app.database.models import WebsiteScanReport, SystemLog
    from backend.app.api.websockets import ws_manager
    from backend.app.notifications.desktop_notifier import desktop_notifier

    t_start = time.time()
    scan_uid = f"WEB-{uuid.uuid4().hex[:10].upper()}"
    norm = _normalize_website_input(target)
    hostname = norm["hostname"]
    target_url = norm["normalized_url"]

    ws_manager.dispatch_from_thread("WEBSITE_SCAN_PROGRESS", {
        "scan_uid": scan_uid,
        "hostname": hostname,
        "stage": "DNS_AND_IP",
        "progress_percent": 15,
        "message": f"Resolving IPv4/IPv6 & GeoIP intelligence for {hostname}..."
    })

    # 1. DNS + IP Resolution
    dns_info = _resolve_website_ips(hostname)
    primary_ip = dns_info["primary_ip"]

    # 2. HTTP / Threat Audit (with clean HTTP fallback if auto-upgraded HTTPS fails)
    ws_manager.dispatch_from_thread("WEBSITE_SCAN_PROGRESS", {
        "scan_uid": scan_uid,
        "hostname": hostname,
        "primary_ip": primary_ip,
        "stage": "HTTP_THREATS",
        "progress_percent": 38,
        "message": f"Auditing TLS/HTTP security headers & threats on {target_url}..."
    })

    is_local = norm["is_local_hint"] or (primary_ip in ("127.0.0.1", "::1") if primary_ip else False)
    allow_active_probes = bool(check_exposures or test_waf)
    web_audit = audit_website(
        target_url=target_url,
        check_exposures=(check_exposures if allow_active_probes else is_local),
        test_waf=(test_waf if allow_active_probes else is_local),
    )
    if web_audit.get("status") == "FAILED" and not norm["had_scheme"] and target_url.startswith("https://"):
        fallback_url = "http://" + norm["input_target"]
        retry_audit = audit_website(
            target_url=fallback_url,
            check_exposures=(check_exposures if allow_active_probes else is_local),
            test_waf=(test_waf if allow_active_probes else is_local),
        )
        if retry_audit.get("status") != "FAILED":
            target_url = fallback_url
            web_audit = retry_audit

    is_https = target_url.startswith("https://")
    tls_port = norm["explicit_port"] if (is_https and norm["explicit_port"]) else 443
    tls_info = _inspect_tls_certificate(hostname, port=tls_port)

    # 3. Live TCP Port Scan against Resolved IP
    ws_manager.dispatch_from_thread("WEBSITE_SCAN_PROGRESS", {
        "scan_uid": scan_uid,
        "hostname": hostname,
        "primary_ip": primary_ip,
        "stage": "PORT_SCAN",
        "progress_percent": 62,
        "message": f"Scanning live service ports on {hostname} ({primary_ip or 'unresolved'})..."
    })

    if custom_ports:
        ports_to_scan = sorted(set(int(p) for p in custom_ports if 1 <= int(p) <= 65535))
    elif port_spec and port_spec != "web_service":
        ports_to_scan = parse_port_spec(port_spec=port_spec)
    else:
        ports_to_scan = list(WEBSITE_DEFAULT_PORTS)

    if norm["explicit_port"] and norm["explicit_port"] not in ports_to_scan:
        ports_to_scan = sorted(set(ports_to_scan + [norm["explicit_port"]]))

    port_results: List[Dict[str, Any]] = []
    if primary_ip:
        with ThreadPoolExecutor(max_workers=min(max_threads, max(1, len(ports_to_scan)))) as executor:
            futures = [executor.submit(scan_single_port, primary_ip, p, 0.55) for p in ports_to_scan]
            for fut in as_completed(futures):
                r = fut.result()
                if r:
                    port_results.append(r)

    port_results.sort(key=lambda x: x["port"])
    open_ports = [r for r in port_results if r["state"] == "OPEN"]
    closed_ports = [r for r in port_results if r["state"] == "CLOSED"]
    filtered_ports = [r for r in port_results if r["state"] == "FILTERED"]

    # 4. Past Attacks Happened on This Website (before persisting current scan)
    ws_manager.dispatch_from_thread("WEBSITE_SCAN_PROGRESS", {
        "scan_uid": scan_uid,
        "hostname": hostname,
        "stage": "ATTACK_INTEL",
        "progress_percent": 82,
        "message": f"Correlating recorded attacks & Dataset-AI upcoming threat forecast..."
    })

    attack_history = _collect_website_attack_history(
        hostname=hostname,
        normalized_url=target_url,
        all_ips=dns_info["all_ips"],
    )

    # 5. Dataset-AI IP Safety Score & Upcoming Attacks Forecast (including per-port history & future risk)
    from backend.app.intelligence.ip_analyzer import (
        collect_port_and_ip_attack_history,
        predict_future_port_and_ip_attacks,
    )
    ip_for_ai = primary_ip or hostname
    ip_safety = analyze_ip_with_dataset_ai(ip_for_ai, open_ports_override=open_ports)

    port_history = collect_port_and_ip_attack_history(
        target_ip=ip_for_ai,
        scanned_ports=ports_to_scan,
        all_ips=dns_info["all_ips"],
    )
    attack_history["per_port_past_attacks"] = port_history.get("per_port_past_attacks", {})
    attack_history["past_attacks_on_ports_count"] = port_history.get("total_past_attacks_on_ports", 0)
    attack_history["total_combined_website_and_ports"] = (
        int(attack_history.get("total_attacks_happened", 0))
        + int(port_history.get("total_past_attacks_on_ports", 0))
    )

    # Integrate TLS certificate threats cleanly into findings
    combined_findings = list(web_audit.get("findings") or [])
    if tls_info.get("expired"):
        combined_findings.insert(0, {
            "id": "TLS_CERT_EXPIRED",
            "title": "Expired SSL/TLS Certificate",
            "severity": "CRITICAL",
            "category": "Cryptographic Failures",
            "description": f"TLS certificate expired on {tls_info.get('valid_until')}.",
            "evidence": str(tls_info),
            "remediation": "Renew SSL/TLS certificate immediately via Let's Encrypt or trusted CA."
        })
    elif tls_info.get("expiring_soon"):
        combined_findings.append({
            "id": "TLS_CERT_EXPIRING_SOON",
            "title": f"TLS Certificate Expiring in {tls_info.get('days_remaining')} Days",
            "severity": "MEDIUM",
            "category": "Cryptographic Failures",
            "description": "Renew certificate before expiration prevents HTTPS outages.",
            "evidence": f"valid_until={tls_info.get('valid_until')}",
            "remediation": "Enable automated certificate renewal (certbot / ACM)."
        })

    upcoming_attacks = _predict_upcoming_attacks(
        hostname=hostname,
        is_https=is_https,
        tls_info=tls_info,
        web_audit=web_audit,
        open_ports=open_ports,
        ip_safety=ip_safety,
        attack_history=attack_history,
    )
    port_future = predict_future_port_and_ip_attacks(
        target_ip=ip_for_ai,
        open_ports=open_ports,
        ip_safety=ip_safety,
        past_history=port_history,
    )
    upcoming_attacks["per_port_future_risk"] = port_future.get("per_port_future_risk", {})
    upcoming_attacks["can_be_attacked"] = port_future.get("can_be_attacked", True)
    upcoming_attacks["future_answer_summary"] = port_future.get("future_answer_summary")

    web_score = int(web_audit.get("overall_score", 70) if web_audit.get("status") != "FAILED" else 50)
    ip_score = int(ip_safety.get("safety_score", 80))
    combined_verdict = "IN DANGER" if (ip_score < 70 or web_score < 60 or upcoming_attacks["overall_upcoming_risk_score"] >= 70) else (
        "MODERATE RISK" if (ip_score < 85 or web_score < 80 or upcoming_attacks["overall_upcoming_risk_score"] >= 45) else "SAFE"
    )

    present_status = {
        "hostname": hostname,
        "primary_ip": primary_ip,
        "website_verdict": combined_verdict,
        "website_score": web_score,
        "ip_safety_score": ip_score,
        "open_ports_count": len(open_ports),
        "open_port_numbers": [p["port"] for p in open_ports],
        "tls_valid": bool(tls_info.get("has_tls") and not tls_info.get("expired")),
        "summary": (
            f"{hostname} ({primary_ip or 'unresolved'}) is presently {combined_verdict}: "
            f"Web Score {web_score}/100, IP Safety {ip_score}/100, {len(open_ports)} OPEN port(s)."
        ),
    }

    # 6. Cross-Platform Remediation & Resolution Report + Desktop Notification
    port_resolution = active_defense_manager.resolve_port_exposure(
        target_ip=primary_ip or hostname,
        safety_report={"safety_score": min(ip_score, web_score), "safety_grade": combined_verdict},
        open_ports=open_ports,
        apply_os_rules=False,
    )

    duration_sec = round(time.time() - t_start, 2)
    scanned_at_iso = datetime.utcnow().isoformat() + "Z"
    res_report_id = (port_resolution.get("resolution_report") or {}).get("report_id")

    full_report = {
        "scan_uid": scan_uid,
        "scanned_at": scanned_at_iso,
        "duration_seconds": duration_sec,
        "input_target": norm["input_target"],
        "normalized_url": target_url,
        "hostname": hostname,
        "dns_info": dns_info,
        "tls_info": tls_info,
        "ports_scan": {
            "total_scanned": len(ports_to_scan),
            "open_ports_count": len(open_ports),
            "closed_ports_count": len(closed_ports),
            "filtered_ports_count": len(filtered_ports),
            "open_ports": open_ports,
            "all_results": port_results,
        },
        "web_audit": {
            "status": web_audit.get("status"),
            "error": web_audit.get("error"),
            "overall_score": web_score,
            "grade": web_audit.get("grade", "B" if is_https else "D"),
            "risk_level": web_audit.get("risk_level", "MODERATE"),
            "server_info": web_audit.get("server_info", {}),
            "headers_analyzed": web_audit.get("headers_analyzed", {}),
            "exposure_results": web_audit.get("exposure_results", []),
            "attack_test_results": web_audit.get("attack_test_results", []),
            "findings": combined_findings,
        },
        "ip_safety": ip_safety,
        "present_status": present_status,
        "attack_history": attack_history,
        "upcoming_attacks": upcoming_attacks,
        "verdict": combined_verdict,
        "os_commands": port_resolution.get("os_commands"),
        "resolution_report_id": res_report_id,
    }

    with SessionLocal() as db:
        row = WebsiteScanReport(
            scan_uid=scan_uid,
            input_target=norm["input_target"],
            normalized_url=target_url,
            hostname=hostname,
            primary_ip=primary_ip,
            resolved_ips_json=dns_info["all_ips"],
            geo_intel_json=dns_info["geo_intel"],
            open_ports_count=len(open_ports),
            open_ports_json=open_ports,
            tls_info_json=tls_info,
            security_score=web_score,
            ip_safety_score=ip_score,
            verdict=combined_verdict,
            attacks_happened_count=attack_history["total_attacks_happened"],
            attack_breakdown_json=attack_history,
            upcoming_attack_risk_score=upcoming_attacks["overall_upcoming_risk_score"],
            upcoming_predictions_json=upcoming_attacks,
            findings_json=combined_findings,
            resolution_report_id=res_report_id,
            full_report_json=full_report,
        )
        db.add(row)
        db.add(SystemLog(
            source="WEBSITE_SCANNER",
            level="WARNING" if combined_verdict == "IN DANGER" else "INFO",
            message=(
                f"Website Scan {scan_uid}: {hostname} ({primary_ip or 'unresolved'}) | "
                f"{len(open_ports)} open port(s) | Attacks Happened: {attack_history['total_attacks_happened']} | "
                f"Upcoming Risk: {upcoming_attacks['overall_upcoming_risk_score']}% | Verdict: {combined_verdict}"
            )
        ))
        db.commit()

    ws_manager.dispatch_from_thread("WEBSITE_SCAN_PROGRESS", {
        "scan_uid": scan_uid,
        "hostname": hostname,
        "primary_ip": primary_ip,
        "stage": "COMPLETED",
        "progress_percent": 100,
        "verdict": combined_verdict,
        "open_ports_count": len(open_ports),
        "attacks_happened_count": attack_history["total_attacks_happened"],
        "upcoming_attack_risk_score": upcoming_attacks["overall_upcoming_risk_score"],
    })

    desktop_notif = desktop_notifier.dispatch(
        title=f"Website Scan: {hostname} is {combined_verdict}",
        message=(
            f"{hostname} ({primary_ip or 'DNS error'}) has {len(open_ports)} open port(s), "
            f"{attack_history['total_attacks_happened']} recorded attack(s), and "
            f"{upcoming_attacks['overall_upcoming_risk_score']}% upcoming threat risk."
        ),
        category="WEBSITE_SECURITY_SCAN",
        severity="HIGH" if combined_verdict == "IN DANGER" else "INFO",
        target_ip=primary_ip or hostname,
        safety_score=ip_score,
        open_ports_count=len(open_ports),
        report_id=res_report_id,
        cooldown_sec=0.0,
    )
    full_report["desktop_notification"] = desktop_notif.get("notification") or desktop_notif
    return full_report

