"""Hybrid Web Application Intrusion Detection Engine.

Combines:
1. Deterministic Rule Signatures (OWASP Top 10: SQLi, XSS, Path Traversal, Command Injection)
2. Sliding-Window Behavioral Correlation (Credential Brute-Force & Volumetric Request Surges)
3. Unsupervised Outlier Anomaly Detection (Isolation Forest)
"""

import re
import time
import urllib.parse
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict
import numpy as np
from sklearn.ensemble import IsolationForest

# Deterministic regex signatures for web attack indicators
SQLI_PATTERNS = [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
    r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
    r"\w*((\%27)|(\'))(\s)*((\%6F)|o|(\%4F))((\%72)|r|(\%52))",
    r"(union(\s)+select)",
    r"(select\s+.*\s+from)",
    r"(insert\s+into)",
    r"(drop\s+table)",
    r"(exec(\s|\+)+(s|x)p\w+)",
    r"(sleep\s*\(\s*\d+\s*\))",
    r"(benchmark\s*\(\s*\d+)",
    r"(\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"
]

XSS_PATTERNS = [
    r"<script[^>]*>[\s\S]*?<\/script>",
    r"javascript:[^\s]*",
    r"on(load|error|click|mouseover|submit|focus|blur)\s*=",
    r"<img[^>]+src[^\w]*=[^\w]*[\"\']?[^>]*>",
    r"<iframe[^>]*>",
    r"document\.(cookie|location|write)",
    r"eval\s*\([^\)]*\)"
]

PATH_TRAVERSAL_PATTERNS = [
    r"\.\./|\.\.\\",
    r"\%2e\%2e\%2f|\%2e\%2e\/|\.\.\%2f",
    r"/etc/passwd|/etc/shadow|/etc/hosts",
    r"c:\\windows\\system32|win\.ini|boot\.ini"
]

CMD_INJECTION_PATTERNS = [
    r";\s*(cat|ls|dir|whoami|net\s+user|ipconfig|ifconfig|curl|wget)\b",
    r"\|\s*(cat|ls|dir|whoami|net\s+user|ipconfig|ifconfig)\b",
    r"\$\([^\)]+\)",
    r"`[^`]+`"
]


class WebThreatDetector:
    """Evaluates HTTP telemetry against deterministic rules and unsupervised anomaly models."""

    def __init__(self):
        # Compiled regex sets
        self.sqli_regex = [re.compile(p, re.IGNORECASE) for p in SQLI_PATTERNS]
        self.xss_regex = [re.compile(p, re.IGNORECASE) for p in XSS_PATTERNS]
        self.traversal_regex = [re.compile(p, re.IGNORECASE) for p in PATH_TRAVERSAL_PATTERNS]
        self.cmd_regex = [re.compile(p, re.IGNORECASE) for p in CMD_INJECTION_PATTERNS]

        # Sliding window brute-force tracker: ip -> list of timestamps
        self.failed_logins: Dict[str, List[float]] = defaultdict(list)
        # Request frequency tracker: ip -> list of timestamps
        self.request_history: Dict[str, List[float]] = defaultdict(list)

        # Unsupervised Isolation Forest model for behavioral anomaly detection
        self.isolation_forest = IsolationForest(
            n_estimators=60,
            contamination=0.04,
            random_state=42
        )
        self._init_anomaly_model()

    def _init_anomaly_model(self):
        """Train Isolation Forest with synthetic normal HTTP telemetry baseline."""
        np.random.seed(42)
        # Features: [payload_size (bytes), query_param_count, path_depth, request_freq_per_sec]
        normal_samples = []
        for _ in range(300):
            size = np.random.normal(loc=350, scale=120)  # Typical payload size
            params = np.random.poisson(lam=1.5)          # 1-3 params
            depth = np.random.randint(1, 4)              # /api/lms/courses
            freq = np.random.exponential(scale=1.2)      # 1-3 req/s
            normal_samples.append([max(10, size), max(0, params), depth, max(0.1, freq)])

        X_normal = np.array(normal_samples)
        self.isolation_forest.fit(X_normal)

    def evaluate_request(
        self,
        src_ip: str,
        endpoint: str,
        method: str,
        query_params: Dict[str, Any],
        body_text: str,
        headers: Dict[str, str],
        status_code: int = 200
    ) -> Optional[Dict[str, Any]]:
        """
        Scan full HTTP request and determine if any cyberattack or anomaly is present.
        Returns None if clean, or a detailed Threat Alert dict if an intrusion indicator is detected.
        """
        now = time.time()
        # Track request frequency
        self.request_history[src_ip] = [t for t in self.request_history[src_ip] if now - t <= 5.0]
        self.request_history[src_ip].append(now)
        req_freq_5s = len(self.request_history[src_ip])

        # Concatenate inspectable payload strings
        decoded_endpoint = urllib.parse.unquote(endpoint)
        params_str = " ".join([f"{k}={v}" for k, v in query_params.items()])
        full_payload = f"{decoded_endpoint} {params_str} {body_text}".lower()

        # -------------------------------------------------------------
        # 1. SQL INJECTION (SQLi)
        # -------------------------------------------------------------
        for regex in self.sqli_regex:
            m = regex.search(full_payload)
            if m:
                matched_fragment = m.group(0)[:60]
                return {
                    "threat_category": "SQL Injection",
                    "severity": "CRITICAL",
                    "confidence": 0.98,
                    "title": "SQL Injection Attack Indicator Detected",
                    "description": f"HTTP {method} request to '{endpoint}' contained SQL syntax injection signature: '{matched_fragment}'.",
                    "evidence": {
                        "matched_signature": matched_fragment,
                        "endpoint": endpoint,
                        "method": method,
                        "payload_snippet": full_payload[:180]
                    },
                    "recommended_action": "Apply immediate application-level rate limiting and inspect parameterized query boundaries.",
                    "detection_engine": "RULE_BASED"
                }

        # -------------------------------------------------------------
        # 2. CROSS-SITE SCRIPTING (XSS)
        # -------------------------------------------------------------
        for regex in self.xss_regex:
            m = regex.search(full_payload)
            if m:
                matched_fragment = m.group(0)[:60]
                return {
                    "threat_category": "Cross-Site Scripting",
                    "severity": "HIGH",
                    "confidence": 0.95,
                    "title": "XSS Script Injection Indicator Detected",
                    "description": f"HTTP {method} to '{endpoint}' contained script execution payload: '{matched_fragment}'.",
                    "evidence": {
                        "matched_signature": matched_fragment,
                        "endpoint": endpoint,
                        "method": method
                    },
                    "recommended_action": "Sanitize user input via HTML entity encoding and enforce strict Content Security Policy (CSP).",
                    "detection_engine": "RULE_BASED"
                }

        # -------------------------------------------------------------
        # 3. DIRECTORY / PATH TRAVERSAL
        # -------------------------------------------------------------
        for regex in self.traversal_regex:
            m = regex.search(full_payload)
            if m:
                matched_fragment = m.group(0)[:50]
                return {
                    "threat_category": "Path Traversal",
                    "severity": "HIGH",
                    "confidence": 0.96,
                    "title": "Path Traversal Attempt Detected",
                    "description": f"Request to '{endpoint}' attempted directory escape sequence: '{matched_fragment}'.",
                    "evidence": {
                        "matched_signature": matched_fragment,
                        "endpoint": endpoint
                    },
                    "recommended_action": "Reject path navigation sequences and enforce strict basename file whitelist.",
                    "detection_engine": "RULE_BASED"
                }

        # -------------------------------------------------------------
        # 4. COMMAND INJECTION
        # -------------------------------------------------------------
        for regex in self.cmd_regex:
            m = regex.search(full_payload)
            if m:
                matched_fragment = m.group(0)[:50]
                return {
                    "threat_category": "Command Injection",
                    "severity": "CRITICAL",
                    "confidence": 0.97,
                    "title": "OS Command Injection Indicator Detected",
                    "description": f"Request parameter contained shell metacharacter and command delimiter: '{matched_fragment}'.",
                    "evidence": {
                        "matched_signature": matched_fragment,
                        "endpoint": endpoint
                    },
                    "recommended_action": "Terminate session, isolate IP, and ensure zero system shell calls from backend handlers.",
                    "detection_engine": "RULE_BASED"
                }

        # -------------------------------------------------------------
        # 5. DENIAL OF SERVICE (HIGH-FREQUENCY REQUEST SURGE)
        # -------------------------------------------------------------
        if req_freq_5s >= 35:
            return {
                "threat_category": "DoS",
                "severity": "HIGH",
                "confidence": 0.94,
                "title": "Volumetric Request Surge (HTTP Flood)",
                "description": f"Client {src_ip} dispatched {req_freq_5s} requests within 5.0 seconds, exceeding the safe threshold (30 req/5s).",
                "evidence": {
                    "request_count_window": req_freq_5s,
                    "window_seconds": 5.0,
                    "rate_per_sec": round(req_freq_5s / 5.0, 1)
                },
                "recommended_action": "Enforce temporary client rate-limit throttling (HTTP 429) and monitor IP backlog.",
                "detection_engine": "RULE_BASED"
            }

        # -------------------------------------------------------------
        # 6. UNSUPERVISED ISOLATION FOREST ANOMALY DETECTION
        # -------------------------------------------------------------
        payload_size = len(body_text.encode('utf-8'))
        param_count = len(query_params)
        path_depth = endpoint.count('/')
        freq_rate = req_freq_5s / 5.0

        sample_vec = np.array([[payload_size, param_count, path_depth, freq_rate]])
        anomaly_score = float(self.isolation_forest.score_samples(sample_vec)[0])

        # Sub-threshold anomaly detection (score <= -0.62)
        if anomaly_score <= -0.62:
            return {
                "threat_category": "Anomaly Detection",
                "severity": "MEDIUM",
                "confidence": round(min(0.88, abs(anomaly_score) * 1.15), 2),
                "title": "Unusual Behavioral Outlier Detected",
                "description": f"Unsupervised Isolation Forest flagged abnormal HTTP transaction metrics (Payload: {payload_size}B, Params: {param_count}, Rate: {freq_rate:.1f} r/s).",
                "evidence": {
                    "anomaly_score": round(anomaly_score, 4),
                    "payload_size": payload_size,
                    "param_count": param_count,
                    "request_frequency": freq_rate
                },
                "recommended_action": "Flag event for SOC analyst manual triage and verify endpoint usage pattern.",
                "detection_engine": "ISOLATION_FOREST"
            }

        return None

    def record_auth_failure(self, src_ip: str, username: str) -> Optional[Dict[str, Any]]:
        """Track sequential failed logins for credential brute-force and password spraying detection."""
        now = time.time()
        self.failed_logins[src_ip] = [t for t in self.failed_logins[src_ip] if now - t <= 60.0]
        self.failed_logins[src_ip].append(now)

        failures_count = len(self.failed_logins[src_ip])
        if failures_count >= 5:
            return {
                "threat_category": "BruteForce",
                "severity": "HIGH",
                "confidence": 0.98,
                "title": "Credential Brute-Force Attack Detected",
                "description": f"Source {src_ip} accumulated {failures_count} failed login attempts targeting user '{username}' within 60.0s.",
                "evidence": {
                    "failed_attempts": failures_count,
                    "window_seconds": 60.0,
                    "targeted_account": username
                },
                "recommended_action": "Temporarily lock targeted account and enforce IP-level captcha or 5-minute quarantine.",
                "detection_engine": "RULE_BASED"
            }
        return None


# Global singleton detector
web_threat_detector = WebThreatDetector()
