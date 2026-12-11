# CyberShield AI — Real-Time Hybrid IDS, Autonomous Threat Solver & Security Operations Platform

**CyberShield AI** is a full-stack real-time Intrusion Detection, Threat Analysis, and Autonomous Defense SOC platform powered by **Scapy** live packet capture, **Random Forest + Isolation Forest** machine learning, **OWASP HTTP middleware inspection**, **cross-platform firewall remediation** (`Windows netsh`, `macOS pfctl`, `Linux ufw/iptables`), **5 host/web security scanning engines**, a **Universal Website IP/Port & Attack Forecast Scanner**, **13-table SQLite persistence**, and a **live telemetry AI Chatbot**.

---

## 1. Complete System Architecture

```text
+---------------------------------------------------------------------------------------------------+
|                                   INGESTION & INSPECTION SOURCES                                  |
|                                                                                                   |
|  [1] Live Host NICs (Scapy)        [2] Incoming HTTP Traffic        [3] Active Scanners & Tools   |
|  - Wi-Fi / Ethernet / Loopback     - Every FastAPI / SPA request    - Authorized Port Scanner     |
|  - IPv4, IPv6, TCP, UDP, ICMP      - IP Quarantine gate (403)       - Universal Website Scanner   |
|  - Packet length & TCP flags       - Body/Query/Header inspection   - 5-Engine Security Toolkit   |
+---------------------------------------------------------------------------------------------------+
                   |                               |                                |
                   v                               v                                v
+------------------------------------+  +-----------------------------+  +--------------------------+
|     FlowAggregator & Feature       |  |  CyberShieldTelemetryMW     |  |  Security Scan Engines   |
|     Extractor (42 CIC Features)    |  |  (middleware.py)            |  |  (scanner/*)             |
|  - Canonical 5-tuple grouping      |  |  - Redacts auth passwords   |  |  - SSRF metadata filter  |
|  - Forward/Backward IAT & sizes    |  |  - Validates XFF loopback   |  |  - TCP sweep + banners   |
|  - Broadcast/multicast filter      |  |  - SQLi/XSS/Traversal/BF    |  |  - TLS + OWASP headers   |
+------------------------------------+  +-----------------------------+  |  - Sockets/FIM/Logs/ARP  |
                   |                               |                     +--------------------------+
                   +---------------+---------------+                                |
                                   |                                                |
                                   v                                                v
+---------------------------------------------------------------------------------------------------+
|                         DUAL DETECTION, EXPLAINABILITY & DATASET AI CORRELATOR                    |
|                                                                                                   |
|  [AI ML Engine] Random Forest Classifier + RobustScaler + Isolation Forest                        |
|    -> Gates: Confidence >= 0.80 & Margin >= 0.25 -> Known Attack / SUSPICIOUS Unknown Anomaly     |
|  [Rule Engine] Sliding-window Port Scan, SYN Flood, Stealth FIN/NULL/XMAS, SSH Brute Force       |
|  [XAI & IP Analyzer] Per-feature deviation explainer + 0-100 IP Safety Score + Past/Future Risk  |
+---------------------------------------------------------------------------------------------------+
                                   |                                |
                                   v                                v
+---------------------------------------------------------------------------------------------------+
|               AUTONOMOUS DEFENSE, NOTIFICATION DISPATCH & TELEMETRY PERSISTENCE                   |
|                                                                                                   |
|  [ActiveDefenseManager (firewall.py)]         [Notification Dispatcher]                           |
|  - Self-lockout protection (loopback/GW)      - Native OS Toasts (WinRT / osascript / notify-send)|
|  - Windows netsh / macOS pfctl / Linux ufw    - SSRF-safe external Webhooks (Slack/Discord/SIEM)  |
|  - Tracks DETECTED vs CONTAINED vs VERIFIED   - Browser push & live toast queue                   |
|                                                                                                   |
|  [SQLite 3 WAL-Mode Database (13 Tables)]     [Reports & CSV/HTML Exporters]                      |
|  - network_events, threat_alerts, system_logs, defensive_actions, scan_history,                   |
|    authorized_lab_targets, discovered_hosts, security_events, security_test_reports,              |
|    incident_investigations, security_resolution_reports, website_scan_reports, tool_scan_records  |
+---------------------------------------------------------------------------------------------------+
                                                   |
                                                   v
+---------------------------------------------------------------------------------------------------+
|                        FASTAPI CORE + REAL-TIME STREAMING LAYER (/api, /ws)                       |
|                                                                                                   |
|  - Strict Local CORS (127.0.0.1 / localhost:8000,5173) + Hardened Response Headers                |
|  - WebSocket Manager (/ws/soc) with automatic Server-Sent Events (/api/stream/sse) fallback       |
|  - Events: TRAFFIC_PULSE, NEW_EVENT, NEW_SECURITY_EVENT, NEW_ALERT, ALERT_UPDATED,                |
|            SCAN_PROGRESS, WEBSITE_SCAN_PROGRESS, DATASET_RELOADED, DESKTOP_NOTIFICATION,          |
|            THREAT_AUTO_RESOLVED, TEST_LIFECYCLE, RESOLUTION_REPORT_CREATED                        |
+---------------------------------------------------------------------------------------------------+
                                                   |
                                                   v
+---------------------------------------------------------------------------------------------------+
|                            REACT 19 SOC DASHBOARD (Vite + Tailwind + Recharts)                    |
|                                                                                                   |
|  [Dashboard]         -> Capture Status, Host System IP, KPIs, Live Chart, Incident Timeline       |
|  [Threat Alerts]     -> Filters, Bulk/Single AI Auto-Solve, Host Quarantine, Explainable AI Modal  |
|  [Website Scanner]   -> Any-Website IP/GeoIP/TLS/OWASP/Ports + Past Attacks + Future Forecast     |
|  [Security Tools]    -> Live Sockets, Payload/FIM, Log Analyzer, ARP/DNS Audit, Web Auth Shield   |
|  [Attack Demo Lab]   -> Controlled SIMULATED_LAB scenarios verifying live ML & Rule accuracy      |
|  [Test Reports]      -> AI Resolution Reports + Test Lab Reports + Sanitized CSV / Printable PDF  |
|  [System & Tools]    -> Live Traffic, AI Model & Dataset, Port Scanner, Logs, Settings, Guide     |
|  [AiSocChatbot]      -> Floating articulated mascot assistant linked to live SQLite telemetry     |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Detailed End-to-End Operational Workflows

### Workflow 1: Real-Time Network Packet Detection & Autonomous Containment
```text
PacketSniffer (Scapy) -> FlowAggregator (5-tuple window) -> 42 Flow Features
  -> Broadcast/Multicast Suppressed?
       |-- Yes -> Normal Baseline Log (NetworkEvent)
       '-- No  -> Random Forest + RobustScaler + Isolation Forest
                    |-- Benign (low risk) -----------------> NetworkEvent
                    |-- Unknown Anomaly (Isolation Forest)-> ThreatAlert (UNDER_INVESTIGATION)
                    '-- Confirmed Attack (conf >= 0.80) ---> ActiveDefenseManager.block_ip()
                                                               |-- Protected IP -> MITIGATION_RECOMMENDED
                                                               '-- External IP  -> HTTP Quarantine + OS Firewall Rule
                                                                                    -> SecurityResolutionReport
                                                                                    -> Desktop Notification + /ws/soc Push
```
1. `PacketSniffer` (`backend/app/capture/sniffer.py`) captures live packets from the active NIC (`DEFAULT` Wi-Fi/Ethernet or `\Device\NPF_Loopback`) and emits 1-second `TRAFFIC_PULSE` telemetry over `/ws/soc`.
2. `FlowAggregator` (`backend/app/capture/flow.py`) groups packets into canonical bidirectional 5-tuples and extracts 42 CIC-IDS2017 statistical features (`FLOW_FEATURES` in `backend/app/ml/schema.py`).
3. Both the Rule Engine (`port_scan.py`, `abnormal_conn.py`, `ssh_monitor.py`, `advanced_rules.py`) and the AI Engine (`AIDetectionEngine`) evaluate completed flows. Broadcast and benign HTTPS bursts are suppressed to avoid false positives.
4. When a confirmed threat is detected with `ai_auto_resolve_enabled` active, `ActiveDefenseManager` enforces application HTTP quarantine + attempts OS firewall isolation (`netsh advfirewall` on Windows, `pfctl` on macOS, `ufw`/`iptables` on Linux), saves an audit `SecurityResolutionReport`, and dispatches a live desktop notification.

### Workflow 2: Real-Time Web Application IDS & Brute-Force Guard
```text
HTTP Request -> CyberShieldTelemetryMiddleware
  -> Resolve Peer / Trusted Loopback X-Forwarded-For IP
  -> Blocked IP Quarantine Check -> If blocked -> Immediate HTTP 403 JSON Response
  -> Redact Password/Token Fields (for auth routes)
  -> Evaluate SQLi / XSS / Path Traversal / Anomaly / HTTP 401 Brute Force
  -> Persist SecurityEvent + ThreatAlert -> AI Auto-Resolve (if enabled)
  -> Attach Defensive Headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)
```
Every non-stream API/app HTTP request passes through `CyberShieldTelemetryMiddleware` (`backend/app/security/middleware.py`). Quarantined client IPs are rejected before reaching route handlers. Any SQLi/XSS/traversal or repeated failed login attempts trigger a `WEB_APPLICATION` `ThreatAlert`, record telemetry safely in `security_events` (never logging plaintext secrets), and broadcast updates to `SecurityLogs.jsx` and `ThreatDetection.jsx`.

### Workflow 3: System IP Detection, Authorized Port Scan & Post-Scan Dataset Reload
```text
Host Interfaces (/api/scanner/system-ip)
  -> Detect LAN IPv4/IPv6 + Loopback + Recommended Subnet + Present Safety Status
  -> Authorized Target & Port Parser (1-65535, max 512 ports/scan)
  -> Multi-threaded TCP Connect Sweep + Service Banner Grab (WS: SCAN_PROGRESS)
  -> Dataset-Backed IP Safety Analysis (0-100 Score, GeoIP, RF correlation)
  -> Past Attack Lookup (per-IP & per-port history in ThreatAlert/NetworkEvent/SecurityEvent)
  -> Future Risk Forecast (next attack likelihood by exposed services & history)
  -> Auto-Reload Dataset Baselines (cicids2017 + scan_telemetry_dataset.csv) -> WS: DATASET_RELOADED
  -> Optional AI Port Exposure Hardening (/api/defense/resolve-port-exposure) -> Desktop Alert + Report
```
1. Calling `GET /api/scanner/system-ip` automatically identifies the running laptop/workstation's active LAN IPs, adapters, and current port/alert posture.
2. Submitting a port scan (`POST /api/network-scan/port-scan`) probes requested ports concurrently, separates verified banners from IANA service conventions, scores the target IP (`0–100`) using CIC-IDS2017 baseline distributions + live telemetry, correlates past port/IP attacks from SQLite, forecasts future attack risk, and reloads `dataset_profile_manager` in memory.

### Workflow 4: Universal Website IP, Port, Threat & Attack Forecast Workflow
```text
Website Input (domain / URL) -> _normalize_website_input() + _assert_safe_web_target() [SSRF Block]
  -> DNS Resolution (IPv4/IPv6/PTR + GeoIP)
  -> Real TLS Handshake Check (cipher, expiry, issuer verification)
  -> Live TCP Port Sweep + Banner Detection
  -> HTTP Audit (OWASP headers, Server leaks, Cookies, optional WAF & sensitive path checks)
  -> Past Incident & Attack Correlation + Upcoming AI Attack Risk Prediction
  -> Save WebsiteScanReport (SQLite) -> One-Click Cross-Platform Hardening (/api/website-scan/harden)
```

### Workflow 5: 5-Engine Security Toolkit & Mascot AI Assistant Workflow
1. **Live Connections & Processes (`POST /api/tools/connections/scan`)**: Inspects live `psutil.net_connections(kind="inet")`, flags listeners on known C2/backdoor ports or outbound connections to alerted/quarantined IPs, and isolates flagged IPs (`POST /api/tools/connections/quarantine`).
2. **Payload Scanner & FIM (`POST /api/tools/payload-scan`, `/api/tools/fim-check`)**: Scans uploaded/pasted files (`<= 1.5 MB`) for leaked keys/credentials, `MZ` masquerading, high entropy, reverse shells, SQLi/XSS, and compares core backend/model SHA-256 digests against `fim_baseline.json`.
3. **Auth & Security Log Analyzer (`POST /api/tools/log-analyze`)**: Parses pasted OpenSSH/Windows Event 4625/HTTP access logs or live SQLite web telemetry to catch brute force, password sprays, and automated scanners (`sqlmap`, `nikto`, `nmap`, `hydra`).
4. **ARP & DNS Audit (`POST /api/tools/arp-dns-audit`)**: Inspects host ARP neighbor tables for duplicate unicast MAC addresses (MITM indicator) and tests DNS resolution consistency.
5. **Web Auth Defense & Password Policy (`POST /api/tools/auth-shield/website`, `/password-policy`)**: Runs passive read-only header/cookie/CSRF defense checks with generated Nginx/Fail2Ban defense blueprints, plus strictly in-memory NIST SP 800-63B password entropy verification.
6. **Mascot AI SOC Chatbot (`/api/chat/ask`, `/api/chat/live-brief`)**: Classifies user questions by intent (live telemetry, alerts, IP/port status, website scan breakdown, toolkit summary, architecture help) and reads current SQLite + in-memory sniffer state to answer without fabricated values.

### Workflow 6: Controlled Attack Demo Lab & Forensic Reporting Workflow
```text
Attack Demo Lab UI -> POST /api/simulator/launch-attack
  -> Stage 1 PENDING (Assign Test ID)
  -> Stage 2 RUNNING (Emit synthetic flow/HTTP events marked SIMULATED_LAB)
  -> Stage 3 PROCESSING (Route through real ML + Rule IDS engines)
  -> Stage 4 DETECTED / VERDICT (Measure latency & AI classification confidence)
  -> Stage 5 COMPLETED (Persist SecurityTestReport + Timeline)
  -> Export CSV (formula-neutralized) or Printable HTML/PDF (XSS-escaped)
```

---

## 3. REST API & Real-Time Stream Reference

### Core Dashboard, Settings & Health
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Basic service liveness probe |
| `GET` | `/api/overview` | Unified dashboard KPIs, distributions, recent alerts, timeline & health |
| `GET` | `/api/system/status` | Subsystem diagnostics across Backend, Capture, ML Engine, DB & WebSocket |
| `GET` | `/api/monitoring/events` | Paginated live & stored network flow inspection stream |
| `GET` | `/api/security-events` | Array of HTTP middleware `SecurityEvent` telemetry records |
| `GET` / `POST` | `/api/settings` | Inspect/update capture interface, sniffer state & bounded AI/rule thresholds |
| `GET` / `WS` | `/api/stream/sse`, `/ws/soc` | Live bi-directional telemetry WebSocket with SSE fallback |

### Threat Triage, Explainability & Autonomous Defense
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` / `PATCH` | `/api/threats/alerts`, `/api/threats/alerts/{id}` | Filterable incident ledger and lifecycle status transitions |
| `GET` | `/api/threats/alerts/export/csv` | Formula-safe CSV export of threat alerts |
| `GET` | `/api/ml/explain/{alert_id}` | Feature deviation & forensic XAI breakdown for a specific alert |
| `GET` | `/api/defense/status`, `/blocked-ips`, `/actions-history` | Defense mode metrics, quarantined IPs, and firewall audit log |
| `POST` | `/api/defense/block`, `/unblock`, `/emergency-unblock-all` | Host firewall isolation & emergency rule cleanup |
| `POST` | `/api/defense/ai-auto-resolve-all`, `/resolve/{alert_id}`, `/resolve-port-exposure` | Autonomous cross-platform threat & port exposure resolution |
| `POST` | `/api/defense/toggle-ai-resolve`, `/toggle-auto-block` | Runtime toggles for autonomous AI solving & host blocking |

### Port Scanner, Website Scanner & 5-Engine Toolkit
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/scanner/system-ip` | Auto-detect host LAN/loopback IPs, adapters & present host safety |
| `POST` | `/api/network-scan/host-discovery`, `/port-scan` | Subnet ping/ARP discovery & TCP connect port scan + Dataset AI score |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/network-scan/history`, `/targets` | Scan reports, historical Present/Past/Future details & authorized lab inventory |
| `GET` | `/api/intel/ip/{ip}`, `/ip-analysis/{ip}` | GeoIP enrichment & deep CIC-IDS2017 IP safety analysis |
| `POST` / `GET` | `/api/website-scan/analyze`, `/history`, `/harden` | Universal Website IP/Port/Threat/Forecast scanner & OS hardening |
| `POST` | `/api/scanner/audit`, `/record-alert` | HTTP security header & WAF audit + alert creation |
| `POST` / `GET` | `/api/tools/*` | Connections scan/quarantine, Payload scan, FIM check, Log analyzer, ARP/DNS audit, Auth Shield, Password Policy & Toolkit history |

### ML Dataset, Attack Demo Lab, Reports, Chatbot & Notifications
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` / `POST` | `/api/model/metrics`, `/retrain`, `/dataset/*` | Evaluation metrics, model retraining, UNB CSV chunk compilation & reload |
| `GET` / `POST` | `/api/simulator/*`, `/api/test-reports/*` | Attack scenarios, lab runner, Test Reports list & sanitized CSV/HTML export |
| `GET` | `/api/resolution-reports/*`, `/api/reports/incident-summary` | AI Auto-Solve resolution & executive forensic HTML/CSV reports |
| `GET` / `POST` | `/api/logs`, `/logs/download`, `/logs/ingest` | Audit logs query, forensic export & external syslog/SSH brute-force ingestion |
| `GET` / `POST` | `/api/notifications/*`, `/api/chat/live-brief`, `/chat/ask` | Desktop notifications, SSRF-safe webhooks & live telemetry SOC chatbot |

---

## 4. Database Schema Overview (SQLite WAL Mode)

All telemetry is persisted in `backend/data/soc_ids.db` (excluded from Git via `.gitignore` and initialized automatically on startup by `init_db()`):

- `network_events`: Flow metadata (`src_ip`, `dst_ip`, `dst_port`, `protocol`, packet/byte metrics, `prediction`, `confidence`, `detection_latency_ms`).
- `threat_alerts`: Incident lifecycle, detection engine, mitigation status, and technical evidence JSON.
- `system_logs`: Service startup, toolkit audit trails, syslog ingestions, and system errors.
- `defensive_actions`: Firewall block/unblock records, rule names, OS verification state, and expirations.
- `scan_history` & `discovered_hosts`: Port/discovery sweep summaries, `summary_json` (Present/Past/Future findings), and per-host open ports.
- `authorized_lab_targets`: Admin-managed inventory of allowed local/lab scan targets.
- `security_events`: Middleware HTTP telemetry (passwords and tokens never logged).
- `security_test_reports`: Attack Demo Lab execution verdicts, stage timelines, and detection evidence.
- `incident_investigations` & `security_resolution_reports`: Deep triage notes and cross-platform AI Auto-Solve reports.
- `website_scan_reports`: Saved universal website scans (DNS, GeoIP, ports, TLS/OWASP score, history & upcoming forecast).
- `tool_scan_records`: Unified audit history across all 5 Security Toolkit modules.

---

## 5. Authentic CIC-IDS2017 Dataset Support

- **Institution**: Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB)
- **Authors**: Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani (ICISSP 2018)
- **Dataset Page**: [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | [Kaggle Mirror](https://www.kaggle.com/datasets/cicdataset/cicids2017)

Supported official daily CSV files (`backend/data/raw/`):
1. `Monday-WorkingHours.pcap_ISCX.csv` (Benign baseline)
2. `Tuesday-WorkingHours.pcap_ISCX.csv` (FTP-Patator, SSH-Patator Brute Force)
3. `Wednesday-workingHours.pcap_ISCX.csv` (DoS slowloris, Slowhttptest, Hulk, GoldenEye, Heartbleed)
4. `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` (Brute Force, XSS, SQL Injection)
5. `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (Infiltration)
6. `Friday-WorkingHours-Morning.pcap_ISCX.csv` (Botnet ARES)
7. `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (PortScan)
8. `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (DDoS LOIC)

Compile chunks & retrain from CLI (or via **System & Tools -> AI Model**):

```powershell
python -c "from backend.app.ml.dataset_importer import process_authentic_cicids2017; process_authentic_cicids2017()"
python -m backend.app.ml.train
```

---

## 6. Security Hardening Controls

- **Command & XML Injection Safe Notifications**: Windows WinRT toast payloads are passed via environment variables and XML-escaped with `System.Security.SecurityElement::Escape`; macOS notifications pass text as parameterized `osascript` arguments (`on run argv`).
- **Stored XSS & CSV Formula Neutralization**: Dynamic report cells across all HTML exporters are escaped via `html.escape(..., quote=True)`, and CSV cells sanitize leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters.
- **SSRF & Scheme Guardrails**: Website/auth scanners and webhooks reject non-HTTP(S) URLs and block link-local / cloud metadata targets (`169.254.169.254`, `169.254.0.0/16`, `metadata.google.internal`).
- **Network & Origin Hardening**: CORS allows explicit local origins (`127.0.0.1` / `localhost` on ports `8000` and `5173`) with `allow_credentials=False`; `X-Forwarded-For` is honored only from trusted loopback peers; responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, and `Permissions-Policy`; numeric threshold settings and IP endpoints enforce strict validation bounds.

---

## 7. Technology Stack & Directory Structure

- **Backend**: Python 3.11+, FastAPI, Uvicorn, Scapy, Pandas, NumPy, Scikit-Learn, Joblib, SQLAlchemy (SQLite WAL), Psutil, Requests, WebSockets.
- **Frontend**: React 19, Vite 8, Tailwind CSS 3, Recharts 3, Lucide React, Oxlint.
- **OS Compatibility**: Windows 10/11 (with Npcap for live packet sniffing), macOS, and Linux.

```text
ai-based-intrusion-detection-system/
├── backend/
│   ├── app/
│   │   ├── api/                # REST API routes.py & WebSocket/SSE connection manager
│   │   ├── capture/            # Scapy live sniffer & 5-tuple flow aggregator
│   │   ├── database/           # SQLAlchemy ORM models (13 tables) & SQLite WAL migrations
│   │   ├── defense/            # Cross-platform firewall & autonomous AI solver
│   │   ├── detection/          # Web IDS request signature/anomaly detector
│   │   ├── intelligence/       # GeoIP, dataset IP analyzer & live SOC chatbot
│   │   ├── ml/                 # 42-feature CIC schema, RobustScaler, RF trainer & explainer
│   │   ├── notifications/      # Cross-platform desktop toasts & SSRF-safe webhooks
│   │   ├── reports/            # XSS-escaped executive HTML incident exporter
│   │   ├── rules/              # Port scan, SYN flood, SSH brute-force & stealth rules
│   │   ├── scanner/            # Port scanner, universal web scanner & 5-engine toolkit
│   │   ├── security/           # Telemetry middleware & HTTP security headers
│   │   ├── simulator/          # Controlled Attack Demo Lab orchestrator
│   │   ├── config.py           # Settings, thresholds & paths
│   │   └── main.py             # FastAPI lifespan, strict CORS & SPA static hosting
│   ├── data/                   # Raw/processed CSVs, manifest & runtime SQLite DB (*.db gitignored)
│   ├── saved_models/           # Random Forest & scaler joblib artifacts + model_metrics.json
│   └── tests/                  # Component unit test suites
├── frontend/
│   ├── src/
│   │   ├── assets/             # Articulated cartoon chatbot mascot sprites
│   │   ├── components/         # SimpleSidebar, SimpleHeader, HelpDrawer, AiExplainerModal, AiSocChatbot
│   │   ├── pages/              # SecurityOverview, ThreatDetection, WebAttackScanner, SecurityToolkit,
│   │   │                       # AttackSimulatorPage, TestReportsPage, SystemHub, NetworkScanner, etc.
│   │   └── services/api.js     # REST, WebSocket & SSE client
│   └── dist/                   # Production Vite build output
├── tests/
│   └── test_cybershield_e2e.py # Full 13-test E2E, toolkit, AI solver & security hardening suite
├── requirements.txt
├── test_traffic_generator.py
└── README.md
```

---

## 8. Setup, Run & Verification Instructions

### Prerequisites
- **Python 3.10+** (verified on Python 3.11)
- **Node.js 18+** (required for frontend build/linting)
- **Npcap** on Windows (optional, required for live packet sniffing; install with WinPcap API-compatible mode)

### 1. Install Dependencies & Build Frontend
```powershell
python -m pip install -r requirements.txt
npm --prefix frontend install
npm --prefix frontend run build
```

### 2. Start the Full-Stack Application
```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```
Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in your browser.

### 3. Run Verification Tests & Linter
```powershell
npm --prefix frontend run lint
python -m pytest tests/test_cybershield_e2e.py -v
```

### 4. Quick Evaluation Demonstrations
1. **Controlled Attack Detection Lab**: Open **Attack Demo Lab**, select any attack (`Brute Force`, `Port Scan`, `DoS/DDoS`, `Botnet`), and click **Launch Attack** -> inspect real ML detection latency & saved report under **Test Reports**.
2. **System IP & Port Scan with Past/Present/Future Correlation**: Open **System & Tools -> Port Scanner**, inspect auto-detected host LAN IP, run a port scan on `127.0.0.1`, review open banners, 0–100 IP safety score, past per-port history, future risk forecast, and automatic dataset reload.
3. **Universal Website Security & Forecast**: Open **Website Scanner**, enter any URL (e.g., `example.com` or `http://127.0.0.1:8000`), and review DNS/GeoIP, TLS, OWASP headers, open ports, attack history, and upcoming risk predictions.
4. **Live Web IDS & SSH Log Brute-Force**: Open **System & Tools -> Security Logs** and click **Simulate 6x SSH Login Failures** (or send a SQLi probe query) to trigger instant real-time Web IDS alerts, AI auto-resolution reports, and desktop notifications.

---

## 9. Attribution & License

Developed for academic and security operations evaluation. Network flow schemas and benchmark distributions are derived from the Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB).
