# CyberShield AI — Real-Time Hybrid IDS, Threat Auto-Solver & Security Operations Platform

**CyberShield AI** is a full-stack real-time Intrusion Detection, Threat Analysis, and Autonomous Defense SOC platform powered by **Scapy** live packet capture, **Random Forest + Isolation Forest** machine learning, **OWASP HTTP middleware inspection**, **cross-platform firewall remediation** (`Windows netsh`, `macOS pfctl`, `Linux ufw/iptables`), **5 host/web security scanning engines**, a **Universal Website IP/Port & Attack Forecast Scanner**, **persistent forensic reporting**, and a **live telemetry AI Chatbot**.

---

## 1. Key Capabilities

### Hybrid Real-Time Intrusion Detection Engine
- **Live Packet Capture & Flow Aggregation**: Uses Scapy (`backend/app/capture/`) to monitor active Wi-Fi, Ethernet, or Npcap Loopback interfaces and aggregate bidirectional 5-tuple TCP/UDP/ICMP flows across 40+ CIC-IDS2017 statistical features.
- **Dual-Gate AI Inference**: Combines supervised **Random Forest** classification (`scikit-learn` + `RobustScaler`) with unsupervised **Isolation Forest** anomaly detection (`confidence >= 0.80` and `margin >= 0.25`) plus broadcast/multicast false-positive suppression.
- **Rule & Web IDS Inspection**: Detects vertical/horizontal Port Scans, SYN Floods, SSH brute-force campaigns, and live HTTP attacks (SQL Injection, XSS, Path Traversal, Command Injection, anomalous payloads) via `CyberShieldTelemetryMiddleware` while redacting passwords/tokens from logs.
- **Explainable AI (XAI)**: Generates plain-English alerts and top deviating flow features for SOC analyst triage (`AiExplainerModal`).

### Auto-Detected System IP & Present / Past / Future Exposure Correlation
- **Host System IP Auto-Detection (`GET /api/scanner/system-ip`)**: Automatically enumerates the host machine's active LAN IPv4/IPv6 adapters, hostname, recommended subnet, and real-time safety posture.
- **Three-Horizon Risk Timeline** (in both **Port Scanner** and **Website Scanner**):
  - **Present Status**: Live open ports, detected services/banners, TLS & header posture, and CIC-IDS2017 Dataset AI Safety Score (`0–100`).
  - **Past Attacks**: Queries SQLite (`ThreatAlert`, `NetworkEvent`, `SecurityEvent`, `ScanHistory`) for historical attacks targeting the host IP and individual TCP ports (such as Port `22`, `80`, `443`, `3306`, `8000`).
  - **Future Attack Forecast**: Evaluates open-port exposure, observed threat patterns, and missing protections to forecast likely upcoming attack vectors and mitigation priority.

### Universal Website Security & Attack Forecast Scanner
- Enter any website URL or domain (`example.com`, `github.com`, `127.0.0.1:8000`) to inspect DNS IPv4/IPv6 & GeoIP enrichment, live TCP ports, TLS certificate validity, OWASP security headers, recorded incident history, upcoming attack risk predictions, and one-click cross-platform OS hardening rules.

### 5-Engine Security Scanning & Detection Toolkit (`Security Tools`)
1. **Live Connections & Processes Monitor**: Audits host OS TCP/UDP listeners and established remote sockets via `psutil`, flags known backdoor/C2 ports or alerted IPs, and supports IP quarantine.
2. **Payload & File Integrity Monitor (FIM)**: Scans code/configs/scripts for leaked secret patterns, disguised PE binaries (`MZ`), high Shannon entropy, or shellcode/webshell signatures, and verifies SHA-256 hashes of core backend & model files.
3. **Auth & Security Log Analyzer**: Evaluates pasted SSH/HTTP/Windows security logs or live SQLite telemetry for failed logons, password spraying, SQLi, XSS, path traversal, and automated scanner agents.
4. **ARP Spoof & DNS Integrity Audit**: Inspects OS ARP neighbor tables for duplicate unicast MAC indicators alongside interface inventory and DNS resolution integrity.
5. **Website Auth Defense Shield & Password Policy Checker**: Performs passive read-only inspection of HTTPS/HSTS enforcement, cookie flags (`Secure`, `HttpOnly`, `SameSite`), clickjacking/WAF headers, ready-to-deploy Nginx/Fail2Ban defense snippets, plus in-memory NIST SP 800-63B password entropy checking (never persisted or echoed).

### Autonomous AI Solver, Reporting & Desktop Notifications
- **Inbuilt AI Threat Solver**: Evaluates active intrusions and exposed service ports across **Windows (`netsh advfirewall`)**, **macOS (`pfctl`)**, and **Linux (`ufw`/`iptables`)** with strict loopback/gateway self-lockout protection and honest `MITIGATION_VERIFIED` vs. `AI_CONTAINED` / `MITIGATION_RECOMMENDED` status reporting.
- **Persistent Audit Reports (`Test Reports`)**: Exports **AI Resolution Reports**, **Attack Demo Lab Test Reports**, and **Executive Incident Summaries** in both printable HTML/PDF and sanitized CSV formats.
- **Cross-Platform Desktop Popups**: Dispatches live WebSocket/SSE `DESKTOP_NOTIFICATION` browser popups alongside native OS alerts (`Windows` WinRT Toast, `macOS` `osascript`, `Linux` `notify-send`).
- **Floating SOC AI Assistant (`AiSocChatbot`)**: Grounded plain-English assistant linked directly to live packet rates, open alerts, system IPs, recent port/website scans, and toolkit results.

### Security Hardening Safeguards
- **Injection Protection**: Windows desktop toast scripts pass title/message strictly via environment variables with `System.Security.SecurityElement::Escape` (blocking PowerShell `$()` expression & XML injection), and macOS notifications use parameterized `osascript` `on run argv`.
- **Stored XSS & CSV Formula Mitigation**: All dynamic fields in HTML reports are wrapped in `html.escape(..., quote=True)`, and CSV cells neutralize leading formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **SSRF, CORS & Header Protection**: Website scanners and webhook dispatchers block `file://`/non-HTTP(S) schemes and link-local/cloud metadata endpoints (`169.254.169.254`, `169.254.0.0/16`, `metadata.google.internal`); CORS is restricted to explicit local origins (`allow_credentials=False`); responses emit `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, and `Permissions-Policy`; and `X-Forwarded-For` is parsed only from trusted loopback peers.

---

## 2. System Architecture & UI Modules

### Backend (`FastAPI` + `SQLite` + `Scapy` + `Scikit-Learn`)
- REST API (`/api/*`) + bidirectional WebSocket (`/ws/soc`) with automatic **Server-Sent Events** fallback (`/api/stream/sse`).
- SQLite WAL-mode persistence across `NetworkEvent`, `ThreatAlert`, `SystemLog`, `DefensiveAction`, `ScanHistory`, `DiscoveredHost`, `SecurityEvent`, `SecurityTestReport`, `AuthorizedLabTarget`, `SecurityResolutionReport`, `WebsiteScanReport`, and `ToolScanRecord`.

### Frontend Dashboard (`React 19` + `Vite 8` + `Tailwind CSS 3` + `Recharts 3`)
- **Dashboard (`Security Overview`)**: Live capture status banner, host System IP pill, KPI strip, real-time traffic chart, severity & category charts, recent lab reports, incident timeline, and searchable recent alerts.
- **Threat Alerts**: Filtering by source/severity/status/engine, single/bulk AI Auto-Solve, firewall isolation, triage controls, technical JSON evidence, and Explainable AI modal.
- **Website Scanner**: Universal URL/domain scanner with live progress bar, Present/Past/Future breakdown, open ports, OWASP headers, attack forecast, and saved history.
- **Security Tools**: Tabbed 5-engine host, payload/FIM, log, ARP/DNS, and Web Auth Defense toolkit.
- **Attack Demo Lab**: Controlled synthetic scenarios (`SIMULATED_LAB`) verifying real ML & Rule detection latency cleanly end-to-end.
- **Test Reports**: Persistent **AI Auto-Solve Resolution Reports** and **Attack Demo Test Reports** with CSV and printable HTML/PDF export.
- **System & Tools Hub**: Live Traffic Stream, AI Model Performance & Dataset Compiler, Authorized Port Scanner, HTTP & Audit Security Logs, Settings & Defense Toggles, and interactive Guide & Help Center.

---

## 3. Technology Stack

- **Backend**: Python 3.11+, FastAPI, Uvicorn, Scapy, Pandas, NumPy, Scikit-Learn, Joblib, SQLAlchemy (SQLite WAL), Psutil, Requests, WebSockets.
- **Frontend**: React 19, Vite 8, Tailwind CSS 3, Recharts 3, Lucide React, Oxlint.
- **OS Compatibility**: Windows 10/11 (with Npcap for live sniffing), macOS, and Linux.

---

## 4. Authentic CIC-IDS2017 Dataset Support

- **Institution**: Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB)
- **Authors**: Iman Sharafaldin, Arash Habibi Lashkari, Ali A. Ghorbani (ICISSP 2018)
- **Dataset Page**: [UNB CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | [Kaggle Mirror](https://www.kaggle.com/datasets/cicdataset/cicids2017)

Place any of the official CIC-IDS2017 labelled CSV files inside `backend/data/raw/`, compile chunks, and retrain:

```powershell
python -c "from backend.app.ml.dataset_importer import process_authentic_cicids2017; process_authentic_cicids2017()"
python -m backend.app.ml.train
```

---

## 5. Directory Structure

```text
ai-based-intrusion-detection-system/
├── backend/
│   ├── app/
│   │   ├── api/                # REST API routes.py & WebSocket/SSE manager
│   │   ├── capture/            # Scapy live sniffer & 5-tuple flow aggregator
│   │   ├── database/           # SQLAlchemy ORM models & SQLite WAL setup
│   │   ├── defense/            # Cross-platform firewall & AI auto-solver
│   │   ├── detection/          # Web IDS request signature/anomaly detector
│   │   ├── intelligence/       # GeoIP, dataset IP analyzer & live SOC chatbot
│   │   ├── ml/                 # Schema, RobustScaler preprocessor, RF trainer & explainer
│   │   ├── notifications/      # Cross-platform desktop toasts & SSRF-safe webhooks
│   │   ├── reports/            # Escaped executive HTML incident exporter
│   │   ├── rules/              # Port scan, SYN flood, SSH brute-force & advanced rules
│   │   ├── scanner/            # Port scanner, universal web scanner & 5-engine toolkit
│   │   ├── security/           # Telemetry middleware & security headers
│   │   ├── simulator/          # Controlled Attack Demo Lab runner
│   │   ├── config.py           # Settings, thresholds & paths
│   │   └── main.py             # FastAPI lifespan, strict CORS & SPA hosting
│   ├── data/                   # Raw/processed CSVs, manifest & runtime SQLite DB (*.db gitignored)
│   ├── saved_models/           # Random Forest joblib artifacts & metrics JSON
│   └── tests/                  # Component unit test suites
├── frontend/
│   ├── src/
│   │   ├── assets/             # Articulated cartoon chatbot mascot sprites
│   │   ├── components/         # Sidebar, Header, HelpDrawer, AiExplainerModal, AiSocChatbot
│   │   ├── pages/              # Dashboard, ThreatDetection, WebAttackScanner, SecurityToolkit, etc.
│   │   └── services/api.js     # REST, WebSocket & SSE client
│   └── dist/                   # Production Vite build output
├── tests/
│   └── test_cybershield_e2e.py # Full 13-test E2E, toolkit, AI solver & security hardening suite
├── requirements.txt
├── test_traffic_generator.py
└── README.md
```

---

## 6. Setup, Run & Testing (Windows / Linux / macOS)

### Prerequisites
- **Python 3.10+** (verified on Python 3.11)
- **Node.js 18+** (required for frontend linting/building)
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

---

## 7. Attribution

Developed for academic and security operations evaluation. Network flow schemas and benchmark distributions are derived from the Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB).
