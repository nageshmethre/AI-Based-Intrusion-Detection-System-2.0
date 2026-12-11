import React, { useState, useEffect } from 'react';
import {
  Cpu,
  ShieldAlert,
  ShieldCheck,
  FileSearch,
  FileText,
  Network,
  RefreshCw,
  Upload,
  Lock,
  AlertTriangle,
  CheckCircle2,
  History,
  Terminal,
  Flame,
  Wrench,
  Globe,
  KeyRound,
  Eye,
  EyeOff,
  Copy,
  Check
} from 'lucide-react';
import {
  scanHostConnections,
  quarantineConnectionIp,
  scanPayloadText,
  runFimCheck,
  analyzeSecurityLogs,
  runArpDnsAudit,
  fetchToolkitHistory,
  auditWebsiteAuthDefense,
  evaluatePasswordPolicy
} from '../services/api';

const VERDICT_BADGE = {
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  CLEAN: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  PROTECTED: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  SUSPICIOUS: 'bg-amber-50 text-amber-800 border-amber-200',
  'HARDENING NEEDED': 'bg-amber-50 text-amber-800 border-amber-200',
  'IN DANGER': 'bg-rose-50 text-rose-700 border-rose-200',
  'MALICIOUS / IN DANGER': 'bg-rose-50 text-rose-700 border-rose-200',
  'AT RISK': 'bg-rose-50 text-rose-700 border-rose-200',
};

const SEV_BADGE = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-slate-100 text-slate-700 border-slate-200',
};

const SAMPLE_LOG_SNIPPET = `Failed password for invalid user admin from 203.0.113.55 port 55110 ssh2
Failed password for root from 203.0.113.55 port 55112 ssh2
Failed password for deploy from 203.0.113.55 port 55118 ssh2
Failed password for postgres from 203.0.113.55 port 55122 ssh2
GET /login.php?user=admin' UNION SELECT password FROM users-- HTTP/1.1 200 UA="sqlmap/1.7" from 198.51.100.77
sudo: analyst : 3 incorrect password attempts ; TTY=pts/0 ; USER=root from 198.51.100.90`;

const SAMPLE_PAYLOAD_SNIPPET = `# Suspicious sample configuration / script for detection testing
AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"
DB_PASSWORD="SuperSecretProdPassword123!"
cmd = "powershell.exe -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA="
curl "http://evil.example/api?id=' OR 1=1--"`;

export default function SecurityToolkit() {
  const [activeTool, setActiveTool] = useState('connections');
  const [history, setHistory] = useState([]);

  // Tool 1: Host Connections & Processes
  const [connData, setConnData] = useState(null);
  const [connLoading, setConnLoading] = useState(false);
  const [quarantiningIp, setQuarantiningIp] = useState(null);
  const [connFeedback, setConnFeedback] = useState(null);

  // Tool 2: Payload & File Integrity Monitor
  const [payloadFilename, setPayloadFilename] = useState('sample_config_script.py');
  const [payloadText, setPayloadText] = useState('');
  const [createPayloadAlert, setCreatePayloadAlert] = useState(false);
  const [payloadResult, setPayloadResult] = useState(null);
  const [payloadLoading, setPayloadLoading] = useState(false);
  const [fimResult, setFimResult] = useState(null);
  const [fimLoading, setFimLoading] = useState(false);

  // Tool 3: Auth & Access Log Analyzer
  const [logText, setLogText] = useState('');
  const [recordLogAlerts, setRecordLogAlerts] = useState(false);
  const [logResult, setLogResult] = useState(null);
  const [logLoading, setLogLoading] = useState(false);

  // Tool 4: ARP Spoofing & DNS Audit
  const [arpDnsResult, setArpDnsResult] = useState(null);
  const [arpDnsLoading, setArpDnsLoading] = useState(false);

  // Tool 5: Website Auth & Credential Defense Shield
  const [authTargetUrl, setAuthTargetUrl] = useState('https://example.com');
  const [authAuditResult, setAuthAuditResult] = useState(null);
  const [authAuditLoading, setAuthAuditLoading] = useState(false);
  const [policyInput, setPolicyInput] = useState('');
  const [showPolicySecret, setShowPolicySecret] = useState(false);
  const [policyResult, setPolicyResult] = useState(null);
  const [policyLoading, setPolicyLoading] = useState(false);
  const [copiedRuleKey, setCopiedRuleKey] = useState(null);

  const [errorMsg, setErrorMsg] = useState(null);

  const loadHistory = async () => {
    try {
      const res = await fetchToolkitHistory(25);
      setHistory(res?.items || []);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleScanConnections = async () => {
    setConnLoading(true);
    setErrorMsg(null);
    setConnFeedback(null);
    try {
      const res = await scanHostConnections(80);
      setConnData(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setConnLoading(false);
    }
  };

  const handleQuarantineIp = async (remoteIp, processName) => {
    setQuarantiningIp(remoteIp);
    setConnFeedback(null);
    try {
      const res = await quarantineConnectionIp({ remoteIp, processName });
      setConnFeedback(
        `Quarantine (${res.status}): ${res.resolution_report?.ai_action_taken || `Processed ${remoteIp}`}`
      );
      handleScanConnections();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setQuarantiningIp(null);
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setPayloadFilename(file.name);
    const reader = new FileReader();
    reader.onload = (ev) => {
      setPayloadText(String(ev.target?.result || ''));
    };
    reader.readAsText(file);
  };

  const handleScanPayload = async () => {
    if (!payloadText.trim()) {
      setErrorMsg('Paste code/config/payload or upload a file first.');
      return;
    }
    setPayloadLoading(true);
    setErrorMsg(null);
    try {
      const res = await scanPayloadText({
        content: payloadText,
        filename: payloadFilename || 'uploaded.txt',
        createAlert: createPayloadAlert,
      });
      setPayloadResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setPayloadLoading(false);
    }
  };

  const handleRunFim = async (rebaseline = false) => {
    setFimLoading(true);
    setErrorMsg(null);
    try {
      const res = await runFimCheck(rebaseline);
      setFimResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setFimLoading(false);
    }
  };

  const handleAnalyzeLogs = async (useLiveTelemetry = false) => {
    setLogLoading(true);
    setErrorMsg(null);
    try {
      const res = await analyzeSecurityLogs({
        logText: useLiveTelemetry ? null : (logText.trim() || null),
        recordAlerts: recordLogAlerts,
      });
      setLogResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setLogLoading(false);
    }
  };

  const handleRunArpDnsAudit = async () => {
    setArpDnsLoading(true);
    setErrorMsg(null);
    try {
      const res = await runArpDnsAudit();
      setArpDnsResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setArpDnsLoading(false);
    }
  };

  const handleAuditWebsiteAuth = async () => {
    if (!authTargetUrl.trim()) {
      setErrorMsg('Enter a website URL or domain to audit login & credential protection.');
      return;
    }
    setAuthAuditLoading(true);
    setErrorMsg(null);
    try {
      const res = await auditWebsiteAuthDefense(authTargetUrl.trim());
      setAuthAuditResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setAuthAuditLoading(false);
    }
  };

  const handleCheckPasswordPolicy = async () => {
    if (!policyInput) {
      setErrorMsg('Enter a sample password to evaluate strength & entropy policy.');
      return;
    }
    setPolicyLoading(true);
    setErrorMsg(null);
    try {
      const res = await evaluatePasswordPolicy(policyInput);
      setPolicyResult(res);
      loadHistory();
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setPolicyLoading(false);
    }
  };

  const handleCopyRule = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedRuleKey(key);
      setTimeout(() => setCopiedRuleKey(null), 2000);
    } catch (_) {
      // ignore clipboard errors in restricted browsers
    }
  };

  const tools = [
    { id: 'connections', label: 'Live Connections & Processes', icon: Cpu },
    { id: 'payload-fim', label: 'Payload & File Integrity (FIM)', icon: FileSearch },
    { id: 'logs', label: 'Auth & Security Log Analyzer', icon: FileText },
    { id: 'arp-dns', label: 'ARP Spoof & DNS Audit', icon: Network },
    { id: 'auth-shield', label: 'Web Auth & Credential Shield', icon: Lock },
  ];

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* Header Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start space-x-3.5">
          <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600 flex-shrink-0">
            <Wrench className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-bold text-slate-900">
                Security Scanning &amp; Detection Toolkit
              </h2>
              <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-blue-50 text-blue-700 border border-blue-200">
                5 Live Engines
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Inspect host sockets, scan scripts/configs &amp; FIM hashes, hunt auth/HTTP intrusion logs, audit LAN ARP/DNS, and harden website login &amp; password defenses.
            </p>
          </div>
        </div>
        <div className="text-xs font-semibold text-slate-600 bg-slate-50 border border-slate-200 px-3.5 py-2 rounded-xl inline-flex items-center space-x-2 self-start">
          <History className="w-4 h-4 text-blue-600" />
          <span>Saved Runs: {history.length}</span>
        </div>
      </div>

      {/* Tool Selector Bar */}
      <div className="bg-white border border-slate-200 rounded-2xl p-2 shadow-xs flex flex-wrap gap-1.5">
        {tools.map((t) => {
          const Icon = t.icon;
          const active = activeTool === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setActiveTool(t.id)}
              className={`inline-flex items-center space-x-2 px-3.5 py-2 rounded-xl text-xs font-bold transition-all cursor-pointer ${
                active ? 'bg-blue-600 text-white shadow-2xs' : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Icon className={`w-4 h-4 ${active ? 'text-white' : 'text-slate-400'}`} />
              <span>{t.label}</span>
            </button>
          );
        })}
      </div>

      {errorMsg && (
        <div className="p-3 bg-rose-50 border border-rose-200 text-rose-700 rounded-xl text-xs font-medium flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* ================================================================= */}
      {/* TOOL 1: LIVE PROCESSES & ACTIVE CONNECTIONS                         */}
      {/* ================================================================= */}
      {activeTool === 'connections' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Real-Time Host Processes, Open Listeners &amp; Remote Socket Audit
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Inspects active OS sockets via `psutil`, correlates with CyberShield blocked/alerted IPs, and detects backdoor ports (`4444`, `31337`, `1337`, `6667`) or exposed DB/SMB services.
              </p>
            </div>
            <button
              type="button"
              onClick={handleScanConnections}
              disabled={connLoading}
              className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold inline-flex items-center space-x-2 cursor-pointer"
            >
              <RefreshCw className={`w-4 h-4 ${connLoading ? 'animate-spin' : ''}`} />
              <span>{connLoading ? 'Scanning Sockets...' : 'Scan Live Connections'}</span>
            </button>
          </div>

          {connFeedback && (
            <div className="p-3 bg-emerald-50 border border-emerald-200 text-emerald-800 rounded-xl text-xs font-medium">
              {connFeedback}
            </div>
          )}

          {connData && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">Host Verdict</div>
                  <span className={`inline-block mt-1.5 px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[connData.verdict] || VERDICT_BADGE.SAFE}`}>
                    {connData.verdict}
                  </span>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">Total Sockets</div>
                  <div className="text-2xl font-extrabold text-slate-900 mt-1">{connData.total_sockets_inspected}</div>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">Listening / Established</div>
                  <div className="text-2xl font-extrabold text-slate-900 mt-1">
                    {connData.listeners_count} <span className="text-xs font-medium text-slate-400">/ {connData.established_count}</span>
                  </div>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">Suspicious Findings</div>
                  <div className={`text-2xl font-extrabold mt-1 ${connData.suspicious_findings?.length ? 'text-rose-600' : 'text-emerald-600'}`}>
                    {connData.suspicious_findings?.length || 0}
                  </div>
                </div>
              </div>

              {connData.suspicious_findings?.length > 0 && (
                <div className="bg-white border border-rose-200 rounded-2xl p-4 shadow-xs space-y-2.5">
                  <h4 className="text-xs font-bold uppercase text-rose-700">Flagged Security Findings</h4>
                  {connData.suspicious_findings.map((f, i) => (
                    <div key={i} className="p-3 bg-rose-50/60 border border-rose-200 rounded-xl flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div>
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border mr-2 ${SEV_BADGE[f.severity] || SEV_BADGE.HIGH}`}>
                          {f.severity}
                        </span>
                        <span className="font-semibold text-slate-900">{f.reason}</span>
                      </div>
                      {f.remote_ip && (
                        <button
                          type="button"
                          onClick={() => handleQuarantineIp(f.remote_ip, f.process)}
                          disabled={quarantiningIp === f.remote_ip}
                          className="px-3 py-1 bg-rose-600 hover:bg-rose-700 text-white rounded-lg text-[11px] font-semibold cursor-pointer"
                        >
                          {quarantiningIp === f.remote_ip ? 'Blocking...' : `Quarantine ${f.remote_ip}`}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {/* Active Established Remote Connections Table */}
              <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
                  <h4 className="text-sm font-bold text-slate-900">Active Remote Connections ({connData.established_connections?.length || 0})</h4>
                  <span className="text-[11px] text-slate-400">{connData.duration_ms} ms</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2.5 px-4">Process (PID)</th>
                        <th className="py-2.5 px-4">Local Endpoint</th>
                        <th className="py-2.5 px-4">Remote IP : Port</th>
                        <th className="py-2.5 px-4">Location / Org</th>
                        <th className="py-2.5 px-4">Risk</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {connData.established_connections?.length > 0 ? (
                        connData.established_connections.map((c, idx) => (
                          <tr key={idx} className="hover:bg-slate-50">
                            <td className="py-2 px-4 font-semibold text-slate-900">{c.process} <span className="text-slate-400 font-mono">({c.pid})</span></td>
                            <td className="py-2 px-4 font-mono text-slate-600">{c.local_endpoint}</td>
                            <td className="py-2 px-4 font-mono font-bold text-slate-900">{c.remote_ip}:{c.remote_port}</td>
                            <td className="py-2 px-4 text-slate-600">{c.country}{c.isp ? ` • ${c.isp}` : ''}</td>
                            <td className="py-2 px-4">
                              <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${SEV_BADGE[c.risk] || SEV_BADGE.LOW}`}>
                                {c.risk}
                              </span>
                            </td>
                          </tr>
                        ))
                      ) : (
                        <tr><td colSpan={5} className="py-6 text-center text-slate-500">No active established TCP sockets at snapshot time.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Listening Sockets Table */}
              <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-100">
                  <h4 className="text-sm font-bold text-slate-900">Listening Processes &amp; Bound Ports ({connData.listeners?.length || 0})</h4>
                </div>
                <div className="overflow-x-auto max-h-80">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2.5 px-4">Process (PID)</th>
                        <th className="py-2.5 px-4">Proto</th>
                        <th className="py-2.5 px-4">Bind Address</th>
                        <th className="py-2.5 px-4">Risk &amp; Assessment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {(connData.listeners || []).map((l, idx) => (
                        <tr key={idx} className="hover:bg-slate-50">
                          <td className="py-2 px-4 font-semibold text-slate-900">{l.process} <span className="text-slate-400 font-mono">({l.pid})</span></td>
                          <td className="py-2 px-4 font-mono">{l.protocol}</td>
                          <td className="py-2 px-4 font-mono font-bold text-slate-900">{l.local_ip}:{l.local_port}</td>
                          <td className="py-2 px-4">
                            <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border mr-2 ${SEV_BADGE[l.risk] || SEV_BADGE.LOW}`}>
                              {l.risk}
                            </span>
                            <span className="text-slate-600">{l.note}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TOOL 2: PAYLOAD / SECRET SCANNER + FILE INTEGRITY MONITOR (FIM)   */}
      {/* ================================================================= */}
      {activeTool === 'payload-fim' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Left: Static Payload / File Secret & Malware Scanner */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">File / Script Secret &amp; Malware Scanner</h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Scans scripts, configs, or `.env`/`.txt` uploads safely in-memory for leaked keys, reverse shells, obfuscated PowerShell, SQLi/XSS, and Shannon entropy anomalies.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPayloadText(SAMPLE_PAYLOAD_SNIPPET)}
                className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 text-slate-700 hover:text-blue-700 rounded-lg text-[11px] font-semibold shrink-0 cursor-pointer"
              >
                Load Sample
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={payloadFilename}
                onChange={(e) => setPayloadFilename(e.target.value)}
                placeholder="Filename (e.g. script.py)"
                className="flex-1 px-3 py-2 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-800"
              />
              <label className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold inline-flex items-center space-x-1.5 cursor-pointer">
                <Upload className="w-3.5 h-3.5" />
                <span>Upload File</span>
                <input type="file" onChange={handleFileUpload} className="hidden" />
              </label>
            </div>

            <textarea
              rows={7}
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
              placeholder="Paste any suspicious script, HTTP payload, configuration file, or load sample..."
              className="w-full p-3 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />

            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center space-x-2 text-xs text-slate-600 cursor-pointer">
                <input
                  type="checkbox"
                  checked={createPayloadAlert}
                  onChange={(e) => setCreatePayloadAlert(e.target.checked)}
                  className="accent-blue-600"
                />
                <span>Record Threat Alert if malicious</span>
              </label>

              <button
                type="button"
                onClick={handleScanPayload}
                disabled={payloadLoading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold cursor-pointer"
              >
                {payloadLoading ? 'Scanning...' : 'Scan Payload / File'}
              </button>
            </div>

            {payloadResult && (
              <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2.5 text-xs">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[payloadResult.verdict] || VERDICT_BADGE.CLEAN}`}>
                    {payloadResult.verdict} (Risk: {payloadResult.risk_score}/100)
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    Entropy: {payloadResult.entropy} | SHA-256: {payloadResult.sha256?.slice(0, 14)}...
                  </span>
                </div>
                {payloadResult.findings?.length > 0 ? (
                  <div className="space-y-1.5">
                    {payloadResult.findings.map((f, idx) => (
                      <div key={idx} className="p-2.5 bg-white border border-slate-200 rounded-lg">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold border mr-2 ${SEV_BADGE[f.severity] || SEV_BADGE.MEDIUM}`}>{f.severity}</span>
                        <strong className="text-slate-900">{f.title}</strong> ({f.match_count} match)
                        <div className="text-[11px] text-emerald-700 mt-0.5">Fix: {f.remediation}</div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-emerald-700 font-semibold">No leaked secrets or malicious signatures detected.</div>
                )}
              </div>
            )}
          </div>

          {/* Right: Critical File Integrity Monitor (FIM) */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Critical File Integrity Monitor (FIM)</h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Computes live SHA-256 hashes of core IDS engine files and ML artifacts (`random_forest_cicids2017.joblib`, `feature_scaler.joblib`, `firewall.py`) to detect tampering.
                </p>
              </div>
              <div className="flex items-center space-x-2">
                <button
                  type="button"
                  onClick={() => handleRunFim(true)}
                  disabled={fimLoading}
                  className="px-2.5 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold cursor-pointer"
                >
                  Re-Seal Baseline
                </button>
                <button
                  type="button"
                  onClick={() => handleRunFim(false)}
                  disabled={fimLoading}
                  className="px-3.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-bold cursor-pointer"
                >
                  {fimLoading ? 'Verifying...' : 'Run Integrity Check'}
                </button>
              </div>
            </div>

            {fimResult ? (
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between p-3 bg-slate-50 border border-slate-200 rounded-xl">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[fimResult.verdict] || VERDICT_BADGE.SAFE}`}>
                    {fimResult.verdict}
                  </span>
                  <span className="text-slate-600">
                    Monitored: <strong>{fimResult.total_monitored}</strong> &bull; Modified: <strong>{fimResult.modified_count}</strong> &bull; Missing: <strong>{fimResult.missing_count}</strong>
                  </span>
                </div>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-xl overflow-hidden">
                  {fimResult.files.map((fi, i) => (
                    <div key={i} className="px-3 py-2 flex items-center justify-between bg-white">
                      <div className="font-mono text-[11px] text-slate-800 truncate pr-2">{fi.file}</div>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border shrink-0 ${
                        fi.status === 'VERIFIED_INTACT'
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-rose-50 text-rose-700 border-rose-200'
                      }`}>
                        {fi.status} ({fi.sha256_prefix})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="p-8 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-xl">
                Click <strong>Run Integrity Check</strong> to verify SHA-256 hashes of core IDS files and ML model artifacts.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ================================================================= */}
      {/* TOOL 3: AUTH & SECURITY LOG ANALYZER                              */}
      {/* ================================================================= */}
      {activeTool === 'logs' && (
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Authentication, SSH &amp; Web Access Log Intrusion Analyzer
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Detects SSH Brute-Force, Password Spraying across accounts, Sudo privilege escalation, Windows Event 4625 logons, SQLi/XSS probes, and `sqlmap`/`nikto`/`nmap` bots.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setLogText(SAMPLE_LOG_SNIPPET)}
                className="px-3 py-1.5 bg-slate-100 hover:bg-blue-50 text-slate-700 hover:text-blue-700 rounded-xl text-xs font-semibold cursor-pointer"
              >
                Load Sample Attack Logs
              </button>
              <button
                type="button"
                onClick={() => handleAnalyzeLogs(true)}
                disabled={logLoading}
                className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
              >
                Scan Live CyberShield Logs
              </button>
            </div>
          </div>

          <textarea
            rows={6}
            value={logText}
            onChange={(e) => setLogText(e.target.value)}
            placeholder="Paste SSH auth.log, Nginx/Apache HTTP logs, sudo logs, or click 'Scan Live CyberShield Logs'..."
            className="w-full p-3 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="flex items-center space-x-2 text-xs text-slate-600 cursor-pointer">
              <input
                type="checkbox"
                checked={recordLogAlerts}
                onChange={(e) => setRecordLogAlerts(e.target.checked)}
                className="accent-blue-600"
              />
              <span>Create Threat Alert when intrusion found</span>
            </label>

            <button
              type="button"
              onClick={() => handleAnalyzeLogs(false)}
              disabled={logLoading}
              className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold cursor-pointer"
            >
              {logLoading ? 'Analyzing...' : 'Analyze Pasted Logs'}
            </button>
          </div>

          {logResult && (
            <div className="space-y-3 pt-2 border-t border-slate-100">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center space-x-2">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[logResult.verdict] || VERDICT_BADGE.SAFE}`}>
                    {logResult.verdict}
                  </span>
                  <span className="text-xs text-slate-600">
                    Scanned <strong>{logResult.lines_analyzed}</strong> line(s) ({logResult.source_mode}) &bull; Findings: <strong>{logResult.findings_count}</strong>
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(logResult.category_breakdown || {}).map(([k, v]) => (
                    <span key={k} className="px-2 py-0.5 bg-rose-50 text-rose-700 border border-rose-200 rounded-lg text-[11px] font-semibold">
                      {k}: {v}
                    </span>
                  ))}
                </div>
              </div>

              {logResult.findings?.length > 0 && (
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {logResult.findings.map((f, idx) => (
                    <div key={idx} className="p-3 bg-slate-50 border border-slate-200 rounded-xl text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border mr-2 ${SEV_BADGE[f.severity] || SEV_BADGE.HIGH}`}>
                            {f.severity}
                          </span>
                          <strong className="text-slate-900">{f.title}</strong>
                        </div>
                        <span className="font-mono text-[11px] text-slate-500">IP: {f.src_ip} {f.line ? `(Line ${f.line})` : ''}</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-600 mt-1 truncate">{f.evidence}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TOOL 4: ARP SPOOFING & DNS INTEGRITY AUDIT                        */}
      {/* ================================================================= */}
      {activeTool === 'arp-dns' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Live ARP Spoofing Detector, Interface Inventory &amp; DNS Integrity Audit
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Inspects live OS ARP neighbor tables for duplicate unicast MAC addresses (LAN MITM spoofing indicator), enumerates active interfaces, and verifies DNS resolver latency &amp; hosts integrity.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunArpDnsAudit}
              disabled={arpDnsLoading}
              className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold inline-flex items-center space-x-2 cursor-pointer"
            >
              <RefreshCw className={`w-4 h-4 ${arpDnsLoading ? 'animate-spin' : ''}`} />
              <span>{arpDnsLoading ? 'Auditing LAN/DNS...' : 'Run ARP & DNS Audit'}</span>
            </button>
          </div>

          {arpDnsResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">LAN / DNS Verdict</div>
                  <span className={`inline-block mt-1.5 px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[arpDnsResult.verdict] || VERDICT_BADGE.SAFE}`}>
                    {arpDnsResult.verdict}
                  </span>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">Active Interfaces</div>
                  <div className="text-2xl font-extrabold text-slate-900 mt-1">{arpDnsResult.adapters?.length || 0}</div>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">ARP Neighbors</div>
                  <div className="text-2xl font-extrabold text-slate-900 mt-1">{arpDnsResult.arp_entries_count}</div>
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
                  <div className="text-[11px] font-semibold text-slate-400 uppercase">MAC / DNS Anomalies</div>
                  <div className={`text-2xl font-extrabold mt-1 ${(arpDnsResult.arp_conflicts?.length + arpDnsResult.dns_anomalies?.length) > 0 ? 'text-amber-600' : 'text-emerald-600'}`}>
                    {(arpDnsResult.arp_conflicts?.length || 0) + (arpDnsResult.dns_anomalies?.length || 0)}
                  </div>
                </div>
              </div>

              {arpDnsResult.arp_conflicts?.length > 0 && (
                <div className="bg-amber-50 border border-amber-200 rounded-2xl p-4 space-y-2 text-xs text-amber-900">
                  <h4 className="font-bold">Duplicate MAC / Possible ARP Conflict Detected</h4>
                  {arpDnsResult.arp_conflicts.map((c, i) => (
                    <div key={i}>{c.reason}</div>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-2.5">
                  <h4 className="text-xs font-bold uppercase text-slate-700">Live DNS Consistency Checks</h4>
                  <div className="space-y-2">
                    {(arpDnsResult.dns_checks || []).map((d, i) => (
                      <div key={i} className="p-2.5 bg-slate-50 border border-slate-200 rounded-xl flex items-center justify-between text-xs">
                        <div>
                          <span className="font-bold text-slate-900">{d.domain}</span>
                          <div className="font-mono text-[11px] text-slate-500">{d.ips?.join(', ') || d.error || 'No IP'}</div>
                        </div>
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${d.status === 'RESOLVED' ? 'bg-emerald-50 text-emerald-700 border-emerald-200' : 'bg-rose-50 text-rose-700 border-rose-200'}`}>
                          {d.status} ({d.latency_ms} ms)
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-2.5">
                  <h4 className="text-xs font-bold uppercase text-slate-700">ARP Neighbor Table Sample</h4>
                  <div className="max-h-56 overflow-y-auto divide-y divide-slate-100 text-xs">
                    {(arpDnsResult.arp_entries || []).slice(0, 15).map((a, i) => (
                      <div key={i} className="py-1.5 flex items-center justify-between font-mono text-[11px]">
                        <span className="text-slate-900 font-bold">{a.ip}</span>
                        <span className="text-slate-600">{a.mac}</span>
                        <span className="text-slate-400">{a.type}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ================================================================= */}
      {/* TOOL 5: WEBSITE AUTHENTICATION & CREDENTIAL DEFENSE SHIELD        */}
      {/* ================================================================= */}
      {activeTool === 'auth-shield' && (
        <div className="space-y-5">
          {/* Card 5A: Passive Website Login & Auth Defense Audit */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                  <ShieldCheck className="w-4 h-4 text-blue-600" />
                  <span>Website Login &amp; Credential Defense Auditor (Passive Read-Only Check)</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Passively inspects HTTPS/HSTS transport, session cookie flags (`HttpOnly`, `Secure`, `SameSite`), clickjacking/CSP, CSRF form hygiene, and rate-limit readiness — never submits logins or guesses passwords.
                </p>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                100% Defensive Audit
              </span>
            </div>

            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <Globe className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                <input
                  type="text"
                  value={authTargetUrl}
                  onChange={(e) => setAuthTargetUrl(e.target.value)}
                  placeholder="Enter website URL or domain (e.g. https://example.com or http://127.0.0.1:8000)"
                  className="w-full pl-9 pr-3 py-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>
              <button
                type="button"
                onClick={handleAuditWebsiteAuth}
                disabled={authAuditLoading}
                className="px-4 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-bold inline-flex items-center justify-center space-x-2 cursor-pointer"
              >
                <ShieldCheck className={`w-4 h-4 ${authAuditLoading ? 'animate-spin' : ''}`} />
                <span>{authAuditLoading ? 'Auditing Defenses...' : 'Audit Auth Defense'}</span>
              </button>
            </div>

            {authAuditResult && (
              <div className="space-y-4 pt-2 border-t border-slate-100">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase">Defense Verdict</div>
                    <span className={`inline-block mt-1 px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[authAuditResult.verdict] || VERDICT_BADGE.SAFE}`}>
                      {authAuditResult.verdict}
                    </span>
                  </div>
                  <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase">Protection Score</div>
                    <div className="text-2xl font-extrabold text-slate-900 mt-0.5">{authAuditResult.protection_score}/100</div>
                  </div>
                  <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase">HTTPS / HSTS</div>
                    <div className="text-xs font-bold text-slate-800 mt-1.5">
                      {authAuditResult.checks?.https_transport ? 'HTTPS Active' : 'Cleartext HTTP'} &bull; {authAuditResult.checks?.hsts_enforced ? 'HSTS On' : 'No HSTS'}
                    </div>
                  </div>
                  <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                    <div className="text-[11px] font-semibold text-slate-400 uppercase">Hardening Items</div>
                    <div className="text-2xl font-extrabold text-slate-900 mt-0.5">{authAuditResult.findings_count}</div>
                  </div>
                </div>

                {/* Security Control Matrix */}
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
                  {[
                    { label: 'HTTPS Transport', ok: authAuditResult.checks?.https_transport },
                    { label: 'HSTS Enforced', ok: authAuditResult.checks?.hsts_enforced },
                    { label: 'Cookie Flags', ok: authAuditResult.checks?.cookies_hardened },
                    { label: 'Clickjack Guard', ok: authAuditResult.checks?.clickjacking_protected },
                    { label: 'WAF / Rate Limit', ok: authAuditResult.checks?.rate_limit_or_waf_detected },
                  ].map((chk) => (
                    <div key={chk.label} className={`px-3 py-2 rounded-xl border font-semibold flex items-center justify-between ${chk.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-amber-50 border-amber-200 text-amber-800'}`}>
                      <span>{chk.label}</span>
                      <span>{chk.ok ? 'PASS' : 'MISS'}</span>
                    </div>
                  ))}
                </div>

                {/* Findings */}
                {authAuditResult.findings?.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="text-xs font-bold uppercase text-slate-700">Prioritized Credential Protection Findings</h4>
                    {authAuditResult.findings.map((f, idx) => (
                      <div key={idx} className="p-3 bg-slate-50 border border-slate-200 rounded-xl text-xs space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${SEV_BADGE[f.severity] || SEV_BADGE.MEDIUM}`}>
                            {f.severity}
                          </span>
                          <span className="font-bold text-slate-900">{f.title}</span>
                          <span className="text-[11px] text-slate-400">({f.category})</span>
                        </div>
                        <p className="text-slate-600">{f.detail}</p>
                        <p className="text-emerald-700 font-semibold">Fix: {f.remediation}</p>
                      </div>
                    ))}
                  </div>
                )}

                {/* Auto-Generated Server Hardening Rules */}
                {authAuditResult.hardening_blueprints && (
                  <div className="space-y-2.5">
                    <h4 className="text-xs font-bold uppercase text-slate-700">Ready-to-Deploy Server Defense Rules</h4>
                    <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
                      {[
                        { key: 'nginx', title: 'Nginx Login Rate Limit (429 Shield)', code: authAuditResult.hardening_blueprints.nginx_rate_limit },
                        { key: 'fail2ban', title: 'Fail2Ban Auto-Ban Jail', code: authAuditResult.hardening_blueprints.fail2ban_jail },
                        { key: 'headers', title: 'Mandatory Headers & Cookie Flags', code: authAuditResult.hardening_blueprints.security_headers },
                      ].map((bp) => (
                        <div key={bp.key} className="bg-slate-900 text-slate-100 rounded-xl p-3 flex flex-col justify-between space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[11px] font-bold text-sky-300">{bp.title}</span>
                            <button
                              type="button"
                              onClick={() => handleCopyRule(bp.key, bp.code)}
                              className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[10px] font-semibold inline-flex items-center space-x-1 cursor-pointer"
                            >
                              {copiedRuleKey === bp.key ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                              <span>{copiedRuleKey === bp.key ? 'Copied' : 'Copy'}</span>
                            </button>
                          </div>
                          <pre className="text-[10px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap leading-relaxed">{bp.code}</pre>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Card 5B: Offline Password Policy & Entropy Evaluator */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                  <KeyRound className="w-4 h-4 text-blue-600" />
                  <span>Password Policy &amp; Brute-Force Resistance Checker</span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Tests whether a sample password meets NIST SP 800-63B length, entropy, and pattern resistance rules. Never stored, logged, or echoed back.
                </p>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                Zero Persistence • In-Memory Math
              </span>
            </div>

            <div className="flex flex-col sm:flex-row gap-2.5">
              <div className="relative flex-1">
                <input
                  type={showPolicySecret ? 'text' : 'password'}
                  value={policyInput}
                  onChange={(e) => setPolicyInput(e.target.value)}
                  placeholder="Type a sample password to test policy resistance (e.g. Tr0ub4dor!2026#Safe)"
                  className="w-full pl-3.5 pr-10 py-2.5 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPolicySecret((v) => !v)}
                  className="absolute right-2.5 top-2.5 text-slate-400 hover:text-slate-700 cursor-pointer"
                  aria-label="Toggle visibility"
                >
                  {showPolicySecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <button
                type="button"
                onClick={handleCheckPasswordPolicy}
                disabled={policyLoading}
                className="px-4 py-2.5 bg-slate-900 hover:bg-blue-700 text-white rounded-xl text-xs font-bold inline-flex items-center justify-center space-x-2 cursor-pointer"
              >
                <Lock className="w-4 h-4" />
                <span>{policyLoading ? 'Checking...' : 'Check Policy Strength'}</span>
              </button>
            </div>

            {policyResult && (
              <div className="space-y-3 pt-2 border-t border-slate-100">
                <div className="flex flex-wrap items-center justify-between gap-2 p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                  <div className="flex items-center space-x-2.5">
                    <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_BADGE[policyResult.verdict] || VERDICT_BADGE.SAFE}`}>
                      {policyResult.verdict}
                    </span>
                    <span className="text-xs font-bold text-slate-900">{policyResult.resistance_tier}</span>
                  </div>
                  <div className="text-xs font-mono text-slate-600">
                    Score: <strong>{policyResult.strength_score}/100</strong> &bull; Entropy: <strong>{policyResult.effective_entropy_bits} bits</strong> &bull; {policyResult.masked_summary}
                  </div>
                </div>

                {policyResult.weak_indicators?.length > 0 && (
                  <div className="space-y-1.5">
                    {policyResult.weak_indicators.map((wi, idx) => (
                      <div key={idx} className="p-2.5 bg-rose-50/70 border border-rose-200 rounded-xl text-xs text-rose-900 flex items-start space-x-2">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border shrink-0 ${SEV_BADGE[wi.severity] || SEV_BADGE.MEDIUM}`}>
                          {wi.severity}
                        </span>
                        <div>
                          <strong>{wi.rule}:</strong> {wi.detail}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="p-3 bg-blue-50/70 border border-blue-200 rounded-xl text-xs text-slate-700 space-y-1">
                  <div className="font-bold text-blue-900">NIST &amp; OWASP Defensive Recommendations:</div>
                  {policyResult.recommendations?.map((rec, idx) => (
                    <div key={idx}>&bull; {rec}</div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
