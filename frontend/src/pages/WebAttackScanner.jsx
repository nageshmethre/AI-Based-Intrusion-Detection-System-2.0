import React, { useState, useEffect } from 'react';
import {
  Globe,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Lock,
  Server,
  Search,
  Play,
  CheckCircle2,
  XCircle,
  Activity,
  Flame,
  TrendingUp,
  History,
  RefreshCw,
  Terminal,
  Cpu,
  Clock
} from 'lucide-react';
import {
  analyzeWebsiteTarget,
  fetchWebsiteScanHistory,
  fetchWebsiteScanDetail,
  hardenWebsiteTarget,
  recordWebScanAlert
} from '../services/api';

const PRESET_WEBSITES = [
  { label: 'example.com', url: 'https://example.com' },
  { label: 'github.com', url: 'https://github.com' },
  { label: 'google.com', url: 'https://google.com' },
  { label: 'localhost:8000', url: 'http://127.0.0.1:8000' },
];

const VERDICT_STYLE = {
  SAFE: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  'MODERATE RISK': 'bg-amber-50 text-amber-800 border-amber-200',
  'IN DANGER': 'bg-rose-50 text-rose-700 border-rose-200',
};

const SEV_STYLE = {
  CRITICAL: 'bg-rose-50 text-rose-700 border-rose-200',
  HIGH: 'bg-orange-50 text-orange-700 border-orange-200',
  MEDIUM: 'bg-amber-50 text-amber-700 border-amber-200',
  LOW: 'bg-slate-100 text-slate-700 border-slate-200',
  INFO: 'bg-sky-50 text-sky-700 border-sky-200',
};

export default function WebAttackScanner({
  liveWebsiteProgress = null,
  onNavigateToThreats,
}) {
  const [targetUrl, setTargetUrl] = useState('https://example.com');
  const [portSpec, setPortSpec] = useState('web_service');
  const [customPortText, setCustomPortText] = useState('21,22,80,443,3306,8000,8080');
  const [enableActiveProbes, setEnableActiveProbes] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState(null);
  const [historyItems, setHistoryItems] = useState([]);
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedOsTab, setSelectedOsTab] = useState('windows');
  const [hardening, setHardening] = useState(false);
  const [hardenFeedback, setHardenFeedback] = useState(null);
  const [recordingId, setRecordingId] = useState(null);
  const [recordedIds, setRecordedIds] = useState([]);
  const [errorMsg, setErrorMsg] = useState(null);

  const loadHistory = async () => {
    try {
      const res = await fetchWebsiteScanHistory(30);
      setHistoryItems(res?.items || []);
    } catch (e) {
      console.error('Failed loading website scan history', e);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleLaunchScan = async (overrideTarget = null) => {
    const chosen = (overrideTarget ?? targetUrl).trim();
    if (!chosen) return;
    if (overrideTarget) setTargetUrl(overrideTarget);

    setScanning(true);
    setErrorMsg(null);
    setHardenFeedback(null);

    try {
      const res = await analyzeWebsiteTarget({
        targetUrl: chosen,
        portSpec: portSpec === 'custom' ? customPortText.trim() : portSpec,
        checkExposures: enableActiveProbes,
        testWaf: enableActiveProbes,
      });
      setResults(res);
      setActiveTab('overview');
      loadHistory();
    } catch (err) {
      setErrorMsg(err.message || 'Website scan failed.');
    } finally {
      setScanning(false);
    }
  };

  const handleLoadSavedScan = async (scanUid) => {
    try {
      const detail = await fetchWebsiteScanDetail(scanUid);
      setResults(detail);
      setActiveTab('overview');
      setErrorMsg(null);
    } catch (e) {
      setErrorMsg(`Could not load scan ${scanUid}: ${e.message}`);
    }
  };

  const handleHardenWebsite = async () => {
    if (!results) return;
    setHardening(true);
    setHardenFeedback(null);
    try {
      const target = results.dns_info?.primary_ip || results.hostname;
      const openPorts = results.ports_scan?.open_ports || [];
      const res = await hardenWebsiteTarget({
        targetIpOrHost: target,
        openPorts,
        applyOsRules: true,
      });
      setHardenFeedback({
        type: 'ok',
        text: `AI Hardening Report ${res.resolution_report?.report_id || ''} generated — Verdict: ${res.ip_verdict}. ${res.ai_action_taken}`,
        os_commands: res.os_commands,
      });
    } catch (e) {
      setHardenFeedback({ type: 'err', text: `Hardening error: ${e.message}` });
    } finally {
      setHardening(false);
    }
  };

  const handleRecordIncident = async (finding) => {
    setRecordingId(finding.id);
    try {
      await recordWebScanAlert({
        title: `[Website Scan: ${results?.hostname}] ${finding.title}`,
        severity: finding.severity,
        description: finding.description,
        target_url: results?.normalized_url || targetUrl,
        category: finding.category || 'Web Attack',
        evidence: finding.evidence || '',
        remediation: finding.remediation || '',
      });
      setRecordedIds((prev) => [...prev, finding.id]);
    } catch (e) {
      setErrorMsg(`Failed logging alert: ${e.message}`);
    } finally {
      setRecordingId(null);
    }
  };

  const openPorts = results?.ports_scan?.open_ports || [];
  const allPortResults = results?.ports_scan?.all_results || [];
  const findings = results?.web_audit?.findings || [];
  const headersAnalyzed = results?.web_audit?.headers_analyzed || {};
  const attackHistory = results?.attack_history || {};
  const upcoming = results?.upcoming_attacks || {};
  const dns = results?.dns_info || {};
  const tls = results?.tls_info || {};
  const osCommands = hardenFeedback?.os_commands || results?.os_commands;

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* Scanner Header & Input Form */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-start space-x-3.5">
            <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600 flex-shrink-0">
              <Globe className="w-5 h-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-slate-900">
                  Website IP, Port, Threat &amp; AI Attack Forecast Scanner
                </h2>
                <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                  Any Website Ready
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-0.5">
                Enter any website URL or domain to inspect its real-time IPv4/IPv6 &amp; GeoIP, open ports, TLS &amp; security headers, recorded attack counts, and AI-predicted upcoming attack risks.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={loadHistory}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold cursor-pointer self-start"
          >
            <History className="w-3.5 h-3.5" />
            <span>History ({historyItems.length})</span>
          </button>
        </div>

        {/* Input Controls */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <div className="lg:col-span-6 relative">
            <Globe className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleLaunchScan();
              }}
              placeholder="Enter any website URL or domain (e.g. google.com, https://github.com, 127.0.0.1:8000)"
              className="w-full pl-10 pr-4 py-2.5 bg-slate-50 border border-slate-200 rounded-xl text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          <div className="lg:col-span-4">
            <select
              value={portSpec}
              onChange={(e) => setPortSpec(e.target.value)}
              className="w-full py-2.5 px-3 bg-slate-50 border border-slate-200 rounded-xl text-xs font-semibold text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
            >
              <option value="web_service">Web &amp; Core Ports (23 Key Ports)</option>
              <option value="common">Common Service Ports (23)</option>
              <option value="web_db">Web &amp; Database Stack (14)</option>
              <option value="extended">Extended Ports (45+)</option>
              <option value="custom">Custom Port Spec...</option>
            </select>
          </div>

          <div className="lg:col-span-2">
            <button
              type="button"
              onClick={() => handleLaunchScan()}
              disabled={scanning}
              className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-700 disabled:bg-blue-400 text-white rounded-xl text-xs font-bold inline-flex items-center justify-center space-x-2 shadow-xs transition-colors cursor-pointer"
            >
              {scanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
              <span>{scanning ? 'Scanning...' : 'Scan Website'}</span>
            </button>
          </div>
        </div>

        {portSpec === 'custom' && (
          <div>
            <input
              type="text"
              value={customPortText}
              onChange={(e) => setCustomPortText(e.target.value)}
              placeholder="e.g. 22,80,443,3306,8000-8010"
              className="w-full px-3.5 py-2 bg-slate-50 border border-slate-200 rounded-xl text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-semibold text-slate-400 mr-1">Quick Websites:</span>
            {PRESET_WEBSITES.map((p) => (
              <button
                key={p.label}
                type="button"
                onClick={() => handleLaunchScan(p.url)}
                disabled={scanning}
                className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 hover:text-blue-700 text-slate-700 rounded-lg text-[11px] font-medium transition-colors cursor-pointer"
              >
                {p.label}
              </button>
            ))}
          </div>

          <label className="flex items-center space-x-2 text-xs text-slate-600 cursor-pointer">
            <input
              type="checkbox"
              checked={enableActiveProbes}
              onChange={(e) => setEnableActiveProbes(e.target.checked)}
              className="rounded accent-blue-600"
            />
            <span>Run active WAF &amp; exposure path probes (auto-enabled for localhost)</span>
          </label>
        </div>

        {/* Real-Time Progress Bar */}
        {scanning && (
          <div className="p-3.5 bg-blue-50/70 border border-blue-200 rounded-xl space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-blue-800">
              <span>{liveWebsiteProgress?.message || 'Resolving IP, scanning live ports, checking threats & computing AI attack forecast...'}</span>
              <span>{liveWebsiteProgress?.progress_percent || 35}%</span>
            </div>
            <div className="w-full h-2 bg-blue-100 rounded-full overflow-hidden">
              <div
                className="h-full bg-blue-600 transition-all duration-300"
                style={{ width: `${liveWebsiteProgress?.progress_percent || 35}%` }}
              />
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="p-3 bg-rose-50 border border-rose-200 text-rose-700 rounded-xl text-xs font-medium flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </div>

      {/* Results View */}
      {results && (
        <div className="space-y-5">
          {/* Executive KPI Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] font-semibold text-slate-400 uppercase">Overall Verdict</div>
              <div className="mt-1.5 flex items-center space-x-2">
                <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${VERDICT_STYLE[results.verdict] || VERDICT_STYLE['MODERATE RISK']}`}>
                  {results.verdict}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1.5 font-mono truncate">
                {results.hostname} ({results.duration_seconds}s)
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] font-semibold text-slate-400 uppercase">Web &amp; Header Score</div>
              <div className="mt-1 text-2xl font-extrabold text-slate-900">
                {results.web_audit?.overall_score ?? 0}<span className="text-xs font-medium text-slate-400">/100</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                Grade {results.web_audit?.grade || '-'} &bull; {findings.length} finding(s)
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] font-semibold text-slate-400 uppercase">IP &amp; Port Exposure</div>
              <div className="mt-1 text-2xl font-extrabold text-slate-900">
                {results.ports_scan?.open_ports_count ?? 0} <span className="text-xs font-medium text-slate-400">Open Ports</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                IP Safety: <strong className="text-slate-800">{results.ip_safety?.safety_score ?? 0}/100</strong>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] font-semibold text-slate-400 uppercase">Attacks Happened</div>
              <div className={`mt-1 text-2xl font-extrabold ${attackHistory.total_attacks_happened > 0 ? 'text-rose-600' : 'text-emerald-600'}`}>
                {attackHistory.total_attacks_happened ?? 0}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">
                {attackHistory.threat_alerts_count ?? 0} Alerts &bull; {attackHistory.resolved_or_blocked_count ?? 0} Resolved
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
              <div className="text-[11px] font-semibold text-slate-400 uppercase">Upcoming Attack Risk</div>
              <div className={`mt-1 text-2xl font-extrabold ${(upcoming.overall_upcoming_risk_score || 0) >= 65 ? 'text-rose-600' : (upcoming.overall_upcoming_risk_score || 0) >= 40 ? 'text-amber-600' : 'text-emerald-600'}`}>
                {upcoming.overall_upcoming_risk_score ?? 0}%
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5 truncate" title={upcoming.predicted_primary_threat}>
                {upcoming.upcoming_risk_grade || 'LOW'}: {upcoming.predicted_primary_threat}
              </div>
            </div>
          </div>

          {/* Unified Present / Past / Future Status Banner for Website & Scanned Ports */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
              <div className="text-[11px] font-bold uppercase tracking-wider text-blue-700 flex items-center space-x-1.5">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Present Status (Website &amp; Ports)</span>
              </div>
              <div className="flex items-center space-x-2">
                <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${VERDICT_STYLE[results.present_status?.website_verdict || results.verdict] || VERDICT_STYLE['MODERATE RISK']}`}>
                  {results.present_status?.website_verdict || results.verdict}
                </span>
                <span className="text-xs font-semibold text-slate-800">
                  {results.ports_scan?.open_ports_count ?? 0} Open Port(s)
                </span>
              </div>
              <p className="text-xs text-slate-600 leading-relaxed">
                {results.present_status?.summary || `${results.hostname} (${dns.primary_ip || 'DNS'}): Web ${results.web_audit?.overall_score ?? 0}/100, IP Safety ${results.ip_safety?.safety_score ?? 0}/100.`}
              </p>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
              <div className="text-[11px] font-bold uppercase tracking-wider text-amber-700 flex items-center space-x-1.5">
                <History className="w-3.5 h-3.5" />
                <span>Past Attacks (Website &amp; Ports)</span>
              </div>
              <div className="text-xs font-bold text-slate-900">
                Website/IP: <span className="text-rose-600">{attackHistory.total_attacks_happened ?? 0}</span> &bull; Scanned Ports: <span className="text-amber-700">{attackHistory.past_attacks_on_ports_count ?? 0}</span>
              </div>
              <p className="text-xs text-slate-600 leading-relaxed">
                {attackHistory.breakdown_by_category?.length > 0
                  ? `Recorded categories: ${attackHistory.breakdown_by_category.slice(0, 3).map((b) => `${b.category} (${b.count})`).join(', ')}.`
                  : '0 historical CyberShield intrusion events matched this domain or its scanned open ports.'}
              </p>
            </div>

            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
              <div className="text-[11px] font-bold uppercase tracking-wider text-rose-700 flex items-center space-x-1.5">
                <TrendingUp className="w-3.5 h-3.5" />
                <span>In Future: Can It Get Attacked?</span>
              </div>
              <div className="text-xs font-bold text-slate-900">
                {upcoming.upcoming_risk_grade || 'LOW'} ({upcoming.overall_upcoming_risk_score ?? 0}% Risk)
              </div>
              <p className="text-xs text-slate-600 leading-relaxed">
                {upcoming.future_answer_summary || `Primary predicted threat: ${upcoming.predicted_primary_threat || 'Automated web/port probing'}.`}
              </p>
            </div>
          </div>

          {/* Sub-navigation Tabs */}
          <div className="bg-white border border-slate-200 rounded-2xl p-2 shadow-xs flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { id: 'overview', label: 'IP, Attacks & Forecast', icon: TrendingUp },
                { id: 'ports', label: `Open Ports (${openPorts.length}/${results.ports_scan?.total_scanned || 0})`, icon: Server },
                { id: 'threats', label: `Threats & Headers (${findings.length})`, icon: ShieldAlert },
                { id: 'history', label: `Saved Website Scans (${historyItems.length})`, icon: History },
              ].map((t) => {
                const Icon = t.icon;
                const active = activeTab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setActiveTab(t.id)}
                    className={`inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl text-xs font-bold transition-colors cursor-pointer ${
                      active ? 'bg-blue-600 text-white shadow-2xs' : 'text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{t.label}</span>
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={handleHardenWebsite}
              disabled={hardening}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>{hardening ? 'Hardening...' : 'AI Solve / Generate Defense Report'}</span>
            </button>
          </div>

          {hardenFeedback && (
            <div className={`px-4 py-3 rounded-xl text-xs font-medium border ${
              hardenFeedback.type === 'ok'
                ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                : 'bg-rose-50 border-rose-200 text-rose-800'
            }`}>
              {hardenFeedback.text}
            </div>
          )}

          {/* TAB 1: Overview — DNS/IP + Attacks Happened + Upcoming Attack Predictions */}
          {activeTab === 'overview' && (
            <div className="space-y-5">
              {/* DNS, IP & TLS Card */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
                  <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
                    <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                      <Server className="w-4 h-4 text-blue-600" />
                      <span>Website DNS &amp; IP Intelligence</span>
                    </h3>
                    <span className="text-[11px] font-mono text-slate-500">{results.scan_uid}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Primary Server IP</span>
                      <span className="font-mono font-bold text-slate-900">{dns.primary_ip || 'Unresolved'}</span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Organization / ISP</span>
                      <span className="font-semibold text-slate-900 truncate block">{dns.geo_intel?.isp || 'Unknown'}</span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Location &amp; Network Type</span>
                      <span className="font-semibold text-slate-800">{dns.geo_intel?.country || 'Unknown'} ({dns.geo_intel?.type || 'PUBLIC'})</span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Reverse DNS / Banner</span>
                      <span className="font-mono text-slate-800 truncate block">{dns.reverse_dns || results.web_audit?.server_info?.server_banner || 'N/A'}</span>
                    </div>
                  </div>
                  {dns.all_ips?.length > 0 && (
                    <div className="text-xs text-slate-600">
                      <span className="font-semibold text-slate-700">All Resolved IPs: </span>
                      <span className="font-mono">{dns.all_ips.join(', ')}</span>
                    </div>
                  )}
                </div>

                {/* TLS / HTTPS Certificate Card */}
                <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
                  <div className="flex items-center justify-between border-b border-slate-100 pb-2.5">
                    <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                      <Lock className="w-4 h-4 text-emerald-600" />
                      <span>HTTPS / TLS Certificate Posture</span>
                    </h3>
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${
                      tls.has_tls && !tls.expired
                        ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                        : 'bg-rose-50 text-rose-700 border-rose-200'
                    }`}>
                      {tls.has_tls ? (tls.expired ? 'EXPIRED' : `${tls.tls_version || 'TLS'} Valid`) : 'No HTTPS/TLS'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Certificate Authority (Issuer)</span>
                      <span className="font-semibold text-slate-900 truncate block">{tls.issuer || (tls.error ? 'Unavailable' : 'N/A')}</span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Validity Countdown</span>
                      <span className="font-semibold text-slate-900">
                        {tls.days_remaining !== null && tls.days_remaining !== undefined ? `${tls.days_remaining} days left` : 'N/A'}
                      </span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">Cipher Suite</span>
                      <span className="font-mono text-slate-800 truncate block">{tls.cipher || 'N/A'}</span>
                    </div>
                    <div className="p-2.5 bg-slate-50 rounded-xl border border-slate-200">
                      <span className="text-slate-400 block text-[11px]">HTTP Response</span>
                      <span className="font-semibold text-slate-800">
                        {results.web_audit?.server_info?.status_code
                          ? `HTTP ${results.web_audit.server_info.status_code} (${results.web_audit.server_info.response_time_ms}ms)`
                          : results.web_audit?.error || 'Unreachable'}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Upcoming Attack Predictions (AI Forecast) */}
              <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                      <TrendingUp className="w-4 h-4 text-rose-600" />
                      <span>AI Upcoming Attack Predictions (Next Threats Likely to Target {results.hostname})</span>
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      Forecasted from discovered open ports, missing security headers/WAF controls, recorded attack momentum, and Random Forest model baselines.
                    </p>
                  </div>
                  <span className={`px-3 py-1 rounded-full text-xs font-bold border ${SEV_STYLE[upcoming.upcoming_risk_grade] || SEV_STYLE.MEDIUM}`}>
                    Overall Risk: {upcoming.overall_upcoming_risk_score ?? 0}% ({upcoming.upcoming_risk_grade || 'LOW'})
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                  {(upcoming.forecasts || []).map((f, idx) => (
                    <div key={idx} className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="text-xs font-bold text-slate-900">{f.attack_type}</div>
                          <div className="text-[11px] text-slate-500 flex items-center space-x-1 mt-0.5">
                            <Clock className="w-3 h-3" />
                            <span>{f.expected_window}</span>
                          </div>
                        </div>
                        <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border shrink-0 ${SEV_STYLE[f.risk_level] || SEV_STYLE.LOW}`}>
                          {f.probability_percent}% ({f.risk_level})
                        </span>
                      </div>

                      <div className="w-full h-2 bg-slate-200 rounded-full overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            f.probability_percent >= 70 ? 'bg-rose-500' : f.probability_percent >= 45 ? 'bg-amber-500' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${f.probability_percent}%` }}
                        />
                      </div>

                      <div className="text-[11px] text-slate-600 space-y-1">
                        <div>
                          <strong className="text-slate-800">Why predicted:</strong>{' '}
                          {(f.trigger_signals || []).join(' • ')}
                        </div>
                        <div className="text-emerald-700">
                          <strong>Defense:</strong> {f.preventive_action}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Attacks Happened on This Website */}
              <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                      <Activity className="w-4 h-4 text-amber-600" />
                      <span>How Many Attacks Happened on {results.hostname}</span>
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      {attackHistory.telemetry_note}
                    </p>
                  </div>
                  <div className="flex items-center space-x-2 text-xs">
                    <span className="px-2.5 py-1 rounded-lg bg-slate-100 font-semibold text-slate-800">
                      Total Recorded: {attackHistory.total_attacks_happened ?? 0}
                    </span>
                    <span className="px-2.5 py-1 rounded-lg bg-blue-50 font-semibold text-blue-700">
                      Previous Scans: {attackHistory.previous_scans_count ?? 0}
                    </span>
                  </div>
                </div>

                {attackHistory.breakdown_by_category?.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {attackHistory.breakdown_by_category.map((b, i) => (
                      <span key={i} className="px-3 py-1 bg-rose-50 border border-rose-200 text-rose-700 rounded-xl text-xs font-semibold">
                        {b.category}: {b.count}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="p-3 bg-emerald-50/60 border border-emerald-200 rounded-xl text-xs text-emerald-800">
                    0 past cyberattack incidents recorded by CyberShield telemetry for {results.hostname} ({dns.primary_ip || 'DNS'}) so far.
                  </div>
                )}

                {attackHistory.recent_incidents?.length > 0 && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                        <tr>
                          <th className="py-2 px-3">Source</th>
                          <th className="py-2 px-3">Category</th>
                          <th className="py-2 px-3">Severity</th>
                          <th className="py-2 px-3">Status</th>
                          <th className="py-2 px-3">Summary</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {attackHistory.recent_incidents.map((inc, idx) => (
                          <tr key={idx}>
                            <td className="py-2 px-3 font-mono text-[11px] text-slate-500">{inc.source}</td>
                            <td className="py-2 px-3 font-semibold text-slate-900">{inc.category}</td>
                            <td className="py-2 px-3">
                              <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${SEV_STYLE[inc.severity] || SEV_STYLE.MEDIUM}`}>
                                {inc.severity}
                              </span>
                            </td>
                            <td className="py-2 px-3 text-slate-700">{inc.status}</td>
                            <td className="py-2 px-3 text-slate-600">{inc.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: Open Ports & Cross-Platform Remediation */}
          {activeTab === 'ports' && (
            <div className="space-y-4">
              <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900">
                      Open Ports on {results.hostname} ({dns.primary_ip || 'Unresolved'})
                    </h3>
                    <p className="text-xs text-slate-500">
                      {results.ports_scan?.open_ports_count} open, {results.ports_scan?.closed_ports_count} closed, {results.ports_scan?.filtered_ports_count} filtered ({results.ports_scan?.total_scanned} scanned)
                    </p>
                  </div>
                </div>

                {allPortResults.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                        <tr>
                          <th className="py-2.5 px-3">Port</th>
                          <th className="py-2.5 px-3">Service Convention</th>
                          <th className="py-2.5 px-3">Live Identified Banner</th>
                          <th className="py-2.5 px-3">Present State</th>
                          <th className="py-2.5 px-3">Past Attacks on Port</th>
                          <th className="py-2.5 px-3">Future Attack Risk</th>
                          <th className="py-2.5 px-3">Latency</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {allPortResults.map((p, idx) => {
                          const pHist = attackHistory.per_port_past_attacks?.[String(p.port)];
                          const pFut = upcoming.per_port_future_risk?.[String(p.port)];
                          return (
                            <tr key={idx} className={p.state === 'OPEN' ? 'bg-emerald-50/30' : ''}>
                              <td className="py-2 px-3 font-mono font-bold text-slate-900">{p.port}</td>
                              <td className="py-2 px-3 text-slate-700">{p.conventional_service || p.service}</td>
                              <td className="py-2 px-3 font-mono text-slate-600">{p.identified_service || 'No banner'}</td>
                              <td className="py-2 px-3">
                                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                                  p.state === 'OPEN'
                                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                    : p.state === 'CLOSED'
                                    ? 'bg-slate-100 text-slate-600 border-slate-200'
                                    : 'bg-amber-50 text-amber-700 border-amber-200'
                                }`}>
                                  {p.state}
                                </span>
                              </td>
                              <td className="py-2 px-3 text-xs">
                                {pHist && pHist.total_attacks > 0 ? (
                                  <span className="font-bold text-rose-600">
                                    {pHist.total_attacks} attack(s)
                                    {pHist.categories?.length > 0 && (
                                      <span className="block text-[10px] font-normal text-slate-500">
                                        {pHist.categories.slice(0, 2).join(', ')}
                                      </span>
                                    )}
                                  </span>
                                ) : (
                                  <span className="text-slate-400">0 attacks</span>
                                )}
                              </td>
                              <td className="py-2 px-3">
                                {pFut ? (
                                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${SEV_STYLE[pFut.risk_level] || SEV_STYLE.LOW}`}>
                                    {pFut.probability_percent}% ({pFut.risk_level})
                                  </span>
                                ) : (
                                  <span className="text-[11px] text-slate-400">Closed / Minimal</span>
                                )}
                              </td>
                              <td className="py-2 px-3 font-mono text-slate-500">{p.latency_ms} ms</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="text-xs text-slate-500">No port scan results available (host IP could not be resolved).</div>
                )}
              </div>

              {osCommands && (
                <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <span className="text-xs font-bold text-slate-800 flex items-center space-x-1.5">
                      <Terminal className="w-4 h-4 text-blue-600" />
                      <span>Cross-Platform Server Hardening Commands</span>
                    </span>
                    <div className="flex items-center space-x-1 bg-slate-100 p-1 rounded-xl">
                      {['windows', 'macos', 'linux'].map((osKey) => (
                        <button
                          key={osKey}
                          type="button"
                          onClick={() => setSelectedOsTab(osKey)}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-bold uppercase cursor-pointer ${
                            selectedOsTab === osKey ? 'bg-white text-blue-700 shadow-xs' : 'text-slate-600'
                          }`}
                        >
                          {osKey === 'macos' ? 'macOS' : osKey}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="p-3 bg-slate-900 text-slate-100 rounded-xl font-mono text-[11px] space-y-1 overflow-x-auto">
                    {Array.isArray(osCommands[selectedOsTab]) && osCommands[selectedOsTab].length > 0 ? (
                      osCommands[selectedOsTab].map((c, i) => <div key={i} className="break-all">$ {c}</div>)
                    ) : (
                      <div className="text-emerald-300"># Only expected public web ports (80/443/8000) are open — no risky port closure rules required.</div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 3: Threats & Security Headers */}
          {activeTab === 'threats' && (
            <div className="space-y-4">
              {/* Security Headers Matrix */}
              <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
                <h3 className="text-sm font-bold text-slate-900">OWASP Security Headers Posture</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {Object.entries(headersAnalyzed).map(([hdr, info]) => (
                    <div key={hdr} className="p-3 bg-slate-50 border border-slate-200 rounded-xl flex items-start justify-between gap-2 text-xs">
                      <div className="min-w-0">
                        <div className="font-mono font-bold text-slate-900 truncate">{hdr}</div>
                        <div className="text-[11px] text-slate-500 truncate">{info.name}</div>
                      </div>
                      {info.status === 'PRESENT' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                      ) : info.status === 'MISSING' ? (
                        <XCircle className="w-4 h-4 text-rose-500 shrink-0" />
                      ) : (
                        <span className="text-[10px] text-slate-400">N/A</span>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Threat Findings */}
              <div className="space-y-3">
                {findings.length > 0 ? (
                  findings.map((f) => (
                    <div key={f.id} className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs flex flex-col md:flex-row md:items-start justify-between gap-3">
                      <div className="space-y-1.5 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${SEV_STYLE[f.severity] || SEV_STYLE.MEDIUM}`}>
                            {f.severity}
                          </span>
                          <span className="text-xs font-semibold text-slate-500">{f.category}</span>
                        </div>
                        <h4 className="text-sm font-bold text-slate-900">{f.title}</h4>
                        <p className="text-xs text-slate-600">{f.description}</p>
                        {f.remediation && (
                          <div className="text-xs text-emerald-700 bg-emerald-50/70 border border-emerald-200 rounded-lg px-2.5 py-1.5">
                            <strong>Fix:</strong> {f.remediation}
                          </div>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => handleRecordIncident(f)}
                        disabled={recordingId === f.id || recordedIds.includes(f.id)}
                        className="px-3 py-2 bg-slate-100 hover:bg-rose-50 hover:text-rose-700 text-slate-700 border border-slate-200 rounded-xl text-xs font-semibold shrink-0 cursor-pointer"
                      >
                        {recordedIds.includes(f.id) ? 'Logged to Threat Alerts' : recordingId === f.id ? 'Logging...' : 'Log as Threat Alert'}
                      </button>
                    </div>
                  ))
                ) : (
                  <div className="bg-white border border-slate-200 rounded-2xl p-8 text-center text-xs text-emerald-700 font-semibold">
                    No header misconfigurations or active exposures detected on {results.hostname}.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 4: Saved Website Scan History */}
          {activeTab === 'history' && (
            <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                    <tr>
                      <th className="py-3 px-4">Scan ID</th>
                      <th className="py-3 px-4">Website &amp; IP</th>
                      <th className="py-3 px-4">Open Ports</th>
                      <th className="py-3 px-4">Attacks Happened</th>
                      <th className="py-3 px-4">Upcoming Risk</th>
                      <th className="py-3 px-4">Verdict</th>
                      <th className="py-3 px-4 text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {historyItems.map((h) => (
                      <tr key={h.scan_uid} className="hover:bg-slate-50">
                        <td className="py-2.5 px-4 font-mono font-bold text-slate-900">{h.scan_uid}</td>
                        <td className="py-2.5 px-4">
                          <div className="font-semibold text-slate-900">{h.hostname}</div>
                          <div className="text-[11px] font-mono text-slate-500">{h.primary_ip || 'Unresolved'}</div>
                        </td>
                        <td className="py-2.5 px-4 font-semibold text-slate-800">{h.open_ports_count}</td>
                        <td className="py-2.5 px-4 font-semibold text-slate-800">{h.attacks_happened_count}</td>
                        <td className="py-2.5 px-4 font-semibold text-slate-800">{h.upcoming_attack_risk_score}%</td>
                        <td className="py-2.5 px-4">
                          <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${VERDICT_STYLE[h.verdict] || VERDICT_STYLE['MODERATE RISK']}`}>
                            {h.verdict}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => handleLoadSavedScan(h.scan_uid)}
                            className="px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 rounded-lg text-xs font-semibold cursor-pointer"
                          >
                            View Report
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Initial History Table when no active scan selected */}
      {!results && historyItems.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
          <h3 className="text-sm font-bold text-slate-900">Recent Website Security Scans</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                <tr>
                  <th className="py-2.5 px-3">Website</th>
                  <th className="py-2.5 px-3">Resolved IP</th>
                  <th className="py-2.5 px-3">Open Ports</th>
                  <th className="py-2.5 px-3">Attacks</th>
                  <th className="py-2.5 px-3">Upcoming Risk</th>
                  <th className="py-2.5 px-3">Verdict</th>
                  <th className="py-2.5 px-3 text-right">Load</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {historyItems.slice(0, 8).map((h) => (
                  <tr key={h.scan_uid} className="hover:bg-slate-50">
                    <td className="py-2 px-3 font-semibold text-slate-900">{h.hostname}</td>
                    <td className="py-2 px-3 font-mono text-slate-600">{h.primary_ip || 'Unresolved'}</td>
                    <td className="py-2 px-3">{h.open_ports_count}</td>
                    <td className="py-2 px-3">{h.attacks_happened_count}</td>
                    <td className="py-2 px-3">{h.upcoming_attack_risk_score}%</td>
                    <td className="py-2 px-3">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${VERDICT_STYLE[h.verdict] || VERDICT_STYLE['MODERATE RISK']}`}>
                        {h.verdict}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleLoadSavedScan(h.scan_uid)}
                        className="px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 rounded-lg text-xs font-semibold cursor-pointer"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
