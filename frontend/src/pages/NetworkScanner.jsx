import React, { useState, useEffect } from 'react';
import {
  Crosshair,
  Search,
  Server,
  Activity,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  Eye,
  Plus,
  Trash2,
  X,
  Database,
  BrainCircuit,
  Lock,
  Unlock,
  Cpu,
  BellRing,
  Terminal,
  TrendingUp,
  History,
  Wifi
} from 'lucide-react';
import {
  runHostDiscovery,
  runPortScan,
  fetchScanHistory,
  fetchScanDetail,
  fetchLabTargets,
  addLabTarget,
  deleteLabTarget,
  fetchIpAnalysis,
  fetchSystemIpInfo,
  reloadDataset,
  fetchDatasetStatus,
  hardenPortExposure,
  triggerTestDesktopNotification
} from '../services/api';

const PORT_PRESETS = {
  common: {
    label: 'Common Service Ports (23)',
    desc: 'FTP, SSH, Telnet, DNS, HTTP, HTTPS, SMB, SQL, RDP, App Ports'
  },
  web_db: {
    label: 'Web & Database Stack (14)',
    desc: '80, 443, 1433, 1521, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 27017'
  },
  extended: {
    label: 'Extended Top 46 Ports',
    desc: 'Broad audit including LDAP, Kerberos, Redis, Kafka/AMQP, VNC, proxies'
  },
  custom: {
    label: 'Custom Ports / Range',
    desc: 'Specify exact ports or ranges (e.g. 21,22,80,443,8000-8025)'
  }
};

function validateClientTargetFormat(val) {
  const clean = (val || '').trim();
  if (!clean) return 'Please enter an IP address or approved hostname.';
  if (clean.toLowerCase() === 'localhost') return null;
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const cidrRegex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/([0-9]|[1-2][0-9]|3[0-2])$/;
  const ipv6Loopback = clean === '::1';
  if (ipv4Regex.test(clean) || cidrRegex.test(clean) || ipv6Loopback) return null;
  return `Invalid IP format: '${clean}'. Enter a valid IPv4 address (e.g. 127.0.0.1 or 192.168.1.10) or CIDR range.`;
}

function getSafetyColorClasses(score) {
  if (score >= 80) {
    return {
      ring: 'text-emerald-600 bg-emerald-50 border-emerald-200',
      bar: 'bg-emerald-500',
      badge: 'bg-emerald-100 text-emerald-800 border-emerald-200'
    };
  }
  if (score >= 55) {
    return {
      ring: 'text-amber-600 bg-amber-50 border-amber-200',
      bar: 'bg-amber-500',
      badge: 'bg-amber-100 text-amber-800 border-amber-200'
    };
  }
  if (score >= 30) {
    return {
      ring: 'text-orange-600 bg-orange-50 border-orange-200',
      bar: 'bg-orange-500',
      badge: 'bg-orange-100 text-orange-800 border-orange-200'
    };
  }
  return {
    ring: 'text-rose-600 bg-rose-50 border-rose-200',
    bar: 'bg-rose-600',
    badge: 'bg-rose-100 text-rose-800 border-rose-200'
  };
}

function IpSafetyAnalysisPanel({ report, title = 'Dataset-Backed AI IP Analysis & Exposure Score' }) {
  if (!report) return null;
  const theme = getSafetyColorClasses(report.safety_score ?? 100);
  const dsInfo = report.dataset_ai_correlation || {};
  const obs = report.observed_telemetry || {};

  return (
    <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-5">
      {/* Top Score Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-100 pb-4">
        <div className="flex items-start space-x-3.5">
          <div className={`w-16 h-16 rounded-2xl border-2 flex flex-col items-center justify-center flex-shrink-0 ${theme.ring}`}>
            <span className="text-xl font-extrabold leading-none">{report.safety_score}</span>
            <span className="text-[10px] font-semibold uppercase mt-0.5">/ 100</span>
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-sm font-bold text-slate-900 flex items-center">
                <BrainCircuit className="w-4 h-4 mr-1.5 text-blue-600" />
                {title}: <span className="font-mono ml-1 text-blue-700">{report.ip}</span>
              </h4>
              <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${theme.badge}`}>
                {report.safety_grade}
              </span>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-100 text-slate-700">
                {report.network_scope}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Risk Exposure Index: <span className="font-bold text-slate-800">{report.risk_score}/100</span> &bull; Open Ports:{' '}
              <span className="font-bold text-slate-800">{report.open_ports_count}</span> &bull; Geo:{' '}
              {report.geo_intel?.country || 'Local'} ({report.geo_intel?.isp || 'Private'}) &bull; Analyzed in {report.analysis_latency_ms}ms
            </p>
            <div className="w-full max-w-md bg-slate-100 h-2 rounded-full mt-2 overflow-hidden">
              <div className={`h-full ${theme.bar} transition-all`} style={{ width: `${report.safety_score}%` }} />
            </div>
          </div>
        </div>

        <div className="grid grid-cols-3 gap-2 text-center text-xs bg-slate-50 border border-slate-200 rounded-xl p-2.5 flex-shrink-0">
          <div className="px-2">
            <div className="font-bold text-slate-900">{obs.total_flows || 0}</div>
            <div className="text-[10px] text-slate-500">Flows Seen</div>
          </div>
          <div className="px-2 border-l border-slate-200">
            <div className={`font-bold ${(obs.malicious_flows || 0) > 0 ? 'text-rose-600' : 'text-emerald-600'}`}>
              {obs.malicious_flows || 0}
            </div>
            <div className="text-[10px] text-slate-500">Malicious AI</div>
          </div>
          <div className="px-2 border-l border-slate-200">
            <div className={`font-bold ${(obs.active_alerts_count || 0) > 0 ? 'text-rose-600' : 'text-slate-900'}`}>
              {obs.active_alerts_count || 0}
            </div>
            <div className="text-[10px] text-slate-500">Open Alerts</div>
          </div>
        </div>
      </div>

      {/* What is Happening on this IP Address (Using Dataset AI) */}
      <div className="bg-slate-50 border border-slate-200/80 rounded-xl p-4 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h5 className="text-xs font-bold uppercase tracking-wide text-slate-700 flex items-center">
            <Cpu className="w-3.5 h-3.5 mr-1.5 text-indigo-600" />
            What Is Happening on This IP Address (AI + Dataset Analysis)
          </h5>
          <span className="text-[11px] font-mono text-slate-500">
            Dataset: {dsInfo.dataset_file} ({dsInfo.cicids_records_count?.toLocaleString()} baseline rows)
          </span>
        </div>
        <ul className="space-y-1.5 text-xs text-slate-700 list-disc pl-4">
          {(report.what_is_happening || []).map((line, i) => (
            <li key={i}>{line}</li>
          ))}
        </ul>

        {dsInfo.live_ml_assessment && (
          <div className="mt-2 p-2.5 rounded-lg bg-white border border-slate-200 text-xs flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-semibold text-slate-700">Live Random Forest Assessment on Latest Flow: </span>
              <span className={`font-bold ${dsInfo.live_ml_assessment.is_malicious ? 'text-rose-600' : 'text-emerald-700'}`}>
                {dsInfo.live_ml_assessment.prediction}
              </span>
              {dsInfo.live_ml_assessment.confidence != null && (
                <span className="text-slate-500 ml-1">
                  ({(dsInfo.live_ml_assessment.confidence * 100).toFixed(1)}% confidence)
                </span>
              )}
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              Inference: {dsInfo.live_ml_assessment.inference_latency_ms} ms
            </span>
          </div>
        )}
      </div>

      {/* Dual Exposure Cards: Open Door to Attack vs Risk of Getting Attacked */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-amber-50/70 border border-amber-200 space-y-1.5">
          <h5 className="text-xs font-bold text-amber-900 flex items-center">
            <Unlock className="w-4 h-4 mr-1.5 text-amber-600" />
            Open Door to Attack (Pivot / Lateral &amp; Outbound Risk)
          </h5>
          <p className="text-xs text-amber-900/90 leading-relaxed">
            {report.open_door_to_attack}
          </p>
        </div>

        <div className="p-4 rounded-xl bg-rose-50/70 border border-rose-200 space-y-1.5">
          <h5 className="text-xs font-bold text-rose-900 flex items-center">
            <ShieldAlert className="w-4 h-4 mr-1.5 text-rose-600" />
            Risk of Getting Attacked (Inbound Attack Surface)
          </h5>
          <p className="text-xs text-rose-900/90 leading-relaxed">
            {report.risk_of_getting_attacked}
          </p>
        </div>
      </div>

      {/* Score Deductions */}
      {report.score_deductions?.length > 0 && (
        <div className="space-y-2">
          <h5 className="text-xs font-bold text-slate-700">Safety Score Deduction Breakdown (Starts at 100)</h5>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {report.score_deductions.map((d, i) => (
              <div key={i} className="p-2.5 rounded-xl bg-slate-50 border border-slate-200 flex items-start justify-between gap-2 text-xs">
                <div>
                  <div className="font-semibold text-slate-900">{d.factor}</div>
                  <div className="text-slate-600 text-[11px]">{d.reason}</div>
                </div>
                <span className="px-2 py-0.5 rounded-md bg-rose-100 text-rose-700 font-mono font-bold text-[11px] shrink-0">
                  -{d.points_deducted}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Per Open Port Doorway & Attack Risk Matrix */}
      {report.port_risks?.length > 0 && (
        <div className="space-y-2">
          <h5 className="text-xs font-bold text-slate-700">Per-Port Attack Doorway &amp; Dataset Association</h5>
          <div className="overflow-x-auto border border-slate-200 rounded-xl">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                <tr>
                  <th className="py-2 px-3">Port / Service</th>
                  <th className="py-2 px-3">Risk</th>
                  <th className="py-2 px-3">Dataset Attack Pattern</th>
                  <th className="py-2 px-3">Open Door to Attack (Pivot)</th>
                  <th className="py-2 px-3">Risk of Getting Attacked (Inbound)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {report.port_risks.map((pr, idx) => (
                  <tr key={idx} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 font-mono font-bold text-slate-900 whitespace-nowrap">
                      {pr.port} <span className="font-sans font-normal text-slate-500">({pr.service})</span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        pr.risk_level === 'CRITICAL'
                          ? 'bg-rose-100 text-rose-800'
                          : pr.risk_level === 'HIGH'
                          ? 'bg-orange-100 text-orange-800'
                          : pr.risk_level === 'MEDIUM'
                          ? 'bg-amber-100 text-amber-800'
                          : 'bg-emerald-100 text-emerald-800'
                      }`}>
                        {pr.risk_level} (-{pr.score_penalty})
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-indigo-700 font-medium">
                      {(pr.dataset_attack_associations || []).join(', ')}
                    </td>
                    <td className="py-2.5 px-3 text-slate-600">{pr.open_door_to_attack}</td>
                    <td className="py-2.5 px-3 text-slate-600">{pr.risk_of_getting_attacked}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Dataset Class Comparisons Reference */}
      {dsInfo.dataset_class_comparisons?.length > 0 && (
        <details className="group">
          <summary className="text-xs font-semibold text-blue-600 hover:text-blue-700 cursor-pointer select-none">
            View CIC-IDS2017 Dataset Class Reference Baselines ({dsInfo.cicids_records_count?.toLocaleString()} records)
          </summary>
          <div className="mt-2 overflow-x-auto border border-slate-200 rounded-xl">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                <tr>
                  <th className="py-2 px-3">Dataset Class</th>
                  <th className="py-2 px-3">Samples</th>
                  <th className="py-2 px-3">Median Pkt/s</th>
                  <th className="py-2 px-3">Median Bytes/s</th>
                  <th className="py-2 px-3">Median SYN</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {dsInfo.dataset_class_comparisons.map((row, idx) => (
                  <tr key={idx}>
                    <td className="py-2 px-3 font-semibold text-slate-800">{row.dataset_class}</td>
                    <td className="py-2 px-3 font-mono text-slate-600">{row.sample_count}</td>
                    <td className="py-2 px-3 font-mono text-slate-600">{row.median_pkts_per_sec}</td>
                    <td className="py-2 px-3 font-mono text-slate-600">{row.median_bytes_per_sec}</td>
                    <td className="py-2 px-3 font-mono text-slate-600">{row.median_syn_flags}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}

export default function NetworkScanner({
  liveScanProgress = null,
  liveScanPorts = [],
  lastDatasetReload = null
}) {
  const [activeTab, setActiveTab] = useState('port-scan');
  const [portTargetIp, setPortTargetIp] = useState('127.0.0.1');
  const [portPreset, setPortPreset] = useState('common');
  const [customPortInput, setCustomPortInput] = useState('21,22,80,443,3306,8000,8080');
  const [confirmAuthorized, setConfirmAuthorized] = useState(false);

  const [isScanningPorts, setIsScanningPorts] = useState(false);
  const [scanProgressPct, setScanProgressPct] = useState(0);
  const [portScanResult, setPortScanResult] = useState(null);

  const [ipAnalysisReport, setIpAnalysisReport] = useState(null);
  const [isAnalyzingIp, setIsAnalyzingIp] = useState(false);
  const [portResolution, setPortResolution] = useState(null);
  const [isHardeningPorts, setIsHardeningPorts] = useState(false);
  const [selectedOsCmdTab, setSelectedOsCmdTab] = useState('windows');
  const [notifFeedback, setNotifFeedback] = useState(null);

  const [datasetStatus, setDatasetStatus] = useState(null);
  const [isReloadingDataset, setIsReloadingDataset] = useState(false);

  const [subnetTarget, setSubnetTarget] = useState('172.20.10.0/28');
  const [isDiscoveringHosts, setIsDiscoveringHosts] = useState(false);
  const [discoveryResult, setDiscoveryResult] = useState(null);

  const [scanHistory, setScanHistory] = useState([]);
  const [selectedHistoricalReport, setSelectedHistoricalReport] = useState(null);
  const [loadingReportDetail, setLoadingReportDetail] = useState(false);

  const [labTargets, setLabTargets] = useState([]);
  const [newTargetIp, setNewTargetIp] = useState('');
  const [newTargetLabel, setNewTargetLabel] = useState('');
  const [targetFormError, setTargetFormError] = useState(null);
  const [showAllStates, setShowAllStates] = useState(false);
  const [errorMsg, setErrorMsg] = useState(null);
  const [systemIpInfo, setSystemIpInfo] = useState(null);
  const [systemIpLoading, setSystemIpLoading] = useState(false);

  const loadData = async () => {
    try {
      const [hist, targets, dsStatus, sysIp] = await Promise.all([
        fetchScanHistory(30),
        fetchLabTargets().catch(() => []),
        fetchDatasetStatus().catch(() => null),
        fetchSystemIpInfo().catch(() => null),
      ]);
      setScanHistory(hist || []);
      setLabTargets(targets || []);
      if (dsStatus) setDatasetStatus(dsStatus);
      if (sysIp) {
        setSystemIpInfo(sysIp);
        if (sysIp.recommended_subnet) {
          setSubnetTarget((prev) => (prev === '172.20.10.0/28' ? sysIp.recommended_subnet : prev));
        }
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRefreshSystemIp = async () => {
    setSystemIpLoading(true);
    try {
      const info = await fetchSystemIpInfo();
      setSystemIpInfo(info);
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setSystemIpLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  useEffect(() => {
    if (liveScanProgress?.progress_percent !== undefined) {
      setScanProgressPct(liveScanProgress.progress_percent);
    }
  }, [liveScanProgress]);

  const handleRunPortScan = async (overrideAuthorize = null) => {
    const fmtErr = validateClientTargetFormat(portTargetIp);
    if (fmtErr) {
      setErrorMsg(fmtErr);
      return;
    }
    const useConfirm = overrideAuthorize === true ? true : confirmAuthorized;
    if (overrideAuthorize === true) {
      setConfirmAuthorized(true);
    }

    setIsScanningPorts(true);
    setScanProgressPct(5);
    setErrorMsg(null);
    setPortScanResult(null);

    try {
      const res = await runPortScan(portTargetIp.trim(), {
        portSpec: portPreset === 'custom' ? customPortInput.trim() : portPreset,
        maxThreads: 15,
        confirmAuthorized: useConfirm,
      });
      setPortScanResult(res);
      if (res?.ip_safety) {
        setIpAnalysisReport(res.ip_safety);
      }
      if (res?.os_commands || res?.resolution_report || res?.ip_verdict) {
        setPortResolution({
          target_ip: res.target,
          ip_verdict: res.ip_verdict,
          safety_score: res.ip_safety?.safety_score,
          open_ports_count: res.open_ports_count,
          os_commands: res.os_commands,
          resolution_report: res.resolution_report,
          ai_action_taken: res.resolution_report?.ai_action_taken,
          firewall_verified: res.resolution_report?.firewall_verified,
        });
      }
      setScanProgressPct(100);
      loadData();
    } catch (err) {
      setErrorMsg(err.message || 'Port scan rejected by authorization policy or failed.');
      setScanProgressPct(0);
    } finally {
      setIsScanningPorts(false);
    }
  };

  const handleApplyPortHardening = async () => {
    setIsHardeningPorts(true);
    setNotifFeedback(null);
    try {
      const target = portScanResult?.target || portTargetIp.trim();
      const openPortsList = portScanResult?.open_ports || null;
      const res = await hardenPortExposure({
        targetIp: target,
        openPorts: openPortsList,
        applyOsRules: true,
      });
      setPortResolution(res);
      setNotifFeedback({
        type: 'ok',
        text: `AI Port Hardening complete (${res.resolution_report?.report_id || 'Saved'}) — Verdict: ${res.ip_verdict}. Desktop alert sent.`
      });
    } catch (err) {
      setNotifFeedback({ type: 'err', text: `Hardening error: ${err.message}` });
    } finally {
      setIsHardeningPorts(false);
    }
  };

  const handleTestDesktopNotification = async () => {
    setNotifFeedback(null);
    try {
      const target = portScanResult?.target || portTargetIp.trim();
      const realOpenPorts = (portScanResult?.open_ports || []).map((p) => p.port);
      const openCnt = portScanResult?.open_ports_count ?? realOpenPorts.length;
      const score = ipAnalysisReport?.safety_score ?? 85;
      const res = await triggerTestDesktopNotification({
        target_ip: target,
        open_ports_count: openCnt,
        open_ports: realOpenPorts,
        safety_score: score,
        report_id: portResolution?.resolution_report?.report_id || null,
      });
      setNotifFeedback({
        type: 'ok',
        text: `Desktop notification fired: "${res.notification?.title}"`
      });
    } catch (err) {
      setNotifFeedback({ type: 'err', text: `Notification failed: ${err.message}` });
    }
  };

  const handleAnalyzeIpWithAi = async () => {
    const fmtErr = validateClientTargetFormat(portTargetIp);
    if (fmtErr) {
      setErrorMsg(fmtErr);
      return;
    }
    setIsAnalyzingIp(true);
    setErrorMsg(null);
    try {
      const rep = await fetchIpAnalysis(portTargetIp.trim());
      setIpAnalysisReport(rep);
    } catch (err) {
      setErrorMsg(err.message || 'Failed to analyze IP safety.');
    } finally {
      setIsAnalyzingIp(false);
    }
  };

  const handleManualDatasetReload = async () => {
    setIsReloadingDataset(true);
    try {
      await reloadDataset();
      await loadData();
    } catch (err) {
      setErrorMsg(err.message || 'Dataset reload failed.');
    } finally {
      setIsReloadingDataset(false);
    }
  };

  const handleRunHostDiscovery = async () => {
    const fmtErr = validateClientTargetFormat(subnetTarget);
    if (fmtErr) {
      setErrorMsg(fmtErr);
      return;
    }
    setIsDiscoveringHosts(true);
    setErrorMsg(null);
    setDiscoveryResult(null);

    try {
      const res = await runHostDiscovery(subnetTarget.trim(), 20);
      setDiscoveryResult(res);
      loadData();
    } catch (err) {
      setErrorMsg(err.message || 'Subnet discovery failed.');
    } finally {
      setIsDiscoveringHosts(false);
    }
  };

  const handleViewHistoricalReport = async (scanId) => {
    setLoadingReportDetail(true);
    try {
      const detail = await fetchScanDetail(scanId);
      setSelectedHistoricalReport(detail);
    } catch (e) {
      setErrorMsg(e.message || 'Failed to load scan details');
    } finally {
      setLoadingReportDetail(false);
    }
  };

  const handleAddLabTarget = async (e) => {
    e.preventDefault();
    setTargetFormError(null);
    if (!newTargetIp.trim() || !newTargetLabel.trim()) {
      setTargetFormError('Both target IP/CIDR and description label are required.');
      return;
    }
    try {
      await addLabTarget({
        target: newTargetIp.trim(),
        label: newTargetLabel.trim(),
        description: 'Added by Administrator via Lab Inventory'
      });
      setNewTargetIp('');
      setNewTargetLabel('');
      await loadData();
    } catch (err) {
      setTargetFormError(err.message);
    }
  };

  const handleDeleteLabTarget = async (id) => {
    try {
      await deleteLabTarget(id);
      await loadData();
    } catch (err) {
      setTargetFormError(err.message);
    }
  };

  const visiblePorts = portScanResult
    ? (showAllStates ? (portScanResult.all_results || []) : (portScanResult.open_ports || []))
    : [];

  const activeDatasetReload = portScanResult?.dataset_reload || lastDatasetReload || datasetStatus?.live_profile;
  const requiresAuthPrompt = errorMsg && errorMsg.toLowerCase().includes('external/public ip');

  return (
    <div className="space-y-5">
      {/* Header & Tabs */}
      <div className="bg-white border border-slate-200 p-4 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-3 shadow-xs">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 bg-blue-50 text-blue-600 border border-blue-200 rounded-xl">
            <Crosshair className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">
              Real-Time Port Scanner, IP Safety AI &amp; Dataset Analyzer
            </h2>
            <p className="text-xs text-slate-500">
              Live port streaming, custom IP/port sweeps, CIC-IDS2017 IP safety scoring, and post-scan dataset reload
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1 bg-slate-100 p-1 rounded-xl border border-slate-200">
          {[
            { id: 'port-scan', label: 'Port Scan & AI Safety' },
            { id: 'host-discovery', label: 'Host Sweep' },
            { id: 'history', label: `Scan Reports (${scanHistory.length})` },
            { id: 'lab-targets', label: `Approved Targets (${labTargets.length})` }
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => { setActiveTab(t.id); setErrorMsg(null); }}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
                activeTab === t.id
                  ? 'bg-white text-blue-700 shadow-2xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Clear Authorization / Validation Notice + Quick Confirm for Authorized Other IP */}
      {errorMsg && (
        <div className="bg-rose-50 border border-rose-200 p-4 rounded-xl text-xs text-rose-700 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start space-x-2.5">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600" />
            <div>
              <div className="font-bold">Target Authorization / Validation Notice</div>
              <div className="mt-0.5">{errorMsg}</div>
            </div>
          </div>
          <div className="flex items-center space-x-2 shrink-0">
            {requiresAuthPrompt && (
              <button
                type="button"
                onClick={() => handleRunPortScan(true)}
                className="px-3 py-1.5 bg-rose-600 hover:bg-rose-700 text-white rounded-lg text-xs font-semibold cursor-pointer"
              >
                Authorize &amp; Scan {portTargetIp}
              </button>
            )}
            <button onClick={() => setErrorMsg(null)} className="text-rose-400 hover:text-rose-700 cursor-pointer p-1">✕</button>
          </div>
        </div>
      )}

      {/* TAB 1: REAL-TIME PORT SCAN + DATASET AI IP EXPLAINER */}
      {activeTab === 'port-scan' && (
        <div className="space-y-4">
          {/* Auto-Detected Host System IP & Present Security Posture Card */}
          <div className="bg-white border border-slate-200 p-4 sm:p-5 rounded-2xl shadow-xs space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start space-x-3">
                <div className="p-2.5 rounded-xl bg-blue-50 border border-blue-200 text-blue-600 shrink-0">
                  <Wifi className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-bold text-slate-900">
                      Auto-Detected System IP Address &amp; Host Posture
                    </h3>
                    {systemIpInfo?.present_status?.verdict && (
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${
                        systemIpInfo.present_status.verdict === 'IN DANGER'
                          ? 'bg-rose-50 text-rose-700 border-rose-200'
                          : systemIpInfo.present_status.verdict === 'MODERATE RISK'
                          ? 'bg-amber-50 text-amber-800 border-amber-200'
                          : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      }`}>
                        Present Status: {systemIpInfo.present_status.verdict}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">
                    {systemIpInfo
                      ? `Host: ${systemIpInfo.hostname} • OS: ${systemIpInfo.os_platform} • ${systemIpInfo.present_status?.summary || ''}`
                      : 'Detecting local machine LAN IPv4/IPv6 adapters...'}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleRefreshSystemIp}
                  disabled={systemIpLoading}
                  className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold inline-flex items-center space-x-1.5 cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${systemIpLoading ? 'animate-spin' : ''}`} />
                  <span>Detect System IP</span>
                </button>
                {systemIpInfo?.primary_lan_ip && (
                  <button
                    type="button"
                    onClick={() => { setPortTargetIp(systemIpInfo.primary_lan_ip); }}
                    className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold inline-flex items-center space-x-1.5 cursor-pointer shadow-xs"
                  >
                    <Crosshair className="w-3.5 h-3.5" />
                    <span>Use System IP ({systemIpInfo.primary_lan_ip})</span>
                  </button>
                )}
              </div>
            </div>

            {systemIpInfo && (
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs pt-1">
                <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                  <span className="text-[11px] text-slate-400 block">Primary LAN IP (System)</span>
                  <span className="font-mono font-bold text-slate-900">{systemIpInfo.primary_lan_ip || 'Loopback Only'}</span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                  <span className="text-[11px] text-slate-400 block">Localhost Loopback</span>
                  <span className="font-mono font-bold text-slate-900">{systemIpInfo.loopback_ip}</span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                  <span className="text-[11px] text-slate-400 block">Local LAN Subnet</span>
                  <span className="font-mono font-bold text-slate-900">{systemIpInfo.recommended_subnet}</span>
                </div>
                <div className="p-2.5 rounded-xl bg-slate-50 border border-slate-200">
                  <span className="text-[11px] text-slate-400 block">Past System Attack Events</span>
                  <span className={`font-mono font-bold ${(systemIpInfo.present_status?.total_past_attacks_on_system || 0) > 0 ? 'text-rose-600' : 'text-emerald-600'}`}>
                    {systemIpInfo.present_status?.total_past_attacks_on_system ?? 0} logged
                  </span>
                </div>
              </div>
            )}
          </div>

          <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-bold text-slate-900 flex items-center">
                <Server className="w-4 h-4 mr-2 text-blue-600" />
                Target IP &amp; Custom Port Configuration
              </h3>
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                <ShieldCheck className="w-3.5 h-3.5 mr-1" />
                Real-Time Stream + Dataset Reload Enabled
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
              {/* Target IP Input */}
              <div className="md:col-span-5">
                <label className="text-[11px] font-semibold text-slate-500 block mb-1">
                  Target IP Address or Local Hostname
                </label>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    value={portTargetIp}
                    onChange={(e) => setPortTargetIp(e.target.value)}
                    placeholder="e.g. 127.0.0.1 or 192.168.1.50"
                    className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                    disabled={isScanningPorts}
                  />
                  <button
                    type="button"
                    onClick={() => setPortTargetIp('127.0.0.1')}
                    className="px-2.5 py-2 bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 rounded-xl font-semibold cursor-pointer"
                  >
                    Localhost
                  </button>
                </div>
              </div>

              {/* Approved Lab Dropdown */}
              <div className="md:col-span-3">
                <label className="text-[11px] font-semibold text-slate-500 block mb-1">
                  Saved Lab Hosts
                </label>
                <select
                  value=""
                  onChange={(e) => { if (e.target.value) setPortTargetIp(e.target.value); }}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="">Choose saved host...</option>
                  {labTargets.filter((t) => t.is_active && !t.target.includes('/')).map((t) => (
                    <option key={t.id} value={t.target}>
                      {t.label} ({t.target})
                    </option>
                  ))}
                </select>
              </div>

              {/* Port Scope Selector */}
              <div className="md:col-span-4">
                <label className="text-[11px] font-semibold text-slate-500 block mb-1">
                  Port Scan Preset
                </label>
                <select
                  value={portPreset}
                  onChange={(e) => setPortPreset(e.target.value)}
                  disabled={isScanningPorts}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  {Object.entries(PORT_PRESETS).map(([k, info]) => (
                    <option key={k} value={k}>{info.label}</option>
                  ))}
                </select>
              </div>
            </div>

            {/* Custom Ports Expression Input */}
            {portPreset === 'custom' && (
              <div>
                <label className="text-[11px] font-semibold text-slate-500 block mb-1">
                  Custom Ports or Ranges (comma-separated, max 512 ports per scan)
                </label>
                <input
                  type="text"
                  value={customPortInput}
                  onChange={(e) => setCustomPortInput(e.target.value)}
                  placeholder="21,22,80,443,3306,8000-8025"
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                  disabled={isScanningPorts}
                />
              </div>
            )}

            {/* Action Bar + Other IP Authorization Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-100">
              <label className="flex items-center space-x-2 text-xs text-slate-600 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={confirmAuthorized}
                  onChange={(e) => setConfirmAuthorized(e.target.checked)}
                  className="rounded accent-blue-600"
                />
                <Lock className="w-3.5 h-3.5 text-slate-500" />
                <span>I confirm authorization to scan non-local / other external IP addresses</span>
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleAnalyzeIpWithAi}
                  disabled={isAnalyzingIp || !portTargetIp.trim()}
                  className="px-3.5 py-2 bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 rounded-xl text-xs font-semibold flex items-center cursor-pointer disabled:opacity-50"
                >
                  <BrainCircuit className={`w-3.5 h-3.5 mr-1.5 ${isAnalyzingIp ? 'animate-spin' : ''}`} />
                  <span>{isAnalyzingIp ? 'Analyzing...' : 'Explain IP with Dataset AI'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleRunPortScan()}
                  disabled={isScanningPorts || !portTargetIp.trim()}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center cursor-pointer disabled:opacity-50 shadow-xs"
                >
                  {isScanningPorts ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                      <span>Scanning Real Time...</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 mr-1.5" />
                      <span>Run Real-Time Scan</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Live Real-Time Port Streaming Panel */}
            {isScanningPorts && (
              <div className="space-y-3 pt-2 border-t border-slate-100">
                <div className="space-y-1">
                  <div className="flex justify-between text-xs text-slate-700 font-semibold">
                    <span>
                      Streaming live port probes on <span className="font-mono">{portTargetIp}</span>
                      {liveScanProgress?.scanned_ports !== undefined && ` (${liveScanProgress.scanned_ports}/${liveScanProgress.total_ports} ports)`}
                    </span>
                    <span className="font-mono text-blue-600">{scanProgressPct}%</span>
                  </div>
                  <div className="w-full bg-slate-100 h-2.5 rounded-full overflow-hidden">
                    <div
                      className="bg-blue-600 h-full transition-all duration-200"
                      style={{ width: `${Math.max(8, scanProgressPct)}%` }}
                    />
                  </div>
                </div>

                {liveScanPorts.length > 0 && (
                  <div className="bg-slate-900 text-slate-100 rounded-xl p-3 font-mono text-[11px] max-h-40 overflow-y-auto space-y-1">
                    {liveScanPorts.map((lp, idx) => (
                      <div key={idx} className="flex items-center justify-between gap-2">
                        <span>
                          <span className={lp.state === 'OPEN' ? 'text-emerald-400 font-bold' : 'text-slate-400'}>
                            [{lp.state}]
                          </span>{' '}
                          TCP/{lp.port} &mdash; {lp.identified_service || lp.conventional_service}
                        </span>
                        <span className="text-slate-400">{lp.latency_ms} ms</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Post-Scan Dataset Reloaded Confirmation Strip */}
          {activeDatasetReload && (
            <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start space-x-3">
                <div className="p-2 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-600">
                  <Database className="w-4 h-4" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h4 className="text-xs font-bold text-slate-900">
                      Cybersecurity Dataset Synchronized &amp; Reloaded
                    </h4>
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
                      {activeDatasetReload.status || 'READY'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Loaded <span className="font-semibold text-slate-700">{(activeDatasetReload.total_combined_records || 0).toLocaleString()}</span> records (
                    {(activeDatasetReload.cicids_records_count || 0).toLocaleString()} CIC-IDS2017 baseline +{' '}
                    {activeDatasetReload.scan_telemetry_records_count || 0} scan telemetry rows)
                    {activeDatasetReload.reloaded_at && ` at ${new Date(activeDatasetReload.reloaded_at).toLocaleTimeString()}`}
                    {activeDatasetReload.reload_duration_ms !== undefined && ` (${activeDatasetReload.reload_duration_ms}ms)`}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleManualDatasetReload}
                disabled={isReloadingDataset}
                className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold inline-flex items-center cursor-pointer shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 mr-1.5 ${isReloadingDataset ? 'animate-spin' : ''}`} />
                <span>{isReloadingDataset ? 'Reloading...' : 'Reload Dataset'}</span>
              </button>
            </div>
          )}

          {/* Present / Past Attacks / Future Prediction 3-Card Summary for Port Scan */}
          {portScanResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-blue-700 flex items-center space-x-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Present Status (Ports &amp; IP)</span>
                  </div>
                  <div className="flex items-center space-x-2">
                    <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${
                      (portScanResult.present_status?.verdict || portScanResult.ip_verdict) === 'IN DANGER'
                        ? 'bg-rose-50 text-rose-700 border-rose-200'
                        : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    }`}>
                      {portScanResult.present_status?.verdict || portScanResult.ip_verdict || 'ANALYZED'}
                    </span>
                    <span className="text-xs font-bold text-slate-800">
                      Safety {portScanResult.present_status?.safety_score ?? portScanResult.ip_safety?.safety_score ?? 100}/100
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    {portScanResult.present_status?.summary || `${portScanResult.resolved_ip}: ${portScanResult.open_ports_count} OPEN port(s) found across ${portScanResult.total_scanned} scanned.`}
                  </p>
                </div>

                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-amber-700 flex items-center space-x-1.5">
                    <History className="w-3.5 h-3.5" />
                    <span>Past Attacks on Ports &amp; IP</span>
                  </div>
                  <div className="text-xs font-bold text-slate-900">
                    IP Attacks: <span className="text-rose-600">{portScanResult.past_attacks?.total_past_attacks_on_ip ?? 0}</span> &bull; On Scanned Ports: <span className="text-amber-700">{portScanResult.past_attacks?.total_past_attacks_on_ports ?? 0}</span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    {portScanResult.past_attacks?.category_breakdown?.length > 0
                      ? `Observed categories: ${portScanResult.past_attacks.category_breakdown.slice(0, 3).map((c) => `${c.category} (${c.count})`).join(', ')}.`
                      : '0 past intrusion incidents matched this IP or its scanned port numbers in CyberShield history.'}
                  </p>
                </div>

                <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs space-y-1.5">
                  <div className="text-[11px] font-bold uppercase tracking-wider text-rose-700 flex items-center space-x-1.5">
                    <TrendingUp className="w-3.5 h-3.5" />
                    <span>In Future: Can Ports Get Attacked?</span>
                  </div>
                  <div className="flex items-center space-x-2">
                    <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${
                      (portScanResult.future_forecast?.overall_future_risk_percent || 0) >= 75
                        ? 'bg-rose-50 text-rose-700 border-rose-200'
                        : (portScanResult.future_forecast?.overall_future_risk_percent || 0) >= 50
                        ? 'bg-orange-50 text-orange-700 border-orange-200'
                        : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    }`}>
                      {portScanResult.future_forecast?.future_risk_grade || 'LOW'} ({portScanResult.future_forecast?.overall_future_risk_percent ?? 0}%)
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">
                    {portScanResult.future_forecast?.future_answer_summary}
                  </p>
                </div>
              </div>

              {/* Future Vector Forecasts & Past Incidents Cards */}
              {portScanResult.future_forecast?.forecasts?.length > 0 && (
                <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2.5">
                    <h4 className="text-sm font-bold text-slate-900 flex items-center space-x-2">
                      <TrendingUp className="w-4 h-4 text-rose-600" />
                      <span>AI Future Attack Predictions &amp; Past Incidents ({portScanResult.resolved_ip})</span>
                    </h4>
                    <span className="text-[11px] text-slate-500">
                      Previous Scans: {portScanResult.past_attacks?.previous_scans_count ?? 1}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {portScanResult.future_forecast.forecasts.map((fc, i) => (
                      <div key={i} className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl space-y-2 text-xs">
                        <div className="flex items-start justify-between gap-2">
                          <div className="font-bold text-slate-900">{fc.attack_type}</div>
                          <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-white border border-slate-200 text-slate-800 shrink-0">
                            {fc.probability_percent}% ({fc.risk_level})
                          </span>
                        </div>
                        <div className="w-full h-1.5 bg-slate-200 rounded-full overflow-hidden">
                          <div
                            className={`h-full rounded-full ${fc.probability_percent >= 70 ? 'bg-rose-500' : fc.probability_percent >= 45 ? 'bg-amber-500' : 'bg-emerald-500'}`}
                            style={{ width: `${fc.probability_percent}%` }}
                          />
                        </div>
                        <div className="text-[11px] text-slate-600">{(fc.trigger_signals || []).join(' • ')}</div>
                        <div className="text-[11px] text-emerald-700 font-medium">Defense: {fc.preventive_action}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Dataset-AI IP Explanation & Safety Score Card */}
          {ipAnalysisReport && (
            <IpSafetyAnalysisPanel report={ipAnalysisReport} />
          )}

          {/* Condition B: AI Port Hardening & Cross-Platform (Windows / macOS / Linux) Resolution Card */}
          {portResolution && (
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-3">
                <div className="flex items-start space-x-3">
                  <div className={`p-2 rounded-xl border ${
                    portResolution.ip_verdict === 'IN DANGER'
                      ? 'bg-rose-50 border-rose-200 text-rose-600'
                      : 'bg-emerald-50 border-emerald-200 text-emerald-600'
                  }`}>
                    {portResolution.ip_verdict === 'IN DANGER' ? <ShieldAlert className="w-5 h-5" /> : <ShieldCheck className="w-5 h-5" />}
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="text-sm font-bold text-slate-900">
                        AI IP Auto-Resolution &amp; Cross-Platform Port Hardening
                      </h4>
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${
                        portResolution.ip_verdict === 'IN DANGER'
                          ? 'bg-rose-50 text-rose-700 border-rose-200'
                          : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      }`}>
                        IP Verdict: {portResolution.ip_verdict} ({portResolution.open_ports_count ?? 0} Open Ports)
                      </span>
                      {portResolution.resolution_report?.report_id && (
                        <span className="px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold bg-slate-100 text-slate-700 border border-slate-200">
                          {portResolution.resolution_report.report_id}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-600 mt-1">
                      {portResolution.ai_action_taken}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={handleTestDesktopNotification}
                    className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold inline-flex items-center space-x-1.5 cursor-pointer"
                  >
                    <BellRing className="w-3.5 h-3.5 text-blue-600" />
                    <span>Send Desktop Alert</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleApplyPortHardening}
                    disabled={isHardeningPorts}
                    className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold inline-flex items-center space-x-1.5 shadow-xs cursor-pointer"
                  >
                    <Lock className={`w-3.5 h-3.5 ${isHardeningPorts ? 'animate-pulse' : ''}`} />
                    <span>{isHardeningPorts ? 'Hardening Ports...' : 'Apply AI Port Hardening'}</span>
                  </button>
                </div>
              </div>

              {notifFeedback && (
                <div className={`px-3 py-2 rounded-xl text-xs font-medium border ${
                  notifFeedback.type === 'ok'
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                    : 'bg-rose-50 border-rose-200 text-rose-800'
                }`}>
                  {notifFeedback.text}
                </div>
              )}

              {/* Cross-Platform OS Command Tabs (Windows / macOS / Linux) */}
              {portResolution.os_commands && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500 flex items-center space-x-1.5">
                      <Terminal className="w-3.5 h-3.5 text-slate-600" />
                      <span>OS Firewall Hardening Playbook ({portResolution.os_commands.current_os || 'Host OS'})</span>
                    </span>
                    <div className="flex items-center space-x-1 bg-slate-100 p-1 rounded-xl">
                      {['windows', 'macos', 'linux'].map((osKey) => (
                        <button
                          key={osKey}
                          type="button"
                          onClick={() => setSelectedOsCmdTab(osKey)}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-bold uppercase transition-colors cursor-pointer ${
                            selectedOsCmdTab === osKey
                              ? 'bg-white text-blue-700 shadow-xs'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {osKey === 'macos' ? 'macOS' : osKey}
                        </button>
                      ))}
                    </div>
                  </div>
                  <div className="p-3 bg-slate-900 text-slate-100 rounded-xl font-mono text-[11px] overflow-x-auto space-y-1">
                    {Array.isArray(portResolution.os_commands[selectedOsCmdTab]) && portResolution.os_commands[selectedOsCmdTab].length > 0 ? (
                      portResolution.os_commands[selectedOsCmdTab].map((cmd, idx) => (
                        <div key={idx} className="break-all">$ {cmd}</div>
                      ))
                    ) : typeof portResolution.os_commands[selectedOsCmdTab] === 'string' && portResolution.os_commands[selectedOsCmdTab] ? (
                      <div className="break-all">$ {portResolution.os_commands[selectedOsCmdTab]}</div>
                    ) : (
                      <div className="text-emerald-300">
                        # No risky exposed ports detected requiring firewall closure on {selectedOsCmdTab === 'macos' ? 'macOS' : selectedOsCmdTab}.
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Scan Output Port Table */}
          {portScanResult && (
            <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                <div>
                  <div className="flex items-center space-x-2">
                    <h4 className="text-sm font-bold text-slate-900">
                      Scan #{portScanResult.scan_id}: {portScanResult.target} ({portScanResult.resolved_ip})
                    </h4>
                    <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                      {portScanResult.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 mt-1">
                    {portScanResult.open_ports_count} open, {portScanResult.closed_ports_count} closed, {portScanResult.filtered_count ?? portScanResult.filtered_ports_count} filtered &bull; Duration: {portScanResult.duration_seconds}s &bull; Basis: {portScanResult.authorization_basis}
                  </p>
                </div>

                <label className="flex items-center space-x-2 text-xs text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={showAllStates}
                    onChange={(e) => setShowAllStates(e.target.checked)}
                    className="rounded accent-blue-600"
                  />
                  <span>Show closed/filtered ports ({portScanResult.total_scanned} total)</span>
                </label>
              </div>

              {visiblePorts.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2.5 px-3">Port</th>
                        <th className="py-2.5 px-3">Port Convention</th>
                        <th className="py-2.5 px-3">Identified Service / Banner</th>
                        <th className="py-2.5 px-3">Present Status</th>
                        <th className="py-2.5 px-3">Past Attacks on Port</th>
                        <th className="py-2.5 px-3">Future Attack Risk</th>
                        <th className="py-2.5 px-3">Observed At</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {visiblePorts.map((p, idx) => {
                        const pHist = portScanResult.past_attacks?.per_port_past_attacks?.[String(p.port)];
                        const pFut = portScanResult.future_forecast?.per_port_future_risk?.[String(p.port)];
                        return (
                          <tr key={idx} className="hover:bg-slate-50">
                            <td className="py-2.5 px-3 font-mono font-bold text-slate-900">{p.port}/{p.protocol || 'TCP'}</td>
                            <td className="py-2.5 px-3 text-slate-700">{p.conventional_service || p.service}</td>
                            <td className="py-2.5 px-3">
                              {p.identified_service ? (
                                <div>
                                  <div className="font-mono font-semibold text-emerald-700">{p.identified_service}</div>
                                  <div className="text-[10px] text-emerald-600">Confirmed Response Banner</div>
                                </div>
                              ) : (
                                <span className="text-slate-400 italic">{p.banner || 'Port Convention Only (no banner)'}</span>
                              )}
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                                  p.state === 'OPEN'
                                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                    : p.state === 'CLOSED'
                                    ? 'bg-slate-100 text-slate-600'
                                    : 'bg-amber-50 text-amber-700'
                                }`}
                              >
                                {p.state}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-xs">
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
                            <td className="py-2.5 px-3">
                              {pFut ? (
                                <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                                  pFut.risk_level === 'CRITICAL'
                                    ? 'bg-rose-50 text-rose-700 border-rose-200'
                                    : pFut.risk_level === 'HIGH'
                                    ? 'bg-orange-50 text-orange-700 border-orange-200'
                                    : pFut.risk_level === 'MEDIUM'
                                    ? 'bg-amber-50 text-amber-700 border-amber-200'
                                    : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                                }`}>
                                  {pFut.probability_percent}% ({pFut.risk_level})
                                </span>
                              ) : (
                                <span className="text-[11px] text-slate-400">Closed — Low Risk</span>
                              )}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                              {p.observed_at ? new Date(p.observed_at).toLocaleTimeString() : '--'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-6 text-center text-xs text-slate-500">
                  <CheckCircle2 className="w-6 h-6 mx-auto mb-1 text-slate-400" />
                  No open ports found on {portScanResult.target}. Check &quot;Show closed/filtered ports&quot; to inspect all {portScanResult.total_scanned} probed ports.
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: HOST DISCOVERY */}
      {activeTab === 'host-discovery' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center">
              <Activity className="w-4 h-4 mr-2 text-blue-600" />
              Authorized Subnet Host Sweep
            </h3>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3">
              <input
                type="text"
                value={subnetTarget}
                onChange={(e) => setSubnetTarget(e.target.value)}
                placeholder="e.g. 127.0.0.1/32 or 172.20.10.0/28"
                className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                disabled={isDiscoveringHosts}
              />

              <div className="flex items-center space-x-2">
                <button
                  onClick={() => setSubnetTarget('127.0.0.1/32')}
                  className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 rounded-lg font-medium cursor-pointer"
                >
                  Loopback /32
                </button>
                <button
                  onClick={handleRunHostDiscovery}
                  disabled={isDiscoveringHosts || !subnetTarget.trim()}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center cursor-pointer"
                >
                  {isDiscoveringHosts ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                      Sweeping...
                    </>
                  ) : (
                    <>
                      <Search className="w-3.5 h-3.5 mr-1.5" />
                      Sweep Subnet
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>

          {discoveryResult && (
            <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-bold text-slate-900">
                  Active Hosts ({discoveryResult.hosts_found} / {discoveryResult.probed_count} probed in {discoveryResult.duration_seconds}s)
                </h4>
              </div>

              {discoveryResult.hosts?.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2 px-3">IP Address</th>
                        <th className="py-2 px-3">Status</th>
                        <th className="py-2 px-3">Hostname</th>
                        <th className="py-2 px-3">Confirmed By</th>
                        <th className="py-2 px-3">Latency</th>
                        <th className="py-2 px-3 text-right">Scan Host</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {discoveryResult.hosts.map((h, idx) => (
                        <tr key={idx}>
                          <td className="py-2 px-3 font-mono font-bold text-slate-900">{h.ip}</td>
                          <td className="py-2 px-3">
                            <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700">
                              Online
                            </span>
                          </td>
                          <td className="py-2 px-3 text-slate-700">{h.hostname || 'Unknown'}</td>
                          <td className="py-2 px-3 text-slate-600">{h.confirmed_by}</td>
                          <td className="py-2 px-3 text-slate-500">{h.latency_ms} ms</td>
                          <td className="py-2 px-3 text-right">
                            <button
                              onClick={() => { setPortTargetIp(h.ip); setActiveTab('port-scan'); }}
                              className="text-blue-600 hover:underline font-semibold cursor-pointer"
                            >
                              Scan Ports &amp; Score
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-slate-500 py-4 text-center">No active hosts responded in range.</p>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: DETAILED SCAN REPORTS HISTORY */}
      {activeTab === 'history' && (
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h4 className="text-sm font-bold text-slate-900">Detailed Scan Reports History</h4>
              <p className="text-xs text-slate-500">Click any scan report to inspect discovered ports, banners, IP safety score, and dataset reload telemetry</p>
            </div>
            <button onClick={loadData} className="text-xs text-blue-600 font-semibold flex items-center cursor-pointer">
              <RefreshCw className="w-3.5 h-3.5 mr-1" />
              Refresh
            </button>
          </div>

          {scanHistory.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                  <tr>
                    <th className="py-2.5 px-3">Timestamp</th>
                    <th className="py-2.5 px-3">Target</th>
                    <th className="py-2.5 px-3">Scan Type</th>
                    <th className="py-2.5 px-3">Open Ports Summary</th>
                    <th className="py-2.5 px-3">Safety Score</th>
                    <th className="py-2.5 px-3">Duration</th>
                    <th className="py-2.5 px-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {scanHistory.map((s) => {
                    const openSample = s.summary?.open || [];
                    const savedSafety = s.summary?.ip_safety;
                    return (
                      <tr key={s.id} className="hover:bg-slate-50">
                        <td className="py-2.5 px-3 text-slate-500 whitespace-nowrap">
                          {new Date(s.timestamp).toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 font-mono font-semibold text-slate-900">{s.target}</td>
                        <td className="py-2.5 px-3 text-blue-600 font-medium">{s.scan_type}</td>
                        <td className="py-2.5 px-3">
                          {openSample.length > 0 ? (
                            <div className="flex flex-wrap gap-1">
                              {openSample.slice(0, 4).map((op, i) => (
                                <span
                                  key={i}
                                  className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-mono text-[10px] font-semibold"
                                >
                                  {op.port}/{op.protocol || 'TCP'} ({op.conventional_service?.split(' ')[0] || op.service?.split(' ')[0] || 'Open'})
                                </span>
                              ))}
                              {openSample.length > 4 && (
                                <span className="text-[10px] text-slate-500">+{openSample.length - 4} more</span>
                              )}
                            </div>
                          ) : (
                            <span className="text-slate-500">
                              {s.scan_type === 'HOST_DISCOVERY' ? `${s.hosts_found} hosts` : `${s.open_ports_count} open ports`}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono font-bold">
                          {savedSafety ? (
                            <span className={savedSafety.safety_score >= 80 ? 'text-emerald-600' : savedSafety.safety_score >= 55 ? 'text-amber-600' : 'text-rose-600'}>
                              {savedSafety.safety_score}/100
                            </span>
                          ) : (
                            <span className="text-slate-400">--</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 font-mono">
                          {s.duration_seconds ? `${s.duration_seconds}s` : '--'}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            onClick={() => handleViewHistoricalReport(s.id)}
                            className="inline-flex items-center space-x-1 px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 rounded-lg text-xs font-semibold cursor-pointer"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>View Report</span>
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-slate-500 text-center py-6">No scans recorded yet.</p>
          )}
        </div>
      )}

      {/* TAB 4: ADMINISTRATOR-MANAGED APPROVED LAB TARGETS INVENTORY */}
      {activeTab === 'lab-targets' && (
        <div className="space-y-4">
          <form onSubmit={handleAddLabTarget} className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
            <h4 className="text-sm font-bold text-slate-900">Register Approved Laboratory Target</h4>
            <p className="text-xs text-slate-500">
              Save RFC1918 private networks, loopback hosts, or local lab ranges for instant 1-click scanning without re-confirming authorization.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input
                type="text"
                value={newTargetIp}
                onChange={(e) => setNewTargetIp(e.target.value)}
                placeholder="IP or CIDR (e.g. 192.168.10.25)"
                className="bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900"
              />
              <input
                type="text"
                value={newTargetLabel}
                onChange={(e) => setNewTargetLabel(e.target.value)}
                placeholder="Label (e.g. Kali Virtual Machine)"
                className="bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs text-slate-900"
              />
              <button
                type="submit"
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5 mr-1.5" />
                Add Approved Target
              </button>
            </div>
            {targetFormError && (
              <div className="p-2.5 bg-rose-50 border border-rose-200 text-rose-700 text-xs rounded-xl">
                {targetFormError}
              </div>
            )}
          </form>

          <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs">
            <h4 className="text-sm font-bold text-slate-900 mb-3">Approved Laboratory Inventory</h4>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                  <tr>
                    <th className="py-2.5 px-3">Target</th>
                    <th className="py-2.5 px-3">Label</th>
                    <th className="py-2.5 px-3">Added By</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {labTargets.map((t) => (
                    <tr key={t.id}>
                      <td className="py-2.5 px-3 font-mono font-bold text-slate-900">{t.target}</td>
                      <td className="py-2.5 px-3 text-slate-700">{t.label}</td>
                      <td className="py-2.5 px-3 text-slate-500">{t.added_by}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${t.is_active ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>
                          {t.is_active ? 'Approved' : 'Disabled'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right space-x-2">
                        {!t.target.includes('/') && (
                          <button
                            onClick={() => { setPortTargetIp(t.target); setActiveTab('port-scan'); }}
                            className="text-blue-600 hover:underline font-semibold cursor-pointer"
                          >
                            Scan Now
                          </button>
                        )}
                        {!['127.0.0.1', 'localhost'].includes(t.target) && (
                          <button
                            onClick={() => handleDeleteLabTarget(t.id)}
                            className="text-rose-600 hover:text-rose-800 inline-flex items-center cursor-pointer"
                            title="Remove target"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* DETAILED HISTORICAL SCAN REPORT MODAL (INCLUDES AI SAFETY SCORE) */}
      {(selectedHistoricalReport || loadingReportDetail) && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-4xl w-full max-h-[88vh] flex flex-col shadow-2xl overflow-hidden">
            <div className="p-4 border-b border-slate-100 bg-slate-50 flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  {loadingReportDetail ? 'Loading Scan Report...' : `Detailed Scan Report #${selectedHistoricalReport.id}`}
                </h3>
                {selectedHistoricalReport && (
                  <p className="text-xs text-slate-500">
                    Target: {selectedHistoricalReport.target} &bull; {selectedHistoricalReport.authorization_basis}
                  </p>
                )}
              </div>
              <button
                onClick={() => setSelectedHistoricalReport(null)}
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {selectedHistoricalReport && (
              <div className="p-5 overflow-y-auto space-y-5 text-xs">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                    <span className="text-slate-500 block">Open Ports</span>
                    <span className="text-lg font-bold text-emerald-600">{selectedHistoricalReport.open_ports_count}</span>
                  </div>
                  <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                    <span className="text-slate-500 block">Closed / Filtered</span>
                    <span className="text-lg font-bold text-slate-800">
                      {selectedHistoricalReport.closed_count} / {selectedHistoricalReport.filtered_count}
                    </span>
                  </div>
                  <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                    <span className="text-slate-500 block">Duration</span>
                    <span className="text-lg font-bold text-blue-600">{selectedHistoricalReport.duration_seconds}s</span>
                  </div>
                  <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                    <span className="text-slate-500 block">Observed Timestamp</span>
                    <span className="font-semibold text-slate-800">{new Date(selectedHistoricalReport.timestamp).toLocaleString()}</span>
                  </div>
                </div>

                {selectedHistoricalReport.ip_safety && (
                  <IpSafetyAnalysisPanel
                    report={selectedHistoricalReport.ip_safety}
                    title="Historical Scan IP Safety Score & Dataset Analysis"
                  />
                )}

                {selectedHistoricalReport.all_results?.length > 0 ? (
                  <table className="w-full text-left text-xs border border-slate-200 rounded-xl overflow-hidden">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2 px-3">Port</th>
                        <th className="py-2 px-3">Protocol</th>
                        <th className="py-2 px-3">Convention</th>
                        <th className="py-2 px-3">Identified Banner</th>
                        <th className="py-2 px-3">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {selectedHistoricalReport.all_results.map((r, i) => (
                        <tr key={i}>
                          <td className="py-2 px-3 font-mono font-bold text-slate-900">{r.port}</td>
                          <td className="py-2 px-3">{r.protocol || 'TCP'}</td>
                          <td className="py-2 px-3">{r.conventional_service || r.service}</td>
                          <td className="py-2 px-3 font-mono text-slate-600">{r.identified_service || r.banner}</td>
                          <td className="py-2 px-3 font-semibold">{r.state}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : selectedHistoricalReport.open_ports?.length > 0 ? (
                  <table className="w-full text-left text-xs border border-slate-200">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2 px-3">Port</th>
                        <th className="py-2 px-3">Service</th>
                        <th className="py-2 px-3">Banner</th>
                        <th className="py-2 px-3">State</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {selectedHistoricalReport.open_ports.map((r, i) => (
                        <tr key={i}>
                          <td className="py-2 px-3 font-mono font-bold">{r.port}/TCP</td>
                          <td className="py-2 px-3">{r.service}</td>
                          <td className="py-2 px-3 font-mono text-slate-600">{r.banner}</td>
                          <td className="py-2 px-3 font-semibold text-emerald-600">{r.state}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <p className="text-slate-500 italic text-center py-4">Legacy scan record stored summary count only ({selectedHistoricalReport.open_ports_count} open ports).</p>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
