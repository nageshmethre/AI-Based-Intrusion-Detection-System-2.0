import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  CheckCircle2,
  Cpu,
  FileCode,
  Flame,
  BrainCircuit,
  Zap,
  ShieldCheck,
  RefreshCw,
  ChevronDown,
  Download,
  Search,
  AlertTriangle,
  FlagOff
} from 'lucide-react';
import {
  fetchThreatAlerts,
  updateAlertStatus,
  blockAttackerIp,
  triggerAiAutoResolveAll,
  resolveSingleThreatWithAi,
  fetchDefenseStatus,
  getAlertsCsvUrl
} from '../services/api';
import AiExplainerModal from '../components/AiExplainerModal';

const STATUS_BADGE = {
  DETECTED: { label: 'Detected', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  UNDER_INVESTIGATION: { label: 'Under Investigation', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  MITIGATION_RECOMMENDED: { label: 'Mitigation Recommended', cls: 'bg-orange-50 text-orange-700 border-orange-200' },
  MITIGATION_ATTEMPTED: { label: 'Mitigation Attempted', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' },
  MITIGATION_VERIFIED: { label: 'Mitigation Verified', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  RESOLVED: { label: 'Resolved', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  FALSE_POSITIVE: { label: 'False Positive', cls: 'bg-slate-100 text-slate-600 border-slate-300' },
  OPEN: { label: 'Detected (Open)', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
  INVESTIGATING: { label: 'Under Investigation', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
  RESOLVED_BY_AI: { label: 'Resolved by AI', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
  AI_CONTAINED: { label: 'AI Contained', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' },
};

const SOURCE_BADGE = {
  LIVE_NETWORK: { label: 'Live Network', cls: 'bg-sky-50 text-sky-700 border-sky-200' },
  WEB_APPLICATION: { label: 'Web App HTTP', cls: 'bg-violet-50 text-violet-700 border-violet-200' },
  SIMULATED_LAB: { label: 'Simulated Lab', cls: 'bg-fuchsia-50 text-fuchsia-700 border-fuchsia-200' },
};

const MITIGATION_LABEL = {
  MITIGATION_VERIFIED: 'Verified Host Rule',
  AI_CONTAINED: 'AI Contained (HTTP Quarantine + OS Rule)',
  MITIGATION_ATTEMPTED: 'App Quarantine Active',
  MITIGATION_RECOMMENDED: 'Recommended Only',
  SIMULATED_MITIGATION: 'Simulated Mitigation',
  DETECTED_ONLY: 'Detection Only',
};

export default function ThreatDetection({ liveAlerts = [] }) {
  const [alerts, setAlerts] = useState([]);
  const [defenseStats, setDefenseStats] = useState(null);
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');
  const [filterSource, setFilterSource] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [explainingAlert, setExplainingAlert] = useState(null);
  const [blockingIp, setBlockingIp] = useState(null);
  const [resolvingAlertId, setResolvingAlertId] = useState(null);
  const [autoResolving, setAutoResolving] = useState(false);
  const [actionFeedback, setActionFeedback] = useState(null);

  const loadAlerts = async () => {
    try {
      const res = await fetchThreatAlerts(150, 0);
      if (res?.items) setAlerts(res.items);
      const defRes = await fetchDefenseStatus().catch(() => null);
      if (defRes) setDefenseStats(defRes);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, []);

  useEffect(() => {
    if (!liveAlerts.length) return;
    setAlerts((prev) => {
      const updated = [...prev];
      for (const incoming of [...liveAlerts].reverse()) {
        const idx = updated.findIndex((a) => a.id === incoming.id);
        if (idx >= 0) {
          updated[idx] = { ...updated[idx], ...incoming };
        } else {
          updated.unshift(incoming);
        }
      }
      return updated.slice(0, 200);
    });
  }, [liveAlerts]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      const res = await updateAlertStatus(alertId, newStatus);
      const updatedStatus = res?.new_status || newStatus;
      setAlerts((prev) =>
        prev.map((a) =>
          a.id === alertId
            ? {
                ...a,
                status: updatedStatus,
                ...(res?.mitigation_status ? { mitigation_status: res.mitigation_status } : {})
              }
            : a
        )
      );
      setActionFeedback({ type: 'ok', text: `Alert #${alertId} marked as ${updatedStatus}.` });
    } catch (e) {
      console.error(e);
      setActionFeedback({ type: 'err', text: `Failed to update alert status: ${e.message}` });
    }
  };

  const handleRunAiAutoResolve = async () => {
    setAutoResolving(true);
    setActionFeedback(null);
    try {
      const res = await triggerAiAutoResolveAll();
      await loadAlerts();
      const verified = res.verified_count ?? res.verified_blocks ?? 0;
      const contained = res.attempted_count ?? 0;
      const advisory = res.recommended_count ?? res.recommended_only ?? 0;
      const repId = res.resolution_report?.report_id ? ` (Report ${res.resolution_report.report_id})` : '';
      setActionFeedback({
        type: 'ok',
        text: `AI Auto-Solve complete${repId}: ${verified} host-firewall verified, ${contained} HTTP-quarantined attackers, ${advisory} advisory-resolved.`
      });
    } catch (e) {
      console.error(e);
      setActionFeedback({ type: 'err', text: `AI Auto-Solve error: ${e.message}` });
    } finally {
      setAutoResolving(false);
    }
  };

  const handleResolveAlertWithAi = async (alertId) => {
    setResolvingAlertId(alertId);
    setActionFeedback(null);
    try {
      const res = await resolveSingleThreatWithAi(alertId);
      await loadAlerts();
      const repId = res?.resolution_report?.report_id ? ` | Saved ${res.resolution_report.report_id}` : '';
      setActionFeedback({
        type: 'ok',
        text: `AI solved Alert #${alertId} (${res.status} / ${res.mitigation_status})${repId} and dispatched desktop alert.`
      });
    } catch (e) {
      setActionFeedback({ type: 'err', text: `AI solve failed: ${e.message}` });
    } finally {
      setResolvingAlertId(null);
    }
  };

  const handleBlockIp = async (ip, reason, alertId) => {
    if (!ip) return;
    setBlockingIp(ip);
    setActionFeedback(null);
    try {
      const res = await blockAttackerIp({
        ip,
        duration_seconds: 300,
        reason: reason || 'SOC Analyst Manual Block'
      });
      await loadAlerts();
      const statusText = res.mitigation_status || (res.verified ? 'MITIGATION_VERIFIED' : 'MITIGATION_RECOMMENDED');
      setActionFeedback({
        type: res.blocked ? 'ok' : 'warn',
        text: `${statusText}: ${res.message || `Processed IP ${ip}`} (Alert #${alertId})`
      });
    } catch (e) {
      setActionFeedback({ type: 'err', text: `Block request failed: ${e.message}` });
    } finally {
      setBlockingIp(null);
    }
  };

  const filteredAlerts = alerts.filter((a) => {
    if (filterSeverity !== 'ALL' && a.severity !== filterSeverity) return false;
    if (filterStatus !== 'ALL' && a.status !== filterStatus) return false;
    if (filterType !== 'ALL' && a.detection_type !== filterType) return false;
    if (filterSource !== 'ALL' && (a.event_source || 'LIVE_NETWORK') !== filterSource) return false;
    return true;
  });

  const verifiedCount = alerts.filter(
    (a) =>
      a.mitigation_status === 'MITIGATION_VERIFIED' ||
      a.status === 'MITIGATION_VERIFIED' ||
      a.status === 'RESOLVED' ||
      a.status === 'RESOLVED_BY_AI'
  ).length;
  const activeCount = alerts.filter(
    (a) => !['RESOLVED', 'RESOLVED_BY_AI', 'FALSE_POSITIVE', 'MITIGATION_VERIFIED'].includes(a.status)
  ).length;
  const fpCount = alerts.filter((a) => a.status === 'FALSE_POSITIVE').length;

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* Detection & Mitigation Governance Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center space-x-3.5">
          <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600 flex-shrink-0">
            <Zap className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-slate-900">
                Threat Triage & Verified Defense
              </h3>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-100 text-slate-700 border border-slate-200">
                {defenseStats?.auto_block_enabled ? 'Firewall Enforcement On' : 'Advisory / Audit Mode'}
              </span>
            </div>
            <p className="text-sm text-slate-500 mt-0.5">
              Detection and mitigation are tracked separately. Localhost, gateways, and simulated lab events are never reported as real blocked hosts unless verified via OS firewall rules.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center space-x-3 text-xs bg-slate-50 border border-slate-200 px-3.5 py-2 rounded-xl text-slate-600">
            <div>
              Active: <span className={`font-bold ${activeCount > 0 ? 'text-rose-600' : 'text-slate-900'}`}>{activeCount}</span>
            </div>
            <div className="border-l border-slate-200 pl-3">
              Resolved/Verified: <span className="font-bold text-emerald-600">{verifiedCount}</span>
            </div>
            <div className="border-l border-slate-200 pl-3">
              False Positives: <span className="font-bold text-slate-700">{fpCount}</span>
            </div>
          </div>

          <a
            href={getAlertsCsvUrl()}
            download
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-white hover:bg-slate-50 border border-slate-200 text-slate-700 rounded-xl text-xs font-semibold transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </a>

          <button
            onClick={handleRunAiAutoResolve}
            disabled={autoResolving}
            className="inline-flex items-center space-x-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${autoResolving ? 'animate-spin' : ''}`} />
            <span>{autoResolving ? 'Solving...' : 'Auto-Solve All Open'}</span>
          </button>
        </div>
      </div>

      {actionFeedback && (
        <div className={`px-4 py-3 rounded-xl text-xs font-medium border flex items-center justify-between ${
          actionFeedback.type === 'ok'
            ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
            : actionFeedback.type === 'warn'
            ? 'bg-amber-50 border-amber-200 text-amber-800'
            : 'bg-rose-50 border-rose-200 text-rose-800'
        }`}>
          <span>{actionFeedback.text}</span>
          <button onClick={() => setActionFeedback(null)} className="text-current opacity-70 hover:opacity-100 ml-3 cursor-pointer">✕</button>
        </div>
      )}

      {/* Filters Card */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center space-x-2">
          <ShieldAlert className="w-5 h-5 text-rose-500" />
          <h3 className="text-sm font-bold text-slate-900">
            Security Alerts ({filteredAlerts.length})
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={filterSource}
            onChange={(e) => setFilterSource(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Event Sources</option>
            <option value="LIVE_NETWORK">Live Network</option>
            <option value="WEB_APPLICATION">Web Application</option>
            <option value="SIMULATED_LAB">Simulated Lab</option>
          </select>

          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Incident Statuses</option>
            <option value="DETECTED">Detected</option>
            <option value="UNDER_INVESTIGATION">Under Investigation</option>
            <option value="MITIGATION_RECOMMENDED">Mitigation Recommended</option>
            <option value="MITIGATION_ATTEMPTED">Mitigation Attempted</option>
            <option value="MITIGATION_VERIFIED">Mitigation Verified</option>
            <option value="RESOLVED_BY_AI">Resolved by AI</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Engines</option>
            <option value="MACHINE_LEARNING">AI / ML Model</option>
            <option value="ANOMALY_DETECTION">Anomaly AI</option>
            <option value="RULE_BASED">Security Rule</option>
            <option value="HYBRID">Hybrid Engine</option>
          </select>
        </div>
      </div>

      {/* Alerts List */}
      <div className="space-y-3">
        {filteredAlerts.length > 0 ? (
          filteredAlerts.map((alert) => {
            const st = STATUS_BADGE[alert.status] || { label: alert.status, cls: 'bg-slate-100 text-slate-700 border-slate-200' };
            const srcBadge = SOURCE_BADGE[alert.event_source] || SOURCE_BADGE.LIVE_NETWORK;
            const isTerminal = ['RESOLVED', 'RESOLVED_BY_AI', 'FALSE_POSITIVE', 'MITIGATION_VERIFIED'].includes(alert.status);
            const hasNumericConf = alert.confidence !== null && alert.confidence !== undefined;
            const engineLabel =
              alert.detection_type === 'MACHINE_LEARNING'
                ? 'AI / ML Model'
                : alert.detection_type === 'ANOMALY_DETECTION'
                ? 'Anomaly AI'
                : alert.detection_type === 'HYBRID'
                ? 'Hybrid IDS'
                : 'Security Rule';

            return (
              <div
                key={alert.id}
                className="bg-white border border-slate-200 rounded-2xl p-4 sm:p-5 shadow-xs hover:border-slate-300 transition-colors"
              >
                <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                  {/* Alert Info */}
                  <div className="space-y-2 flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                          alert.severity === 'CRITICAL'
                            ? 'bg-rose-50 text-rose-700 border-rose-200'
                            : alert.severity === 'HIGH'
                            ? 'bg-orange-50 text-orange-700 border-orange-200'
                            : alert.severity === 'MEDIUM'
                            ? 'bg-amber-50 text-amber-700 border-amber-200'
                            : 'bg-slate-100 text-slate-700 border-slate-200'
                        }`}
                      >
                        {alert.severity}
                      </span>

                      <span className={`px-2.5 py-0.5 rounded-full text-xs font-medium border ${srcBadge.cls}`}>
                        {srcBadge.label}
                      </span>

                      <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-100 text-slate-700 inline-flex items-center">
                        {alert.detection_type === 'MACHINE_LEARNING' || alert.detection_type === 'ANOMALY_DETECTION' ? (
                          <Cpu className="w-3 h-3 mr-1 text-blue-600" />
                        ) : (
                          <FileCode className="w-3 h-3 mr-1 text-indigo-600" />
                        )}
                        {engineLabel}
                      </span>

                      <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${st.cls}`}>
                        {st.label}
                      </span>

                      {alert.mitigation_status && (
                        <span className="px-2 py-0.5 rounded-md text-[11px] font-medium bg-slate-50 text-slate-600 border border-slate-200">
                          {MITIGATION_LABEL[alert.mitigation_status] || alert.mitigation_status}
                        </span>
                      )}

                      <span className="text-xs text-slate-400">
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleString() : ''}
                      </span>
                    </div>

                    <h4 className="text-base font-bold text-slate-900">
                      {alert.title}
                    </h4>

                    <p className="text-sm text-slate-600 leading-relaxed">
                      {alert.description}
                    </p>

                    {alert.mitigation_evidence && (
                      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3 py-1.5">
                        <span className="font-semibold text-slate-700">Mitigation Evidence: </span>
                        {alert.mitigation_evidence}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 pt-1">
                      <div>
                        Source IP: <span className="font-mono font-semibold text-slate-900">{alert.src_ip}</span>
                      </div>
                      <div>
                        Target: <span className="font-mono font-semibold text-slate-900">{alert.dst_ip}:{alert.dst_port || 0}</span>
                      </div>
                      <div>
                        Category: <span className="font-semibold text-slate-800">{alert.threat_category}</span>
                      </div>
                      <div>
                        Confidence:{' '}
                        <span className={`font-semibold ${hasNumericConf ? 'text-emerald-600' : 'text-amber-600'}`}>
                          {hasNumericConf ? `${(alert.confidence * 100).toFixed(1)}%` : 'Deterministic / Flagged'}
                        </span>
                      </div>
                      {alert.detection_latency_ms !== null && alert.detection_latency_ms !== undefined && (
                        <div>
                          Latency: <span className="font-mono font-semibold text-slate-700">{alert.detection_latency_ms} ms</span>
                        </div>
                      )}
                    </div>

                    {alert.details && Object.keys(alert.details).length > 0 && (
                      <details className="pt-1 group">
                        <summary className="text-xs font-medium text-blue-600 hover:text-blue-700 cursor-pointer inline-flex items-center space-x-1 select-none">
                          <span>View technical evidence</span>
                          <ChevronDown className="w-3.5 h-3.5 group-open:rotate-180 transition-transform" />
                        </summary>
                        <pre className="mt-2 p-3 bg-slate-50 rounded-xl border border-slate-200 text-xs font-mono text-slate-600 overflow-x-auto">
                          {JSON.stringify(alert.details, null, 2)}
                        </pre>
                      </details>
                    )}
                  </div>

                  {/* Triage Actions */}
                  <div className="flex md:flex-col items-stretch gap-2 min-w-[155px]">
                    {!isTerminal && (
                      <button
                        onClick={() => handleResolveAlertWithAi(alert.id)}
                        disabled={resolvingAlertId === alert.id}
                        className="px-3 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                      >
                        <Zap className={`w-3.5 h-3.5 mr-1.5 ${resolvingAlertId === alert.id ? 'animate-pulse' : ''}`} />
                        <span>{resolvingAlertId === alert.id ? 'Solving...' : 'Solve with AI'}</span>
                      </button>
                    )}

                    {alert.status === 'MITIGATION_VERIFIED' ? (
                      <div className="px-3 py-2 bg-emerald-50 border border-emerald-200 text-emerald-700 rounded-xl text-xs font-semibold flex items-center justify-center">
                        <ShieldCheck className="w-4 h-4 mr-1.5" />
                        <span>Block Verified</span>
                      </div>
                    ) : alert.event_source !== 'SIMULATED_LAB' ? (
                      <button
                        onClick={() => handleBlockIp(alert.src_ip, `${alert.threat_category} detection`, alert.id)}
                        disabled={blockingIp === alert.src_ip}
                        className="px-3 py-2 bg-rose-600 hover:bg-rose-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                      >
                        <Flame className="w-3.5 h-3.5 mr-1.5" />
                        {blockingIp === alert.src_ip ? 'Blocking...' : 'Block IP'}
                      </button>
                    ) : (
                      <div className="px-3 py-1.5 bg-fuchsia-50 border border-fuchsia-200 text-fuchsia-700 rounded-xl text-[11px] font-semibold text-center">
                        Simulated Lab Event
                      </div>
                    )}

                    {!isTerminal && (
                      <>
                        <button
                          onClick={() => handleStatusChange(alert.id, 'UNDER_INVESTIGATION')}
                          className="px-3 py-1.5 bg-amber-50 hover:bg-amber-100 border border-amber-200 text-amber-800 rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                        >
                          <Search className="w-3.5 h-3.5 mr-1.5" />
                          Investigate
                        </button>
                        <button
                          onClick={() => handleStatusChange(alert.id, 'RESOLVED')}
                          className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 mr-1.5" />
                          Resolve
                        </button>
                        <button
                          onClick={() => handleStatusChange(alert.id, 'FALSE_POSITIVE')}
                          className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                        >
                          <FlagOff className="w-3.5 h-3.5 mr-1.5" />
                          False Positive
                        </button>
                      </>
                    )}

                    <button
                      onClick={() => setExplainingAlert(alert)}
                      className="px-3 py-1.5 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                    >
                      <BrainCircuit className="w-3.5 h-3.5 mr-1.5 text-blue-600" />
                      Explain AI
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        ) : (
          <div className="bg-white border border-slate-200 rounded-2xl p-10 text-center text-sm text-slate-500">
            {loading ? 'Loading security alerts...' : 'No alerts match your current filters.'}
          </div>
        )}
      </div>

      {/* Explainable AI Modal */}
      {explainingAlert && (
        <AiExplainerModal
          alertId={explainingAlert.id}
          alert={explainingAlert}
          onClose={() => setExplainingAlert(null)}
        />
      )}
    </div>
  );
}
