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
  ChevronDown
} from 'lucide-react';
import { fetchThreatAlerts, updateAlertStatus, blockAttackerIp, triggerAiAutoResolveAll, fetchDefenseStatus } from '../services/api';
import AiExplainerModal from '../components/AiExplainerModal';

export default function ThreatDetection({ liveAlerts = [] }) {
  const [alerts, setAlerts] = useState([]);
  const [defenseStats, setDefenseStats] = useState(null);
  const [filterSeverity, setFilterSeverity] = useState('ALL');
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [explainingAlert, setExplainingAlert] = useState(null);
  const [blockingIp, setBlockingIp] = useState(null);
  const [autoResolving, setAutoResolving] = useState(false);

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
    const latest = liveAlerts[0];
    setAlerts((prev) => {
      if (prev.some((a) => a.id === latest.id)) return prev;
      return [latest, ...prev];
    });
  }, [liveAlerts]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await updateAlertStatus(alertId, newStatus);
      setAlerts((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, status: newStatus } : a))
      );
    } catch (e) {
      console.error(e);
      alert('Failed to update alert status');
    }
  };

  const handleRunAiAutoResolve = async () => {
    setAutoResolving(true);
    try {
      const res = await triggerAiAutoResolveAll();
      await loadAlerts();
      alert(`AI Auto-Defense resolved ${res.resolved_count || 0} threats successfully.`);
    } catch (e) {
      console.error(e);
      alert(`AI Auto-Resolve Error: ${e.message}`);
    } finally {
      setAutoResolving(false);
    }
  };

  const handleBlockIp = async (ip, reason) => {
    if (!ip) return;
    setBlockingIp(ip);
    try {
      const res = await blockAttackerIp({ ip, duration_seconds: 300, reason: reason || 'Threat Alert Manual Action' });
      alert(`Firewall Defense Active: ${res.message || 'IP Blocked successfully'}`);
    } catch (e) {
      alert(`Failed to block IP: ${e.message}`);
    } finally {
      setBlockingIp(null);
    }
  };

  const filteredAlerts = alerts.filter((a) => {
    if (filterSeverity !== 'ALL' && a.severity !== filterSeverity) return false;
    if (filterStatus !== 'ALL' && a.status !== filterStatus) return false;
    if (filterType !== 'ALL' && a.detection_type !== filterType) return false;
    return true;
  });

  const resolvedCount = alerts.filter((a) => a.status === 'RESOLVED' || a.status === 'RESOLVED_BY_AI').length;
  const openCount = alerts.filter((a) => a.status === 'OPEN').length;

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* AI Defense Status Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center space-x-3.5">
          <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600 flex-shrink-0">
            <Zap className="w-5 h-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-slate-900">
                AI Autonomous Threat Defense
              </h3>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                Active Protection
              </span>
            </div>
            <p className="text-sm text-slate-500 mt-0.5">
              Suspicious activity is automatically analyzed, quarantined at the firewall, and documented.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center space-x-4 text-xs bg-slate-50 border border-slate-200 px-3.5 py-2 rounded-xl text-slate-600">
            <div>
              Resolved: <span className="font-bold text-emerald-600">{resolvedCount}</span>
            </div>
            <div className="border-l border-slate-200 pl-3">
              Open: <span className={`font-bold ${openCount > 0 ? 'text-rose-600' : 'text-slate-900'}`}>{openCount}</span>
            </div>
          </div>

          <button
            onClick={handleRunAiAutoResolve}
            disabled={autoResolving}
            className="inline-flex items-center space-x-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${autoResolving ? 'animate-spin' : ''}`} />
            <span>{autoResolving ? 'Resolving...' : 'Auto-Resolve All Open'}</span>
          </button>
        </div>
      </div>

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
            <option value="ALL">All Statuses</option>
            <option value="RESOLVED">Resolved</option>
            <option value="OPEN">Open</option>
            <option value="INVESTIGATING">Investigating</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Detection Methods</option>
            <option value="MACHINE_LEARNING">Machine Learning</option>
            <option value="RULE_BASED">Rule-Based</option>
          </select>
        </div>
      </div>

      {/* Alerts List */}
      <div className="space-y-3">
        {filteredAlerts.length > 0 ? (
          filteredAlerts.map((alert) => {
            const isResolved = alert.status === 'RESOLVED' || alert.status === 'RESOLVED_BY_AI';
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
                        className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                          alert.severity === 'CRITICAL'
                            ? 'bg-rose-50 text-rose-700 border border-rose-200'
                            : alert.severity === 'HIGH'
                            ? 'bg-orange-50 text-orange-700 border border-orange-200'
                            : alert.severity === 'MEDIUM'
                            ? 'bg-amber-50 text-amber-700 border border-amber-200'
                            : 'bg-slate-100 text-slate-700 border border-slate-200'
                        }`}
                      >
                        {alert.severity}
                      </span>

                      <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-100 text-slate-700 inline-flex items-center">
                        {alert.detection_type === 'MACHINE_LEARNING' ? (
                          <Cpu className="w-3 h-3 mr-1 text-blue-600" />
                        ) : (
                          <FileCode className="w-3 h-3 mr-1 text-indigo-600" />
                        )}
                        {alert.detection_type === 'MACHINE_LEARNING' ? 'AI / ML Model' : 'Security Rule'}
                      </span>

                      <span
                        className={`px-2.5 py-0.5 rounded-full text-xs font-semibold inline-flex items-center ${
                          isResolved
                            ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            : 'bg-rose-50 text-rose-700 border border-rose-200'
                        }`}
                      >
                        {isResolved ? 'Auto-Resolved' : alert.status}
                      </span>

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
                        Confidence: <span className="font-semibold text-emerald-600">{((alert.confidence || 1) * 100).toFixed(0)}%</span>
                      </div>
                    </div>

                    {/* Collapsible Technical Evidence (Keeps UI simple!) */}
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

                  {/* Clean Actions */}
                  <div className="flex md:flex-col items-stretch gap-2 min-w-[140px]">
                    {isResolved ? (
                      <div className="px-3 py-2 bg-emerald-50 border border-emerald-200 text-emerald-700 rounded-xl text-xs font-semibold flex items-center justify-center">
                        <ShieldCheck className="w-4 h-4 mr-1.5" />
                        <span>Protected</span>
                      </div>
                    ) : (
                      <>
                        <button
                          onClick={() => handleBlockIp(alert.src_ip, `${alert.threat_category} detection`)}
                          disabled={blockingIp === alert.src_ip}
                          className="px-3 py-2 bg-rose-600 hover:bg-rose-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                        >
                          <Flame className="w-3.5 h-3.5 mr-1.5" />
                          {blockingIp === alert.src_ip ? 'Blocking...' : 'Block IP'}
                        </button>

                        <button
                          onClick={() => handleStatusChange(alert.id, 'RESOLVED')}
                          className="px-3 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 mr-1.5" />
                          Resolve
                        </button>
                      </>
                    )}

                    <button
                      onClick={() => setExplainingAlert(alert)}
                      className="px-3 py-2 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-xl text-xs font-semibold flex items-center justify-center transition-colors cursor-pointer"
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
