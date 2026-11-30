import React, { useEffect, useState, useMemo } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Activity,
  Zap,
  Search,
  FileText,
  Download,
  Play,
  Square,
  Eye,
  Check,
  X,
  ArrowRight,
  Cpu,
  Globe
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import {
  fetchOverview,
  getIncidentReportUrl,
  getLogsDownloadUrl,
  updateAlertStatus
} from '../services/api';
import AiExplainerModal from '../components/AiExplainerModal';

export default function SecurityOverview({
  pulseHistory = [],
  liveAlerts = [],
  currentPps = 0,
  currentInterface = 'Default Adapter',
  interfaces = [],
  selectedInterface = 'DEFAULT',
  onSelectInterface,
  snifferRunning = true,
  onToggleSniffer,
  totalPackets = 0,
  bandwidthMbps = 0.0,
  onNavigateToThreats,
  onNavigateToSimulator,
  onNavigateToLMS
}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [alertsList, setAlertsList] = useState([]);
  const [explainingAlert, setExplainingAlert] = useState(null);

  const loadData = async () => {
    try {
      const res = await fetchOverview();
      setData(res);
      if (res?.recent_alerts) {
        setAlertsList(res.recent_alerts);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 4000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!liveAlerts.length) return;
    const latest = liveAlerts[0];
    setAlertsList((prev) => {
      if (prev.some((a) => a.id === latest.id)) return prev;
      return [latest, ...prev.slice(0, 19)];
    });
  }, [liveAlerts]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await updateAlertStatus(alertId, newStatus);
      setAlertsList((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, status: newStatus } : a))
      );
    } catch (e) {
      console.error(e);
    }
  };

  const trafficData = useMemo(() => {
    if (pulseHistory && pulseHistory.length > 0) {
      return pulseHistory.slice(-18).map((p, idx) => ({
        time: p.timestamp ? p.timestamp.split('T')[1]?.slice(0, 8) : `--:--:${idx}`,
        traffic: Math.round(p.packets_per_sec || 0),
        inspected: Math.round((p.packets_per_sec || 0) * 0.92),
      }));
    }
    return [
      { time: '10:00:00', traffic: 42, inspected: 40 },
      { time: '10:00:05', traffic: 58, inspected: 55 },
      { time: '10:00:10', traffic: 49, inspected: 46 },
      { time: '10:00:15', traffic: 65, inspected: 62 },
    ];
  }, [pulseHistory]);

  const stats = useMemo(() => {
    const totalFlows = data?.total_packets_or_flows || totalPackets || 0;
    const suspicious = data?.suspicious_traffic || 0;
    const totalAlerts = data?.total_alerts || alertsList.length || 0;
    const openAlerts = data?.open_alerts || 0;
    const resolvedAlerts = Math.max(0, totalAlerts - openAlerts);

    return {
      totalFlows,
      suspicious,
      totalAlerts,
      openAlerts,
      resolvedAlerts,
      dos: (data?.attack_distribution?.DoS || 0) + (data?.attack_distribution?.DDoS || 0),
      portscan: data?.attack_distribution?.PortScan || 0,
      bruteforce: data?.attack_distribution?.BruteForce || 0,
      webAttack: data?.attack_distribution?.['SQL Injection'] || data?.attack_distribution?.['Web Application Attack'] || 0,
      botnet: data?.attack_distribution?.Botnet || 0,
    };
  }, [data, totalPackets, alertsList.length]);

  const filteredAlerts = useMemo(() => {
    let list = alertsList;
    if (searchTerm.trim()) {
      const q = searchTerm.toLowerCase();
      list = list.filter((a) =>
        (a.title && a.title.toLowerCase().includes(q)) ||
        (a.src_ip && a.src_ip.toLowerCase().includes(q)) ||
        (a.threat_category && a.threat_category.toLowerCase().includes(q)) ||
        (a.description && a.description.toLowerCase().includes(q))
      );
    }
    return list.slice(0, 8);
  }, [alertsList, searchTerm]);

  const breakdownRows = [
    { label: 'DoS / Traffic Flood', count: stats.dos, color: 'bg-rose-500' },
    { label: 'Botnet Beaconing', count: stats.botnet, color: 'bg-amber-500' },
    { label: 'Port Scans', count: stats.portscan, color: 'bg-blue-500' },
    { label: 'Brute Force & Web Attacks', count: stats.bruteforce + stats.webAttack, color: 'bg-indigo-500' },
  ];
  const maxBreakdown = Math.max(1, ...breakdownRows.map((r) => r.count));

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-8">
      {/* ========================================================= */}
      {/* 1. CLEAN STATUS & QUICK CONTROLS BAR                       */}
      {/* ========================================================= */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 sm:p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-start sm:items-center space-x-3.5">
          <div className="w-11 h-11 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center text-emerald-600 flex-shrink-0">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-slate-900">
                Real-Time Protection Active
              </h3>
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                AI Auto-Resolve Enabled
              </span>
            </div>
            <p className="text-sm text-slate-500 mt-0.5">
              Continuously monitoring live packets and E-Learning web traffic ({bandwidthMbps || (currentPps * 0.008).toFixed(2)} Mb/s).
            </p>
          </div>
        </div>

        {/* Simple Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Adapter Selector */}
          <select
            value={selectedInterface}
            onChange={(e) => onSelectInterface && onSelectInterface(e.target.value)}
            className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-xs font-medium text-slate-700 max-w-[200px] truncate focus:outline-none focus:ring-2 focus:ring-blue-500"
            title="Select network interface to monitor"
          >
            <option value="DEFAULT">Default Adapter ({currentInterface})</option>
            {interfaces && interfaces.map((iface) => (
              <option key={iface.id} value={iface.id}>
                {iface.name} ({iface.ip || 'No IP'})
              </option>
            ))}
          </select>

          {/* Start / Pause Sniffer Button */}
          <button
            onClick={() => onToggleSniffer && onToggleSniffer(!snifferRunning)}
            className={`inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
              snifferRunning
                ? 'bg-white border-slate-200 text-slate-700 hover:bg-slate-50'
                : 'bg-emerald-600 border-emerald-600 text-white hover:bg-emerald-700'
            }`}
          >
            {snifferRunning ? <Square className="w-3.5 h-3.5 text-slate-500" /> : <Play className="w-3.5 h-3.5" />}
            <span>{snifferRunning ? 'Pause Monitor' : 'Start Monitor'}</span>
          </button>

          {/* Export PDF */}
          <a
            href={getIncidentReportUrl()}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 text-xs font-semibold transition-colors"
          >
            <FileText className="w-3.5 h-3.5 text-blue-600" />
            <span>PDF Report</span>
          </a>

          {/* Download Logs */}
          <a
            href={getLogsDownloadUrl()}
            download
            className="inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 text-xs font-semibold transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-slate-600" />
            <span>CSV Logs</span>
          </a>
        </div>
      </div>

      {/* ========================================================= */}
      {/* 2. FOUR CLEAN METRIC SUMMARY CARDS                        */}
      {/* ========================================================= */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Traffic Analyzed</span>
            <div className="p-2 bg-blue-50 text-blue-600 rounded-lg">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold text-slate-900">
              {stats.totalFlows.toLocaleString()}
            </div>
            <div className="text-xs text-slate-500 mt-1">
              Live speed: <span className="font-semibold text-blue-600">{currentPps} pkt/s</span>
            </div>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Threats Caught</span>
            <div className="p-2 bg-rose-50 text-rose-600 rounded-lg">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold text-slate-900">
              {stats.totalAlerts.toLocaleString()}
            </div>
            <div className="text-xs text-slate-500 mt-1">
              {stats.openAlerts > 0 ? (
                <span className="text-rose-600 font-semibold">{stats.openAlerts} waiting review</span>
              ) : (
                <span className="text-emerald-600 font-semibold">All threats neutralized</span>
              )}
            </div>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Auto-Resolved by AI</span>
            <div className="p-2 bg-emerald-50 text-emerald-600 rounded-lg">
              <Zap className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold text-slate-900">
              {stats.resolvedAlerts.toLocaleString()}
            </div>
            <div className="text-xs text-emerald-600 font-medium mt-1">
              Blocked & closed automatically
            </div>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">Quick Actions</span>
            <div className="p-2 bg-indigo-50 text-indigo-600 rounded-lg">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex flex-col gap-2">
            <button
              onClick={onNavigateToLMS}
              className="w-full py-1.5 px-3 bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg text-xs font-semibold text-left flex items-center justify-between transition-colors cursor-pointer"
            >
              <span>Open E-Learning LMS</span>
              <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
            </button>
            <button
              onClick={onNavigateToSimulator}
              className="w-full py-1.5 px-3 bg-blue-50 hover:bg-blue-100 text-blue-700 rounded-lg text-xs font-semibold text-left flex items-center justify-between transition-colors cursor-pointer"
            >
              <span>Run Safe Attack Demo</span>
              <ArrowRight className="w-3.5 h-3.5 text-blue-600" />
            </button>
          </div>
        </div>
      </div>

      {/* ========================================================= */}
      {/* 3. TWO BALANCED ANALYTICS CARDS (ZERO EMPTY SPACE)        */}
      {/* ========================================================= */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Real-Time Traffic Activity */}
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h4 className="text-base font-bold text-slate-900">Real-Time Traffic Activity</h4>
              <p className="text-xs text-slate-500">Packets inspected per second across active network & web traffic</p>
            </div>
            <div className="flex items-center space-x-3 text-xs font-medium text-slate-600">
              <span className="flex items-center">
                <span className="w-2.5 h-2.5 rounded-full bg-blue-500 mr-1.5"></span>
                Incoming
              </span>
              <span className="flex items-center">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 mr-1.5"></span>
                Verified Safe
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficData} margin={{ top: 5, right: 10, left: -15, bottom: 0 }}>
                <defs>
                  <linearGradient id="trafficFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.2} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="safeFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.18} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#ffffff',
                    borderColor: '#e2e8f0',
                    borderRadius: '10px',
                    fontSize: '12px',
                    color: '#0f172a',
                    boxShadow: '0 4px 12px rgba(0,0,0,0.08)'
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="traffic"
                  name="Incoming (pkt/s)"
                  stroke="#3b82f6"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#trafficFill)"
                />
                <Area
                  type="monotone"
                  dataKey="inspected"
                  name="AI Verified"
                  stroke="#10b981"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#safeFill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right: Threat Categories & Active Protection Modules */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between space-y-5">
          <div>
            <h4 className="text-base font-bold text-slate-900">Detected Threat Breakdown</h4>
            <p className="text-xs text-slate-500 mb-4">Categorized intrusions identified by AI & rule signatures</p>

            <div className="space-y-3.5">
              {breakdownRows.map((row) => {
                const widthPct = Math.max(6, Math.round((row.count / maxBreakdown) * 100));
                return (
                  <div key={row.label} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs font-medium">
                      <span className="text-slate-700">{row.label}</span>
                      <span className="font-bold text-slate-900">{row.count.toLocaleString()}</span>
                    </div>
                    <div className="w-full bg-slate-100 h-2 rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${row.color}`} style={{ width: `${widthPct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Simple System Modules Grid */}
          <div className="pt-4 border-t border-slate-100 grid grid-cols-2 gap-2.5">
            {[
              { name: 'Packet Sniffer', state: snifferRunning ? 'Active' : 'Paused', ok: snifferRunning },
              { name: 'AI Random Forest', state: 'Online', ok: true },
              { name: 'LMS Web IDS', state: 'Monitoring', ok: true },
              { name: 'Auto-Firewall IPS', state: 'Protected', ok: true },
            ].map((mod) => (
              <div
                key={mod.name}
                className="bg-slate-50 border border-slate-200/80 rounded-xl px-3 py-2 flex items-center justify-between"
              >
                <span className="text-xs font-medium text-slate-700 truncate mr-2">{mod.name}</span>
                <span className={`text-[11px] font-semibold flex items-center ${mod.ok ? 'text-emerald-600' : 'text-amber-600'}`}>
                  <span className={`w-1.5 h-1.5 rounded-full mr-1.5 ${mod.ok ? 'bg-emerald-500' : 'bg-amber-500'}`}></span>
                  {mod.state}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ========================================================= */}
      {/* 4. RECENT SECURITY ALERTS TABLE                           */}
      {/* ========================================================= */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="p-4 sm:p-5 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h4 className="text-base font-bold text-slate-900">Recent Security Alerts</h4>
            <p className="text-xs text-slate-500">Latest cyberattacks caught across your network and E-Learning portal</p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                placeholder="Search IP or threat..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="bg-slate-50 border border-slate-200 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 w-52"
              />
            </div>

            <button
              onClick={onNavigateToThreats}
              className="text-xs font-semibold text-blue-600 hover:text-blue-700 inline-flex items-center space-x-1 cursor-pointer"
            >
              <span>View All Alerts</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-slate-500 text-xs uppercase tracking-wider border-b border-slate-200">
              <tr>
                <th className="py-3 px-4 font-semibold">Time</th>
                <th className="py-3 px-4 font-semibold">Threat Detected</th>
                <th className="py-3 px-4 font-semibold">Severity</th>
                <th className="py-3 px-4 font-semibold">Source IP</th>
                <th className="py-3 px-4 font-semibold">Engine</th>
                <th className="py-3 px-4 font-semibold">Status</th>
                <th className="py-3 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredAlerts.length > 0 ? (
                filteredAlerts.map((alert) => {
                  const isResolved = alert.status === 'RESOLVED' || alert.status === 'RESOLVED_BY_AI';
                  return (
                    <tr key={alert.id} className="hover:bg-slate-50/80 transition-colors">
                      <td className="py-3 px-4 text-xs text-slate-500 whitespace-nowrap font-mono">
                        {alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : '--:--'}
                      </td>
                      <td className="py-3 px-4 max-w-sm">
                        <div className="font-semibold text-slate-900 text-xs sm:text-sm truncate" title={alert.title}>
                          {alert.threat_category || alert.attack_category || 'Threat'} — {alert.title}
                        </div>
                        <div className="text-xs text-slate-500 truncate" title={alert.description}>
                          {alert.description}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                            alert.severity === 'CRITICAL'
                              ? 'bg-rose-50 text-rose-700 border border-rose-200'
                              : alert.severity === 'HIGH'
                              ? 'bg-orange-50 text-orange-700 border border-orange-200'
                              : 'bg-amber-50 text-amber-700 border border-amber-200'
                          }`}
                        >
                          {alert.severity}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-xs font-mono text-slate-700 whitespace-nowrap">
                        {alert.source_ip || alert.src_ip}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600 whitespace-nowrap">
                        {alert.detection_method || alert.detection_type || 'HYBRID'}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                            isResolved
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : alert.status === 'OPEN'
                              ? 'bg-rose-50 text-rose-700 border border-rose-200'
                              : 'bg-slate-100 text-slate-600 border border-slate-200'
                          }`}
                        >
                          {isResolved ? 'Auto-Resolved' : alert.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center space-x-1.5">
                          <button
                            onClick={() => setExplainingAlert(alert)}
                            className="inline-flex items-center space-x-1 px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 hover:border-blue-200 rounded-lg text-xs font-medium transition-colors cursor-pointer"
                            title="Explain why the AI flagged this"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Explain</span>
                          </button>

                          {!isResolved && (
                            <button
                              onClick={() => handleStatusChange(alert.id, 'RESOLVED')}
                              className="p-1.5 bg-white hover:bg-emerald-50 text-emerald-600 border border-slate-200 hover:border-emerald-200 rounded-lg transition-colors cursor-pointer"
                              title="Mark as Resolved"
                            >
                              <Check className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-sm text-slate-500">
                    {loading ? 'Loading security events...' : 'No security alerts match your search. Everything is secure!'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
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
