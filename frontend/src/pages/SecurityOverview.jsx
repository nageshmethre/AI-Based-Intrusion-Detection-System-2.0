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
  ArrowRight,
  Cpu,
  Globe,
  Clock,
  Wifi,
  FileCheck2,
  FlagOff
} from 'lucide-react';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import {
  fetchOverview,
  fetchSystemIpInfo,
  getIncidentReportUrl,
  getAlertsCsvUrl,
  updateAlertStatus
} from '../services/api';
import AiExplainerModal from '../components/AiExplainerModal';

const formatShortTime = (iso) => {
  if (!iso) return '--:--:--';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    if (typeof iso === 'string' && iso.includes(':')) return iso.slice(0, 8);
    return '--:--:--';
  }
  return parsed.toLocaleTimeString([], { hour12: false });
};

export default function SecurityOverview({
  pulseHistory = [],
  liveAlerts = [],
  wsStatus = 'CONNECTING',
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
  onNavigateToReports,
  onNavigateToScanner
}) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [alertsList, setAlertsList] = useState([]);
  const [explainingAlert, setExplainingAlert] = useState(null);
  const [systemIpInfo, setSystemIpInfo] = useState(null);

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
    fetchSystemIpInfo().then((s) => setSystemIpInfo(s)).catch(() => {});
    const interval = setInterval(loadData, 4000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!liveAlerts.length) return;
    setAlertsList((prev) => {
      const merged = [...prev];
      for (const incoming of [...liveAlerts].reverse()) {
        const idx = merged.findIndex((a) => a.id === incoming.id);
        if (idx >= 0) {
          merged[idx] = { ...merged[idx], ...incoming };
        } else {
          merged.unshift(incoming);
        }
      }
      return merged.slice(0, 20);
    });
  }, [liveAlerts]);

  const handleStatusChange = async (alertId, newStatus) => {
    try {
      await updateAlertStatus(alertId, newStatus);
      setAlertsList((prev) =>
        prev.map((a) => (a.id === alertId ? { ...a, status: newStatus } : a))
      );
      loadData();
    } catch (e) {
      console.error(e);
    }
  };

  const trafficData = useMemo(() => {
    if (!pulseHistory || pulseHistory.length === 0) return [];
    return pulseHistory.slice(-24).map((p) => ({
      time: formatShortTime(p.timestamp),
      traffic: Number((p.packets_per_sec || 0).toFixed(1)),
      kbps: Number((((p.bytes_per_sec || 0) / 1024)).toFixed(1)),
    }));
  }, [pulseHistory]);

  const stats = useMemo(() => {
    const totalMonitored = data?.total_monitored_events ?? data?.total_packets_or_flows ?? totalPackets ?? 0;
    const totalAlerts = data?.total_alerts ?? alertsList.length ?? 0;
    const openAlerts = data?.open_alerts ?? 0;
    const resolvedAlerts = data?.resolved_alerts ?? 0;
    const verifiedMitigated = data?.verified_mitigated_alerts ?? 0;
    const fpCount = data?.false_positive_alerts ?? 0;
    const fpRate = data?.false_positive_rate_percent ?? 0;
    const latencyMs = data?.avg_detection_latency_ms ?? 0;
    const normal = data?.normal_traffic ?? 0;
    const suspicious = data?.suspicious_traffic ?? 0;

    return {
      totalMonitored,
      totalNet: data?.total_network_events ?? 0,
      totalWeb: data?.total_security_events ?? 0,
      totalAlerts,
      openAlerts,
      resolvedAlerts,
      verifiedMitigated,
      fpCount,
      fpRate,
      latencyMs,
      normal,
      suspicious,
    };
  }, [data, totalPackets, alertsList.length]);

  const attackChartData = useMemo(() => {
    const dist = data?.attack_distribution || {};
    const entries = Object.entries(dist)
      .filter(([, count]) => count > 0)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
    return entries;
  }, [data]);

  const severityBreakdown = data?.severity_breakdown || {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  const health = data?.system_health || {
    network_monitoring_running: snifferRunning,
    ai_model_loaded: true,
    web_ids_active: true,
    websocket_health: { active_clients: 0 }
  };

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

  const recentTests = data?.recent_test_reports || [];
  const timelineItems = data?.incident_timeline || [];
  const isStreamLive = wsStatus === 'CONNECTED' || wsStatus === 'SSE_CONNECTED';
  const normalPct = stats.totalMonitored > 0
    ? Math.round((stats.normal / stats.totalMonitored) * 100)
    : 100;

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-8">
      {/* 1. CLEAN STATUS & QUICK CONTROLS BAR */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 sm:p-5 shadow-xs flex flex-col 2xl:flex-row 2xl:items-center justify-between gap-4">
        <div className="flex items-start sm:items-center space-x-3.5 min-w-0">
          <div className={`w-11 h-11 rounded-xl border flex items-center justify-center flex-shrink-0 ${
            snifferRunning
              ? 'bg-emerald-50 border-emerald-200 text-emerald-600'
              : 'bg-amber-50 border-amber-200 text-amber-600'
          }`}>
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold text-slate-900">
                {snifferRunning ? 'Real-Time IDS & Web Monitoring Active' : 'Network Capture Paused (Web IDS Still Active)'}
              </h3>
              <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border whitespace-nowrap ${
                isStreamLive
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-amber-50 text-amber-700 border-amber-200'
              }`}>
                <Wifi className="w-3 h-3 mr-1" />
                {wsStatus === 'CONNECTED' ? 'WebSocket Connected' : wsStatus === 'SSE_CONNECTED' ? 'SSE Stream Connected' : 'Stream Syncing'}
              </span>
            </div>
            <div className="text-xs sm:text-sm text-slate-500 mt-1 flex flex-wrap items-center gap-2 tabular-nums">
              <span className="truncate max-w-[220px]">
                Interface: <span className="font-medium text-slate-700">{currentInterface}</span>
              </span>
              <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-blue-50 border border-blue-200 font-mono text-xs font-semibold text-blue-800 whitespace-nowrap min-w-[165px]">
                System IP: {systemIpInfo?.primary_ip || '127.0.0.1'}
              </span>
              <span className="inline-flex items-center px-2 py-0.5 rounded-md bg-slate-100 border border-slate-200 font-mono text-xs font-semibold text-slate-800 whitespace-nowrap min-w-[240px]">
                Live: {currentPps} pkt/s ({Number(bandwidthMbps || 0).toFixed(2)} Mb/s)
              </span>
            </div>
          </div>
        </div>

        {/* Simple Controls */}
        <div className="flex flex-wrap items-center gap-2 flex-shrink-0">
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

          <button
            onClick={() => onToggleSniffer && onToggleSniffer(!snifferRunning)}
            className={`inline-flex items-center space-x-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
              snifferRunning
                ? 'bg-amber-50 hover:bg-amber-100 text-amber-700 border-amber-200'
                : 'bg-emerald-600 hover:bg-emerald-700 text-white border-emerald-600'
            }`}
          >
            {snifferRunning ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{snifferRunning ? 'Pause Monitor' : 'Start Monitor'}</span>
          </button>

          <a
            href={getIncidentReportUrl()}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center space-x-1.5 px-3 py-2 bg-slate-50 hover:bg-slate-100 text-slate-700 border border-slate-200 rounded-lg text-xs font-semibold transition-colors"
          >
            <FileText className="w-3.5 h-3.5 text-blue-600" />
            <span>Incident Report</span>
          </a>

          <a
            href={getAlertsCsvUrl()}
            download
            className="inline-flex items-center space-x-1.5 px-3 py-2 bg-slate-50 hover:bg-slate-100 text-slate-700 border border-slate-200 rounded-lg text-xs font-semibold transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" />
            <span>CSV</span>
          </a>
        </div>
      </div>

      {/* 2. TOP METRIC CARDS (GENUINE DATABASE & TELEMETRY COUNTS ONLY) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>Monitored Events</span>
            <Activity className="w-4 h-4 text-blue-600" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 whitespace-nowrap tabular-nums">
            {stats.totalMonitored.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate tabular-nums">
            {stats.totalNet.toLocaleString()} net • {stats.totalWeb.toLocaleString()} HTTP
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>Detected Threats</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 whitespace-nowrap tabular-nums">
            {stats.totalAlerts.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate tabular-nums">
            {stats.verifiedMitigated} firewall-verified blocks
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>Active Incidents</span>
            <Zap className="w-4 h-4 text-amber-500" />
          </div>
          <div className={`mt-2 text-2xl font-bold whitespace-nowrap tabular-nums ${stats.openAlerts > 0 ? 'text-rose-600' : 'text-emerald-600'}`}>
            {stats.openAlerts}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate tabular-nums">
            {stats.resolvedAlerts} resolved / closed
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>False-Positive Rate</span>
            <FlagOff className="w-4 h-4 text-slate-500" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 whitespace-nowrap tabular-nums">
            {stats.fpRate}%
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate tabular-nums">
            {stats.fpCount} marked false positive
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>Detection Latency</span>
            <Clock className="w-4 h-4 text-indigo-600" />
          </div>
          <div className="mt-2 text-xl 2xl:text-2xl font-bold text-slate-900 whitespace-nowrap tabular-nums">
            {stats.latencyMs} <span className="text-sm font-medium text-slate-500">ms</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate">
            Measured ML & rule average
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs">
          <div className="flex items-center justify-between text-xs font-medium text-slate-500">
            <span>Live Throughput</span>
            <Globe className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="mt-2 text-xl 2xl:text-2xl font-bold text-slate-900 whitespace-nowrap tabular-nums">
            {currentPps} <span className="text-sm font-medium text-slate-500">pkt/s</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500 truncate tabular-nums">
            {Number(bandwidthMbps || 0).toFixed(2)} Mb/s current rate
          </div>
        </div>
      </div>

      {/* 3. SYSTEM HEALTH SUBSYSTEM STRIP */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="flex items-center justify-between px-3 py-2 bg-slate-50 rounded-xl border border-slate-100">
          <span className="text-xs font-semibold text-slate-700">Network Monitor</span>
          <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
            health.network_monitoring_running ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'
          }`}>
            {health.network_monitoring_running ? 'RUNNING' : 'PAUSED'}
          </span>
        </div>
        <div className="flex items-center justify-between px-3 py-2 bg-slate-50 rounded-xl border border-slate-100">
          <span className="text-xs font-semibold text-slate-700">AI ML Engine</span>
          <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
            health.ai_model_loaded ? 'bg-emerald-100 text-emerald-700' : 'bg-rose-100 text-rose-700'
          }`}>
            {health.ai_model_loaded ? 'LOADED' : 'UNAVAILABLE'}
          </span>
        </div>
        <div className="flex items-center justify-between px-3 py-2 bg-slate-50 rounded-xl border border-slate-100">
          <span className="text-xs font-semibold text-slate-700">Web App IDS Middleware</span>
          <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-700">
            {health.web_ids_active ? 'ACTIVE' : 'OFF'}
          </span>
        </div>
        <div className="flex items-center justify-between px-3 py-2 bg-slate-50 rounded-xl border border-slate-100">
          <span className="text-xs font-semibold text-slate-700">Real-Time Socket</span>
          <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
            isStreamLive ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'
          }`}>
            {wsStatus} ({health.websocket_health?.active_clients ?? 0} client)
          </span>
        </div>
      </div>

      {/* 4. REAL-TIME TRAFFIC CHART & SEVERITY + CLASSIFICATION BREAKDOWN */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Live Network Activity AreaChart */}
        <div className="lg:col-span-2 bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
            <div>
              <h3 className="text-base font-bold text-slate-900">Live Network Traffic Activity</h3>
              <p className="text-xs text-slate-500">Real-time packet throughput streamed directly from WebSocket telemetry</p>
            </div>
            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 text-xs tabular-nums flex-shrink-0">
              <span className="px-2.5 py-1 bg-emerald-50 text-emerald-700 border border-emerald-200 rounded-lg font-semibold whitespace-nowrap">
                Normal: {stats.normal.toLocaleString()} ({normalPct}%)
              </span>
              <span className="px-2.5 py-1 bg-rose-50 text-rose-700 border border-rose-200 rounded-lg font-semibold whitespace-nowrap">
                Suspicious: {stats.suspicious.toLocaleString()}
              </span>
            </div>
          </div>

          <div className="h-60 w-full">
            {trafficData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="colorTraffic" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2563eb" stopOpacity={0.22} />
                      <stop offset="95%" stopColor="#2563eb" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis dataKey="time" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#ffffff',
                      borderColor: '#e2e8f0',
                      borderRadius: '12px',
                      fontSize: '12px',
                      boxShadow: '0 4px 12px rgba(0,0,0,0.08)'
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="traffic"
                    name="Packets / sec"
                    stroke="#2563eb"
                    strokeWidth={2.5}
                    fillOpacity={1}
                    fill="url(#colorTraffic)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center bg-slate-50 rounded-xl border border-dashed border-slate-200 text-xs text-slate-500">
                <Activity className="w-6 h-6 text-slate-400 mb-2 animate-pulse" />
                Waiting for live WebSocket telemetry pulses from the backend...
              </div>
            )}
          </div>
        </div>

        {/* Severity Breakdown + Attack Classification Chart */}
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col justify-between space-y-4">
          <div>
            <h3 className="text-base font-bold text-slate-900">Threat Classification & Severity</h3>
            <p className="text-xs text-slate-500">Authentic incident distribution by category and risk</p>

            <div className="grid grid-cols-4 gap-2 mt-3">
              {[
                { key: 'CRITICAL', cls: 'bg-rose-50 text-rose-700 border-rose-200' },
                { key: 'HIGH', cls: 'bg-orange-50 text-orange-700 border-orange-200' },
                { key: 'MEDIUM', cls: 'bg-amber-50 text-amber-700 border-amber-200' },
                { key: 'LOW', cls: 'bg-slate-50 text-slate-700 border-slate-200' },
              ].map((sev) => (
                <div key={sev.key} className={`rounded-xl border p-2 text-center ${sev.cls}`}>
                  <div className="text-sm font-bold">{severityBreakdown[sev.key] || 0}</div>
                  <div className="text-[10px] font-semibold uppercase">{sev.key}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="h-36 w-full">
            {attackChartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={attackChartData} margin={{ top: 5, right: 5, left: -24, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#475569' }} axisLine={false} tickLine={false} />
                  <YAxis tick={{ fontSize: 10, fill: '#64748b' }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#ffffff',
                      borderColor: '#e2e8f0',
                      borderRadius: '10px',
                      fontSize: '12px'
                    }}
                  />
                  <Bar dataKey="count" name="Alerts" fill="#4f46e5" radius={[6, 6, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center bg-slate-50 rounded-xl text-xs text-slate-400">
                No threat categories recorded yet.
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-slate-100 grid grid-cols-2 gap-2">
            <button
              onClick={onNavigateToSimulator}
              className="w-full py-2 px-3 bg-blue-50 hover:bg-blue-100 text-blue-700 font-semibold text-xs rounded-xl flex items-center justify-center transition-colors cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5 mr-1.5" />
              Attack Lab
            </button>
            <button
              onClick={onNavigateToScanner}
              className="w-full py-2 px-3 bg-slate-50 hover:bg-slate-100 text-slate-700 font-semibold text-xs rounded-xl border border-slate-200 flex items-center justify-center transition-colors cursor-pointer"
            >
              Port Scanner
              <ArrowRight className="w-3.5 h-3.5 ml-1" />
            </button>
          </div>
        </div>
      </div>

      {/* 5. RECENT LAB TEST REPORTS & INCIDENT TIMELINE */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Laboratory Test Results */}
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center space-x-2">
              <FileCheck2 className="w-4 h-4 text-blue-600" />
              <h3 className="text-sm font-bold text-slate-900">Recent Laboratory Test Results</h3>
            </div>
            {onNavigateToReports && (
              <button
                onClick={onNavigateToReports}
                className="text-xs font-semibold text-blue-600 hover:text-blue-700 inline-flex items-center cursor-pointer"
              >
                All Reports <ArrowRight className="w-3.5 h-3.5 ml-1" />
              </button>
            )}
          </div>

          <div className="space-y-2.5">
            {recentTests.length > 0 ? (
              recentTests.map((t) => (
                <div key={t.test_id} className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-[11px] font-semibold text-slate-500">{t.test_id}</span>
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                        t.status === 'DETECTED' || t.status === 'COMPLETED'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : t.status === 'NOT_DETECTED'
                          ? 'bg-amber-50 text-amber-700 border border-amber-200'
                          : 'bg-rose-50 text-rose-700 border border-rose-200'
                      }`}>
                        {t.final_result || t.status}
                      </span>
                    </div>
                    <div className="text-xs font-bold text-slate-900 truncate mt-0.5">{t.scenario_name}</div>
                    <div className="text-[11px] text-slate-500 truncate">
                      {t.ai_classification} • {t.detection_latency_ms} ms
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono whitespace-nowrap">
                    {formatShortTime(t.started_at)}
                  </div>
                </div>
              ))
            ) : (
              <div className="py-8 text-center text-xs text-slate-500 bg-slate-50 rounded-xl border border-dashed border-slate-200">
                No controlled attack lab tests run yet. Launch a scenario in the Attack Demo Lab.
              </div>
            )}
          </div>
        </div>

        {/* Incident Timeline */}
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center space-x-2">
              <Cpu className="w-4 h-4 text-indigo-600" />
              <h3 className="text-sm font-bold text-slate-900">Recent Incident Timeline</h3>
            </div>
            <button
              onClick={onNavigateToThreats}
              className="text-xs font-semibold text-blue-600 hover:text-blue-700 inline-flex items-center cursor-pointer"
            >
              Full Incident Queue <ArrowRight className="w-3.5 h-3.5 ml-1" />
            </button>
          </div>

          <div className="space-y-2.5 max-h-[260px] overflow-y-auto pr-1">
            {timelineItems.length > 0 ? (
              timelineItems.map((item) => (
                <div key={item.id} className="flex items-start space-x-3 p-2.5 rounded-xl bg-slate-50 border border-slate-100">
                  <div className={`w-2 h-2 rounded-full mt-1.5 flex-shrink-0 ${
                    item.severity === 'CRITICAL' ? 'bg-rose-500' : item.severity === 'HIGH' ? 'bg-orange-500' : 'bg-blue-500'
                  }`} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-slate-900 truncate">{item.title}</span>
                      <span className="text-[10px] font-mono text-slate-400 whitespace-nowrap">{formatShortTime(item.timestamp)}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5 truncate">
                      {item.source_ip} • {item.event_source} • Status: <span className="font-semibold text-slate-700">{item.status}</span>
                    </div>
                  </div>
                </div>
              ))
            ) : (
              <div className="py-8 text-center text-xs text-slate-500 bg-slate-50 rounded-xl border border-dashed border-slate-200">
                No security incidents on the timeline yet.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 6. RECENT SECURITY ALERTS TABLE */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="p-5 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold text-slate-900">Recent Security Alerts</h3>
            <p className="text-xs text-slate-500">Live incidents across network capture, HTTP security middleware, and test lab</p>
          </div>

          <div className="flex items-center space-x-2">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search IP or threat..."
                className="pl-9 pr-3 py-1.5 bg-slate-50 border border-slate-200 rounded-lg text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 w-48 sm:w-56"
              />
            </div>
            <button
              onClick={onNavigateToThreats}
              className="px-3 py-1.5 text-xs font-semibold text-blue-600 hover:bg-blue-50 rounded-lg transition-colors cursor-pointer"
            >
              View All
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50/80 border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <th className="py-3 px-4">Time</th>
                <th className="py-3 px-4">Incident</th>
                <th className="py-3 px-4">Source Type</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredAlerts.length > 0 ? (
                filteredAlerts.map((alert) => {
                  const isClosed = ['RESOLVED', 'RESOLVED_BY_AI', 'FALSE_POSITIVE', 'MITIGATION_VERIFIED'].includes(alert.status);
                  return (
                    <tr key={alert.id} className="hover:bg-slate-50/80 transition-colors">
                      <td className="py-3 px-4 text-xs text-slate-500 whitespace-nowrap font-mono">
                        {formatShortTime(alert.timestamp)}
                      </td>
                      <td className="py-3 px-4 max-w-sm">
                        <div className="font-semibold text-slate-900 text-xs sm:text-sm truncate" title={alert.title}>
                          {alert.threat_category || 'Threat'} — {alert.title}
                        </div>
                        <div className="text-xs text-slate-500 truncate" title={alert.description}>
                          {alert.description}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-[11px] font-medium text-slate-600 whitespace-nowrap">
                        {alert.event_source || 'LIVE_NETWORK'}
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
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                            alert.status === 'MITIGATION_VERIFIED' || alert.status === 'RESOLVED'
                              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                              : alert.status === 'FALSE_POSITIVE'
                              ? 'bg-slate-100 text-slate-600 border-slate-200'
                              : 'bg-rose-50 text-rose-700 border-rose-200'
                          }`}
                        >
                          {alert.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center space-x-1.5">
                          <button
                            onClick={() => setExplainingAlert(alert)}
                            className="inline-flex items-center space-x-1 px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 hover:border-blue-200 rounded-lg text-xs font-medium transition-colors cursor-pointer"
                            title="Explain why this was flagged"
                          >
                            <Eye className="w-3.5 h-3.5" />
                            <span>Explain</span>
                          </button>

                          {!isClosed && (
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
                    {loading ? 'Loading security alerts...' : 'No security alerts match your search.'}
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
