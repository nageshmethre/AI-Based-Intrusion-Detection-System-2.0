import React, { useState, useEffect } from 'react';
import { FileText, Send, RefreshCw, Terminal, CheckCircle2, AlertTriangle, Globe } from 'lucide-react';
import { fetchSystemLogs, ingestAuthLog, fetchSecurityEvents } from '../services/api';

export default function SecurityLogs({ liveSecurityEvents = [] }) {
  const [logs, setLogs] = useState([]);
  const [secEvents, setSecEvents] = useState([]);
  const [logTab, setLogTab] = useState('web');
  const [logInput, setLogInput] = useState('');
  const [ingestStatus, setIngestStatus] = useState(null);
  const [ingestError, setIngestError] = useState(null);
  const [filterLevel, setFilterLevel] = useState('ALL');
  const [loading, setLoading] = useState(true);

  const loadLogs = async () => {
    try {
      const [sysRes, secRes] = await Promise.all([
        fetchSystemLogs(100),
        fetchSecurityEvents(100).catch(() => []),
      ]);
      setLogs(Array.isArray(sysRes) ? sysRes : (sysRes?.items || []));
      setSecEvents(Array.isArray(secRes) ? secRes : (secRes?.items || []));
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLogs();
  }, []);

  useEffect(() => {
    if (!liveSecurityEvents.length) return;
    setSecEvents((prev) => {
      const latest = liveSecurityEvents[0];
      if (prev.some((e) => e.id === latest.id)) return prev;
      return [latest, ...prev.slice(0, 149)];
    });
  }, [liveSecurityEvents]);

  const handleIngest = async (e) => {
    e?.preventDefault();
    if (!logInput.trim()) return;
    setIngestError(null);

    try {
      const res = await ingestAuthLog(logInput.trim());
      setIngestStatus(res);
      setLogInput('');
      await loadLogs();
      setTimeout(() => setIngestStatus(null), 5000);
    } catch (err) {
      console.error(err);
      setIngestError(err?.message || 'Failed to ingest log line');
    }
  };

  const handleSimulateSSHAttack = async () => {
    setIngestError(null);
    const fakeIp = `192.168.1.${Math.floor(Math.random() * 100) + 100}`;
    try {
      for (let i = 0; i < 6; i++) {
        const line = `Nov 14 ${new Date().toLocaleTimeString()} sshd[${2000 + i}]: Failed password for invalid user root from ${fakeIp} port ${40000 + i} ssh2`;
        const res = await ingestAuthLog(line);
        if (res?.alert_triggered) {
          setIngestStatus(res);
        }
      }
      await loadLogs();
    } catch (err) {
      setIngestError(err?.message || 'SSH brute-force test simulation failed.');
    }
  };

  const filteredLogs = logs.filter((l) => {
    if (filterLevel !== 'ALL' && l.level !== filterLevel) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      {/* Log Ingest & Test Simulator Box */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
          <div className="flex items-center space-x-2">
            <Terminal className="w-5 h-5 text-blue-600" />
            <h3 className="text-sm font-bold text-slate-900">
              Authentication Log Analysis & SSH Brute-Force Test
            </h3>
          </div>
          <button
            onClick={handleSimulateSSHAttack}
            className="px-3 py-1.5 bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 rounded-lg text-xs font-semibold flex items-center transition-colors cursor-pointer"
          >
            <AlertTriangle className="w-3.5 h-3.5 mr-1.5" />
            Simulate 6x SSH Login Failures
          </button>
        </div>

        <p className="text-xs text-slate-500 mb-3">
          Paste OpenSSH or Windows Event log lines below to test real-time correlation rules.
        </p>

        <form onSubmit={handleIngest} className="flex gap-2">
          <input
            type="text"
            value={logInput}
            onChange={(e) => setLogInput(e.target.value)}
            placeholder="e.g.: Failed password for root from 192.168.1.50 port 55432 ssh2"
            className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
          <button
            type="submit"
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center transition-colors cursor-pointer"
          >
            <Send className="w-3.5 h-3.5 mr-1.5" />
            Analyze Log
          </button>
        </form>

        {ingestStatus && (
          <div
            className={`mt-3 p-3 rounded-xl text-xs border flex items-center ${
              ingestStatus.alert_triggered
                ? 'bg-rose-50 border-rose-200 text-rose-700'
                : 'bg-slate-50 border-slate-200 text-slate-700'
            }`}
          >
            <CheckCircle2 className="w-4 h-4 mr-2 flex-shrink-0 text-emerald-600" />
            <span>
              Log checked.{' '}
              {ingestStatus.alert_triggered
                ? `Alert Triggered: ${ingestStatus.alert_title}`
                : 'No threat threshold exceeded.'}
            </span>
          </div>
        )}

        {ingestError && (
          <div className="mt-3 p-3 rounded-xl text-xs border bg-rose-50 border-rose-200 text-rose-700 flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{ingestError}</span>
            </div>
            <button
              type="button"
              onClick={() => setIngestError(null)}
              className="text-rose-600 hover:text-rose-900 font-bold ml-3 cursor-pointer"
            >
              ✕
            </button>
          </div>
        )}
      </div>

      {/* Tab Switcher + Live Stream Tables */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center space-x-2">
            <button
              onClick={() => setLogTab('web')}
              className={`inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                logTab === 'web'
                  ? 'bg-blue-600 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>HTTP & Web Security Events ({secEvents.length})</span>
            </button>
            <button
              onClick={() => setLogTab('audit')}
              className={`inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                logTab === 'audit'
                  ? 'bg-blue-600 text-white'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              <span>System Audit Logs ({filteredLogs.length})</span>
            </button>
          </div>

          <div className="flex items-center space-x-2.5">
            {logTab === 'audit' && (
              <select
                value={filterLevel}
                onChange={(e) => setFilterLevel(e.target.value)}
                className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-1.5 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                <option value="ALL">All Levels</option>
                <option value="INFO">INFO</option>
                <option value="WARNING">WARNING</option>
                <option value="ERROR">ERROR</option>
              </select>
            )}

            <button
              onClick={loadLogs}
              className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
              title="Refresh Logs"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
          {logTab === 'web' ? (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase font-semibold sticky top-0 border-b border-slate-200">
                <tr>
                  <th className="py-3 px-4">Time</th>
                  <th className="py-3 px-4">Source / IP</th>
                  <th className="py-3 px-4">Endpoint</th>
                  <th className="py-3 px-4">Classification</th>
                  <th className="py-3 px-4">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {secEvents.length > 0 ? (
                  secEvents.map((ev, idx) => {
                    const method = ev.method || ev.http_method || 'GET';
                    const statusCode = ev.status_code ?? ev.http_status;
                    const isThreat = Boolean(ev.is_suspicious ?? ev.is_threat);
                    const indicator = ev.threat_indicator || ev.threat_type || ev.event_type || 'NORMAL';
                    const latencyMs = ev.response_time_ms ?? ev.detection_latency_ms;
                    return (
                      <tr key={ev.id || idx} className="hover:bg-slate-50">
                        <td className="py-2.5 px-4 text-slate-500 font-mono whitespace-nowrap">
                          {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '--:--'}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-800 whitespace-nowrap">
                          {ev.src_ip} <span className="text-slate-400">({ev.event_source || 'WEB_APPLICATION'})</span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 max-w-md truncate" title={ev.endpoint || '/'}>
                          <span className="font-semibold">{method}</span> {ev.endpoint || '/'}
                          {statusCode ? ` -> ${statusCode}` : ''}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                              isThreat
                                ? 'bg-rose-50 text-rose-700 border border-rose-200'
                                : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            }`}
                          >
                            {indicator}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-slate-600 font-mono whitespace-nowrap">
                          {latencyMs !== null && latencyMs !== undefined ? `${latencyMs} ms` : '--'}
                        </td>
                      </tr>
                    );
                  })
                ) : (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-slate-500">
                      {loading ? 'Loading HTTP security events...' : 'No web application security events recorded yet.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase font-semibold sticky top-0 border-b border-slate-200">
                <tr>
                  <th className="py-3 px-4">Time</th>
                  <th className="py-3 px-4">Level</th>
                  <th className="py-3 px-4">Source</th>
                  <th className="py-3 px-4">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredLogs.length > 0 ? (
                  filteredLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50">
                      <td className="py-2.5 px-4 text-slate-500 font-mono whitespace-nowrap">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td className="py-2.5 px-4">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                            log.level === 'ERROR'
                              ? 'bg-rose-50 text-rose-700'
                              : log.level === 'WARNING'
                              ? 'bg-amber-50 text-amber-700'
                              : 'bg-blue-50 text-blue-700'
                          }`}
                        >
                          {log.level}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 text-slate-800 font-semibold whitespace-nowrap">
                        {log.source}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600 font-mono break-all">
                        {log.message}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4} className="py-10 text-center text-slate-500">
                      {loading ? 'Loading logs...' : 'No logs recorded.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
