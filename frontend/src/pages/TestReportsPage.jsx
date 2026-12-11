import React, { useState, useEffect } from 'react';
import {
  FileCheck2,
  Search,
  Download,
  FileText,
  CheckCircle2,
  XCircle,
  Clock,
  Eye,
  X,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal
} from 'lucide-react';
import {
  fetchTestReports,
  getTestReportsCsvUrl,
  getTestReportsHtmlUrl,
  fetchResolutionReports,
  getResolutionReportsCsvUrl,
  getResolutionReportsHtmlUrl
} from '../services/api';

export default function TestReportsPage({ liveTestUpdates = [], liveResolutionReports = [] }) {
  const [reportTab, setReportTab] = useState('ai-resolution');
  const [reportsData, setReportsData] = useState({ total: 0, passed: 0, failed: 0, items: [] });
  const [resolutionData, setResolutionData] = useState({ total: 0, items: [] });
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [resultFilter, setResultFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [selectedReport, setSelectedReport] = useState(null);
  const [selectedResolution, setSelectedResolution] = useState(null);

  const loadReports = async () => {
    setLoading(true);
    try {
      const [testRes, resReports] = await Promise.all([
        fetchTestReports({
          finalResult: resultFilter,
          category: categoryFilter,
          search: searchQuery
        }),
        fetchResolutionReports(60).catch(() => ({ total: 0, items: [] }))
      ]);
      setReportsData(testRes);
      setResolutionData(resReports);
    } catch (e) {
      console.error('Failed to fetch security test reports', e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, [resultFilter, categoryFilter]);

  useEffect(() => {
    if (!liveResolutionReports.length) return;
    setResolutionData((prev) => {
      const incoming = liveResolutionReports[0];
      const existing = prev.items || [];
      if (existing.some((r) => r.report_id === incoming.report_id)) return prev;
      return { total: (prev.total || 0) + 1, items: [incoming, ...existing].slice(0, 60) };
    });
  }, [liveResolutionReports]);

  useEffect(() => {
    if (!liveTestUpdates.length) return;
    const latest = liveTestUpdates[0];
    if (latest?.status === 'COMPLETED' || latest?.status === 'FAILED') {
      loadReports();
    }
  }, [liveTestUpdates]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    loadReports();
  };

  const categories = ['ALL', ...Array.from(new Set((reportsData.items || []).map((i) => i.category).filter(Boolean)))];

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* Sub-tab Switcher */}
      <div className="flex flex-wrap items-center gap-2 bg-white border border-slate-200 p-2 rounded-2xl shadow-xs">
        <button
          onClick={() => setReportTab('ai-resolution')}
          className={`inline-flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-colors cursor-pointer ${
            reportTab === 'ai-resolution'
              ? 'bg-blue-600 text-white shadow-xs'
              : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <ShieldCheck className="w-4 h-4" />
          <span>AI Auto-Solve Resolution Reports ({resolutionData.total ?? resolutionData.items?.length ?? 0})</span>
        </button>

        <button
          onClick={() => setReportTab('attack-lab')}
          className={`inline-flex items-center space-x-2 px-4 py-2 rounded-xl text-xs font-bold transition-colors cursor-pointer ${
            reportTab === 'attack-lab'
              ? 'bg-blue-600 text-white shadow-xs'
              : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <FileCheck2 className="w-4 h-4" />
          <span>Attack Demo Test Reports ({reportsData.total ?? 0})</span>
        </button>
      </div>

      {reportTab === 'ai-resolution' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-center space-x-3.5">
              <div className="w-11 h-11 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center text-emerald-600 flex-shrink-0">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-900">
                  AI Threat &amp; Port Exposure Resolution Reports
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Autonomous resolutions for both real-time threats and IP open-port exposure audits across Windows, macOS &amp; Linux
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                onClick={loadReports}
                className="p-2 text-slate-500 hover:text-slate-900 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-xl cursor-pointer"
                title="Refresh Reports"
              >
                <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
              </button>
              <a
                href={getResolutionReportsCsvUrl()}
                download
                className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-xl text-xs font-semibold"
              >
                <Download className="w-3.5 h-3.5" />
                <span>CSV Export</span>
              </a>
              <a
                href={getResolutionReportsHtmlUrl()}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Print / PDF Report</span>
              </a>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                  <tr>
                    <th className="py-3 px-4">Report ID</th>
                    <th className="py-3 px-4">Condition &amp; IP</th>
                    <th className="py-3 px-4">OS / Ports</th>
                    <th className="py-3 px-4">Verdict</th>
                    <th className="py-3 px-4">AI Action Taken</th>
                    <th className="py-3 px-4 text-right">OS Commands</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {resolutionData.items?.length > 0 ? (
                    resolutionData.items.map((rep) => (
                      <tr key={rep.report_id} className="hover:bg-slate-50/80 transition-colors">
                        <td className="py-3 px-4 font-mono font-bold text-slate-900 whitespace-nowrap">
                          <div>{rep.report_id}</div>
                          <div className="text-[10px] text-slate-400 font-normal">
                            {rep.timestamp ? new Date(rep.timestamp).toLocaleString() : '--'}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="font-semibold text-slate-900">{rep.threat_category}</div>
                          <div className="text-[11px] font-mono text-slate-500">
                            Target: {rep.target_ip} {rep.src_ip && rep.src_ip !== rep.target_ip ? `← ${rep.src_ip}` : ''}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <span className="font-semibold text-slate-800">{rep.os_platform}</span>
                          <div className="text-[11px] text-slate-500">
                            {rep.condition_type === 'IP_SCAN_EXPOSURE'
                              ? `${rep.open_ports_count} open port(s) | Score: ${rep.safety_score ?? 'N/A'}/100`
                              : rep.condition_type}
                          </div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold border ${
                            rep.ip_verdict === 'IN DANGER'
                              ? 'bg-rose-50 text-rose-700 border-rose-200'
                              : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          }`}>
                            {rep.ip_verdict}
                          </span>
                          <div className="text-[10px] text-slate-500 mt-0.5">{rep.resolution_status}</div>
                        </td>
                        <td className="py-3 px-4 max-w-sm text-slate-700">
                          {rep.ai_action_taken}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <button
                            onClick={() => setSelectedResolution(rep)}
                            className="inline-flex items-center space-x-1 px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 rounded-lg text-xs font-semibold cursor-pointer"
                          >
                            <Terminal className="w-3.5 h-3.5" />
                            <span>Inspect</span>
                          </button>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={6} className="py-12 text-center text-slate-500">
                        {loading ? 'Loading AI resolution reports...' : 'No AI resolution reports yet. Scan an IP in Port Scanner or solve an alert in Threat Alerts.'}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {reportTab === 'attack-lab' && (
        <>
          {/* Header Banner */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center space-x-3.5">
          <div className="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 flex items-center justify-center text-blue-600 flex-shrink-0">
            <FileCheck2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-900">
              Persistent Security Test Reports
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Saved laboratory test outcomes, real-time detection timelines, expected vs. actual checks, and evidence exports
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center space-x-3 bg-slate-50 border border-slate-200 px-3.5 py-2 rounded-xl text-xs">
            <span>Total: <strong className="text-slate-900">{reportsData.total}</strong></span>
            <span className="border-l border-slate-200 pl-3 text-emerald-700 font-semibold">Passed: {reportsData.passed}</span>
            <span className="border-l border-slate-200 pl-3 text-rose-600 font-semibold">Failed: {reportsData.failed}</span>
          </div>

          <a
            href={getTestReportsCsvUrl()}
            download
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-slate-50 hover:bg-slate-100 border border-slate-200 text-slate-700 rounded-xl text-xs font-semibold"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV Export</span>
          </a>

          <a
            href={getTestReportsHtmlUrl()}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold"
          >
            <FileText className="w-3.5 h-3.5" />
            <span>PDF Report</span>
          </a>
        </div>
      </div>

      {/* Filters & Search Bar */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs flex flex-wrap items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="flex items-center space-x-2 flex-1 min-w-[240px] max-w-md">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search Test ID, scenario, classification..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-9 pr-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
          <button
            type="submit"
            className="px-3.5 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
          >
            Search
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={resultFilter}
            onChange={(e) => setResultFilter(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-xl px-3 py-1.5 text-slate-700"
          >
            <option value="ALL">All Results</option>
            <option value="PASS">PASS Only</option>
            <option value="FAIL">FAIL Only</option>
            <option value="ERROR">ERROR Only</option>
          </select>

          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-xl px-3 py-1.5 text-slate-700"
          >
            {categories.map((cat) => (
              <option key={cat} value={cat}>{cat === 'ALL' ? 'All Categories' : cat}</option>
            ))}
          </select>

          <button
            onClick={loadReports}
            className="p-2 text-slate-500 hover:text-slate-900 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-xl cursor-pointer"
            title="Refresh Reports"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Test Reports Table */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Test ID</th>
                <th className="py-3 px-4">Scenario</th>
                <th className="py-3 px-4">Expected vs Actual</th>
                <th className="py-3 px-4">AI Classification</th>
                <th className="py-3 px-4">Latency</th>
                <th className="py-3 px-4">Defense Status</th>
                <th className="py-3 px-4">Result</th>
                <th className="py-3 px-4 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {reportsData.items?.length > 0 ? (
                reportsData.items.map((rep) => (
                  <tr key={rep.test_id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3 px-4 font-mono font-bold text-slate-900 whitespace-nowrap">
                      <div>{rep.test_id}</div>
                      <div className="text-[10px] text-slate-400 font-normal">
                        {rep.started_at ? new Date(rep.started_at).toLocaleString() : '--'}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900">{rep.scenario_name}</div>
                      <div className="text-[11px] text-slate-500">{rep.processed_events_count} events processed &bull; {rep.duration_ms} ms</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="text-slate-500">{rep.expected_detection}</span>
                      <span className="mx-1 text-slate-400">&rarr;</span>
                      <span className="font-semibold text-slate-900">{rep.actual_detection || rep.status}</span>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-blue-700">{rep.ai_classification || '--'}</div>
                      <div className="text-[10px] text-slate-500">
                        {rep.confidence_score !== null && rep.confidence_score !== undefined
                          ? `${(rep.confidence_score * 100).toFixed(1)}% confidence`
                          : 'Rule / Anomaly score'}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                      {rep.detection_latency_ms} ms
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-50 text-indigo-700 border border-indigo-200">
                        {rep.mitigation_status}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center space-x-1 px-2.5 py-0.5 rounded-full text-[11px] font-bold ${
                          rep.final_result === 'PASS'
                            ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            : rep.final_result === 'FAIL' || rep.final_result === 'ERROR'
                            ? 'bg-rose-50 text-rose-700 border border-rose-200'
                            : 'bg-amber-50 text-amber-700 border border-amber-200'
                        }`}
                      >
                        {rep.final_result === 'PASS' ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3" />}
                        <span>{rep.final_result}</span>
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        onClick={() => setSelectedReport(rep)}
                        className="inline-flex items-center space-x-1 px-2.5 py-1 bg-white hover:bg-blue-50 text-blue-600 border border-slate-200 rounded-lg text-xs font-semibold cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-500">
                    {loading ? 'Loading persistent test reports...' : 'No security test reports found yet. Run a test in Attack Demo Lab to generate reports.'}
                  </td>
                </tr>
              )}
              </tbody>
          </table>
        </div>
      </div>
        </>
      )}

      {/* AI Resolution Report OS Playbook Modal */}
      {selectedResolution && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-2xl w-full max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-slate-100 bg-slate-50 flex items-center justify-between">
              <div>
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-xs font-bold text-blue-600">{selectedResolution.report_id}</span>
                  <span className={`px-2 py-0.5 rounded-full text-[11px] font-bold ${
                    selectedResolution.ip_verdict === 'IN DANGER'
                      ? 'bg-rose-50 text-rose-700 border border-rose-200'
                      : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  }`}>
                    {selectedResolution.ip_verdict}
                  </span>
                </div>
                <h3 className="text-base font-bold text-slate-900 mt-0.5">
                  {selectedResolution.threat_category} &mdash; {selectedResolution.target_ip}
                </h3>
              </div>
              <button
                onClick={() => setSelectedResolution(null)}
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-xl">
                <div className="text-[11px] font-bold uppercase text-slate-500">AI Action Taken</div>
                <p className="text-slate-800 mt-1 leading-relaxed">{selectedResolution.ai_action_taken}</p>
              </div>

              <div className="space-y-2.5">
                <h4 className="font-bold text-slate-900 uppercase tracking-wider">Cross-Platform OS Remediation Commands</h4>
                {['windows', 'macos', 'linux'].map((osKey) => {
                  const val = selectedResolution.os_commands?.[osKey];
                  const cmdList = Array.isArray(val) ? val : val ? [val] : [];
                  if (!cmdList.length) return null;
                  return (
                    <div key={osKey} className="p-3 bg-slate-900 text-slate-100 rounded-xl space-y-1">
                      <div className="text-[10px] font-bold uppercase text-sky-300">{osKey}</div>
                      {cmdList.map((cmd, idx) => (
                        <pre key={idx} className="font-mono text-[11px] whitespace-pre-wrap break-all">{cmd}</pre>
                      ))}
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="p-4 border-t border-slate-100 bg-slate-50 flex items-center justify-between">
              <a
                href={getResolutionReportsHtmlUrl(selectedResolution.report_id)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center space-x-1.5 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Print / Save Resolution PDF</span>
              </a>
              <button
                onClick={() => setSelectedResolution(null)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Detailed Test Report Modal */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 bg-slate-900/50 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-3xl w-full max-h-[90vh] flex flex-col shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-slate-100 bg-slate-50 flex items-center justify-between">
              <div>
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-xs font-bold text-blue-600">{selectedReport.test_id}</span>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-bold ${
                      selectedReport.final_result === 'PASS'
                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        : 'bg-rose-50 text-rose-700 border border-rose-200'
                    }`}
                  >
                    {selectedReport.final_result}
                  </span>
                </div>
                <h3 className="text-base font-bold text-slate-900 mt-0.5">{selectedReport.scenario_name}</h3>
              </div>
              <button
                onClick={() => setSelectedReport(null)}
                className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-5 overflow-y-auto space-y-5 text-xs">
              {/* Metrics Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Expected / Actual</span>
                  <span className="font-bold text-slate-900">{selectedReport.expected_detection} &rarr; {selectedReport.actual_detection}</span>
                </div>
                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Classification</span>
                  <span className="font-bold text-blue-700">{selectedReport.ai_classification}</span>
                </div>
                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Detection Latency</span>
                  <span className="font-bold text-slate-900">{selectedReport.detection_latency_ms} ms</span>
                </div>
                <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Events / Duration</span>
                  <span className="font-bold text-slate-900">{selectedReport.processed_events_count} events / {selectedReport.duration_ms} ms</span>
                </div>
              </div>

              {/* Recommendation */}
              <div className="p-3.5 bg-blue-50 border border-blue-200 rounded-xl space-y-1">
                <div className="font-bold text-blue-900 flex items-center space-x-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  <span>Recommended Defensive Action &amp; Simulated Mitigation</span>
                </div>
                <p className="text-blue-900/90">{selectedReport.mitigation_recommendation}</p>
                <div className="text-[11px] font-semibold text-indigo-700">
                  Mitigation Status: {selectedReport.mitigation_status}
                </div>
              </div>

              {/* Execution Timeline */}
              {selectedReport.timeline && selectedReport.timeline.length > 0 && (
                <div className="space-y-2">
                  <h4 className="font-bold text-slate-900 uppercase tracking-wider flex items-center">
                    <Clock className="w-4 h-4 mr-1.5 text-blue-600" />
                    Test Lifecycle Timeline
                  </h4>
                  <div className="border border-slate-200 rounded-xl divide-y divide-slate-100">
                    {selectedReport.timeline.map((step, idx) => (
                      <div key={idx} className="p-2.5 flex items-start justify-between gap-3">
                        <div>
                          <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-800 font-bold text-[10px] mr-2">
                            {step.stage}
                          </span>
                          <span className="text-slate-700">{step.message}</span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-400 whitespace-nowrap">
                          {step.timestamp ? new Date(step.timestamp).toLocaleTimeString() : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Evidence JSON */}
              {selectedReport.detection_evidence && (
                <div className="space-y-1.5">
                  <h4 className="font-bold text-slate-900 uppercase tracking-wider">Detection Evidence</h4>
                  <pre className="p-3 bg-slate-50 border border-slate-200 rounded-xl font-mono text-[11px] text-slate-700 overflow-x-auto">
                    {JSON.stringify(selectedReport.detection_evidence, null, 2)}
                  </pre>
                </div>
              )}
            </div>

            <div className="p-4 border-t border-slate-100 bg-slate-50 flex items-center justify-between">
              <a
                href={getTestReportsHtmlUrl(selectedReport.test_id)}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center space-x-1.5 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Print / Save Single Report PDF</span>
              </a>
              <button
                onClick={() => setSelectedReport(null)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
