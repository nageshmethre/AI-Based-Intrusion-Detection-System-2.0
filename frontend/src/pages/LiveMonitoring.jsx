import React, { useState, useEffect } from 'react';
import {
  Activity,
  Search,
  Pause,
  Play,
  Trash2,
  ShieldCheck,
  AlertTriangle,
  Info,
  X
} from 'lucide-react';
import { fetchMonitoringEvents } from '../services/api';

export default function LiveMonitoring({ liveEvents = [] }) {
  const [events, setEvents] = useState([]);
  const [filterProto, setFilterProto] = useState('ALL');
  const [filterMalicious, setFilterMalicious] = useState('ALL');
  const [isPaused, setIsPaused] = useState(false);
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    fetchMonitoringEvents(50, 0).then((res) => {
      if (res?.items) setEvents(res.items);
    }).catch(console.error);
  }, []);

  useEffect(() => {
    if (isPaused || !liveEvents.length) return;
    const latest = liveEvents[0];
    setEvents((prev) => {
      if (prev.some((e) => e.id === latest.id)) return prev;
      return [latest, ...prev.slice(0, 199)];
    });
  }, [liveEvents, isPaused]);

  const filteredEvents = events.filter((e) => {
    if (filterProto !== 'ALL' && e.protocol !== filterProto) return false;
    if (filterMalicious === 'MALICIOUS' && !e.is_malicious) return false;
    if (filterMalicious === 'BENIGN' && e.is_malicious) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matchSrc = (e.src_ip || '').toLowerCase().includes(q);
      const matchDst = (e.dst_ip || '').toLowerCase().includes(q);
      const matchPred = (e.prediction || '').toLowerCase().includes(q);
      if (!matchSrc && !matchDst && !matchPred) return false;
    }
    return true;
  });

  return (
    <div className="space-y-4">
      {/* Controls Bar */}
      <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search IP or prediction..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-slate-50 border border-slate-200 text-xs rounded-lg pl-9 pr-3 py-2 text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500 w-56"
            />
          </div>

          <select
            value={filterProto}
            onChange={(e) => setFilterProto(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>

          <select
            value={filterMalicious}
            onChange={(e) => setFilterMalicious(e.target.value)}
            className="bg-slate-50 border border-slate-200 text-xs font-medium rounded-lg px-3 py-2 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          >
            <option value="ALL">All Classifications</option>
            <option value="MALICIOUS">Threats Only</option>
            <option value="BENIGN">Normal Only</option>
          </select>
        </div>

        <div className="flex items-center space-x-2.5">
          <button
            onClick={() => setIsPaused(!isPaused)}
            className={`flex items-center space-x-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
              isPaused
                ? 'bg-amber-50 text-amber-700 border-amber-200 hover:bg-amber-100'
                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
            }`}
          >
            {isPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
            <span>{isPaused ? 'Resume Feed' : 'Pause Feed'}</span>
          </button>

          <button
            onClick={() => setEvents([])}
            className="flex items-center space-x-1.5 px-3 py-2 bg-white text-slate-600 border border-slate-200 hover:bg-slate-50 rounded-lg text-xs font-semibold transition-colors cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      {/* Real-time Events Table */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-xs overflow-hidden">
        <div className="p-4 border-b border-slate-100 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Activity className="w-4 h-4 text-blue-600" />
            <h3 className="text-sm font-bold text-slate-900">
              Live Network Flow Stream
            </h3>
          </div>
          <span className="text-xs text-slate-500">
            Showing {filteredEvents.length} recent flows
          </span>
        </div>

        <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 text-slate-500 uppercase tracking-wider font-semibold sticky top-0 z-10 border-b border-slate-200">
              <tr>
                <th className="py-3 px-3 whitespace-nowrap">Time</th>
                <th className="py-3 px-3 whitespace-nowrap">Source</th>
                <th className="py-3 px-3 whitespace-nowrap">Destination</th>
                <th className="py-3 px-2.5 whitespace-nowrap">Proto</th>
                <th className="py-3 px-3 whitespace-nowrap">Size</th>
                <th className="py-3 px-3 whitespace-nowrap">AI Verdict</th>
                <th className="py-3 px-2.5 whitespace-nowrap">Conf.</th>
                <th className="py-3 px-3 whitespace-nowrap">Status</th>
                <th className="py-3 px-3 text-right whitespace-nowrap">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredEvents.length > 0 ? (
                filteredEvents.map((event) => (
                  <tr
                    key={event.id || `${event.src_ip}-${event.timestamp}`}
                    className="hover:bg-slate-50 cursor-pointer transition-colors"
                    onClick={() => setSelectedFlow(event)}
                  >
                    <td className="py-2.5 px-3 font-mono text-slate-500 whitespace-nowrap">
                      {new Date(event.timestamp).toLocaleTimeString([], { hour12: false })}
                    </td>
                    <td
                      className="py-2.5 px-3 font-mono text-slate-800 max-w-[165px] truncate"
                      title={`${event.src_ip}:${event.src_port || 0}`}
                    >
                      {event.src_ip}:{event.src_port || 0}
                    </td>
                    <td
                      className="py-2.5 px-3 font-mono text-slate-600 max-w-[165px] truncate"
                      title={`${event.dst_ip}:${event.dst_port || 0}`}
                    >
                      {event.dst_ip}:{event.dst_port || 0}
                    </td>
                    <td className="py-2.5 px-2.5 font-semibold text-slate-700 whitespace-nowrap">
                      {event.protocol}
                    </td>
                    <td className="py-2.5 px-3 text-slate-500 font-mono whitespace-nowrap">
                      {event.total_packets || 0} pkts ({((event.total_bytes || 0) / 1024).toFixed(1)} KB)
                    </td>
                    <td className="py-2.5 px-3 font-semibold whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                          event.is_malicious
                            ? 'bg-rose-50 text-rose-700 border border-rose-200'
                            : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        }`}
                      >
                        {event.is_malicious ? (event.prediction || 'Threat') : 'Normal'}
                      </span>
                    </td>
                    <td className="py-2.5 px-2.5 font-mono font-semibold text-slate-800 whitespace-nowrap">
                      {((event.confidence || 0) * 100).toFixed(0)}%
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {event.is_malicious ? (
                        <span className="inline-flex items-center text-rose-600 text-xs font-medium">
                          <AlertTriangle className="w-3.5 h-3.5 mr-1 flex-shrink-0" />
                          Threat
                        </span>
                      ) : (
                        <span className="inline-flex items-center text-emerald-600 text-xs font-medium">
                          <ShieldCheck className="w-3.5 h-3.5 mr-1 flex-shrink-0" />
                          Safe
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedFlow(event);
                        }}
                        className="text-blue-600 hover:text-blue-700 font-semibold text-xs cursor-pointer"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={9} className="py-12 text-center text-slate-500">
                    No matching network flow events found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Flow Details Modal */}
      {selectedFlow && (
        <div className="fixed inset-0 bg-slate-900/50 backdrop-blur-xs z-50 flex items-center justify-center p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-2xl w-full p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3">
              <div className="flex items-center space-x-2">
                <Info className="w-5 h-5 text-blue-600" />
                <h3 className="text-base font-bold text-slate-900">
                  Network Flow Telemetry Details
                </h3>
              </div>
              <button
                onClick={() => setSelectedFlow(null)}
                className="text-slate-400 hover:text-slate-700 p-1 rounded-lg hover:bg-slate-100 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Source Endpoint</span>
                <span className="font-mono font-bold text-slate-900">{selectedFlow.src_ip}:{selectedFlow.src_port}</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Destination Endpoint</span>
                <span className="font-mono font-bold text-slate-900">{selectedFlow.dst_ip}:{selectedFlow.dst_port}</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Protocol</span>
                <span className="font-bold text-slate-900">{selectedFlow.protocol}</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">AI Classification</span>
                <span className={`font-bold ${selectedFlow.is_malicious ? 'text-rose-600' : 'text-emerald-600'}`}>
                  {selectedFlow.prediction}
                </span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Confidence</span>
                <span className="font-mono font-bold text-slate-900">
                  {((selectedFlow.confidence || 0) * 100).toFixed(2)}%
                </span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Severity</span>
                <span className="font-bold text-amber-600">{selectedFlow.severity || 'INFO'}</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Packets</span>
                <span className="font-mono font-bold text-slate-900">{selectedFlow.total_packets || 0}</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Bytes</span>
                <span className="font-mono font-bold text-slate-900">{selectedFlow.total_bytes || 0} B</span>
              </div>
              <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                <span className="text-slate-500 block mb-0.5">Duration</span>
                <span className="font-mono font-bold text-slate-900">{((selectedFlow.flow_duration_us || 0) / 1000).toFixed(2)} ms</span>
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setSelectedFlow(null)}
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
