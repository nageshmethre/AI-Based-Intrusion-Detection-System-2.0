import React, { useState, useEffect } from 'react';
import {
  Crosshair,
  Search,
  Server,
  Activity,
  Play,
  CheckCircle2,
  AlertTriangle,
  RefreshCw
} from 'lucide-react';
import {
  runHostDiscovery,
  runPortScan,
  fetchScanHistory,
  fetchDiscoveredHosts
} from '../services/api';

const DEFAULT_TARGET_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
  1433, 1521, 3306, 3389, 5432, 8000, 8080, 8443
];

export default function NetworkScanner() {
  const [activeTab, setActiveTab] = useState('port-scan');
  const [portTargetIp, setPortTargetIp] = useState('127.0.0.1');
  const [isScanningPorts, setIsScanningPorts] = useState(false);
  const [portScanResult, setPortScanResult] = useState(null);
  const [subnetTarget, setSubnetTarget] = useState('172.20.10.0/28');
  const [isDiscoveringHosts, setIsDiscoveringHosts] = useState(false);
  const [discoveryResult, setDiscoveryResult] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [discoveredHosts, setDiscoveredHosts] = useState([]);
  const [errorMsg, setErrorMsg] = useState(null);

  const loadHistory = async () => {
    try {
      const hist = await fetchScanHistory(20);
      setScanHistory(hist);
      const hosts = await fetchDiscoveredHosts(30);
      setDiscoveredHosts(hosts);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleRunPortScan = async () => {
    if (!portTargetIp.trim()) return;
    setIsScanningPorts(true);
    setErrorMsg(null);
    setPortScanResult(null);

    try {
      const res = await runPortScan(portTargetIp.trim(), DEFAULT_TARGET_PORTS, 15);
      setPortScanResult(res);
      loadHistory();
    } catch (err) {
      setErrorMsg(err.message || 'Port scan failed');
    } finally {
      setIsScanningPorts(false);
    }
  };

  const handleRunHostDiscovery = async () => {
    if (!subnetTarget.trim()) return;
    setIsDiscoveringHosts(true);
    setErrorMsg(null);
    setDiscoveryResult(null);

    try {
      const res = await runHostDiscovery(subnetTarget.trim(), 20);
      setDiscoveryResult(res);
      loadHistory();
    } catch (err) {
      setErrorMsg(err.message || 'Subnet discovery failed');
    } finally {
      setIsDiscoveringHosts(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="bg-white border border-slate-200 p-4 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-3 shadow-xs">
        <div className="flex items-center space-x-3">
          <div className="p-2.5 bg-blue-50 text-blue-600 border border-blue-200 rounded-xl">
            <Crosshair className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-bold text-slate-900">
              Network Port & Host Scanner
            </h2>
            <p className="text-xs text-slate-500">
              Verify open services and active local hosts on authorized networks
            </p>
          </div>
        </div>

        <div className="flex items-center space-x-1 bg-slate-100 p-1 rounded-xl border border-slate-200">
          <button
            onClick={() => setActiveTab('port-scan')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
              activeTab === 'port-scan'
                ? 'bg-white text-blue-700 shadow-2xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Port Scan
          </button>
          <button
            onClick={() => setActiveTab('host-discovery')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
              activeTab === 'host-discovery'
                ? 'bg-white text-blue-700 shadow-2xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Host Sweep
          </button>
          <button
            onClick={() => setActiveTab('history')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all cursor-pointer ${
              activeTab === 'history'
                ? 'bg-white text-blue-700 shadow-2xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            History ({scanHistory.length})
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="bg-rose-50 border border-rose-200 p-3 rounded-xl text-xs text-rose-700 flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Tab 1: Port Scan */}
      {activeTab === 'port-scan' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center">
              <Server className="w-4 h-4 mr-2 text-blue-600" />
              Scan Host Ports
            </h3>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3">
              <input
                type="text"
                value={portTargetIp}
                onChange={(e) => setPortTargetIp(e.target.value)}
                placeholder="e.g. 127.0.0.1"
                className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                disabled={isScanningPorts}
              />

              <div className="flex items-center space-x-2">
                <button
                  onClick={() => setPortTargetIp('127.0.0.1')}
                  className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 rounded-lg font-medium cursor-pointer"
                >
                  Localhost
                </button>
                <button
                  onClick={handleRunPortScan}
                  disabled={isScanningPorts || !portTargetIp.trim()}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold flex items-center cursor-pointer"
                >
                  {isScanningPorts ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                      Scanning...
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 mr-1.5" />
                      Run Scan
                    </>
                  )}
                </button>
              </div>
            </div>
          </div>

          {portScanResult && (
            <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-2">
                <div>
                  <h4 className="text-sm font-bold text-slate-900">
                    Scan Results: {portScanResult.target}
                  </h4>
                  <p className="text-xs text-slate-500">
                    {portScanResult.open_ports_count} open, {portScanResult.closed_ports_count} closed ({portScanResult.duration_seconds}s)
                  </p>
                </div>
              </div>

              {portScanResult.open_ports?.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2 px-3">Port</th>
                        <th className="py-2 px-3">Status</th>
                        <th className="py-2 px-3">Service</th>
                        <th className="py-2 px-3">Latency</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {portScanResult.open_ports.map((p, idx) => (
                        <tr key={idx}>
                          <td className="py-2 px-3 font-mono font-bold text-slate-900">{p.port}/TCP</td>
                          <td className="py-2 px-3">
                            <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                              OPEN
                            </span>
                          </td>
                          <td className="py-2 px-3 text-slate-700 font-medium">{p.service}</td>
                          <td className="py-2 px-3 text-slate-500">{p.latency_ms} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-6 text-center text-xs text-slate-500">
                  <CheckCircle2 className="w-6 h-6 mx-auto mb-1 text-slate-400" />
                  No open ports detected.
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab 2: Host Discovery */}
      {activeTab === 'host-discovery' && (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center">
              <Activity className="w-4 h-4 mr-2 text-blue-600" />
              Discover Active Devices in Subnet
            </h3>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3">
              <input
                type="text"
                value={subnetTarget}
                onChange={(e) => setSubnetTarget(e.target.value)}
                placeholder="e.g. 127.0.0.1/32"
                className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                disabled={isDiscoveringHosts}
              />

              <div className="flex items-center space-x-2">
                <button
                  onClick={() => setSubnetTarget('127.0.0.1/32')}
                  className="px-3 py-2 bg-slate-100 hover:bg-slate-200 text-xs text-slate-700 rounded-lg font-medium cursor-pointer"
                >
                  Loopback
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
              <h4 className="text-sm font-bold text-slate-900">
                Active Devices ({discoveryResult.hosts_found} found)
              </h4>

              {discoveryResult.hosts?.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="py-2 px-3">IP Address</th>
                        <th className="py-2 px-3">Status</th>
                        <th className="py-2 px-3">Hostname</th>
                        <th className="py-2 px-3">Latency</th>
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
                          <td className="py-2 px-3 text-slate-500">{h.latency_ms} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-slate-500 py-4 text-center">No hosts responded.</p>
              )}
            </div>
          )}
        </div>
      )}

      {/* Tab 3: History */}
      {activeTab === 'history' && (
        <div className="bg-white border border-slate-200 p-5 rounded-2xl shadow-xs space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-bold text-slate-900">Recent Scan History</h4>
            <button onClick={loadHistory} className="text-xs text-blue-600 font-semibold flex items-center cursor-pointer">
              <RefreshCw className="w-3.5 h-3.5 mr-1" />
              Refresh
            </button>
          </div>

          {scanHistory.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                  <tr>
                    <th className="py-2 px-3">Time</th>
                    <th className="py-2 px-3">Target</th>
                    <th className="py-2 px-3">Type</th>
                    <th className="py-2 px-3">Open Ports</th>
                    <th className="py-2 px-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {scanHistory.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2 px-3 text-slate-500">{new Date(s.timestamp).toLocaleString()}</td>
                      <td className="py-2 px-3 font-mono font-semibold text-slate-900">{s.target}</td>
                      <td className="py-2 px-3 text-blue-600 font-medium">{s.scan_type}</td>
                      <td className="py-2 px-3 font-semibold text-emerald-600">{s.open_ports_count}</td>
                      <td className="py-2 px-3">
                        <span className="px-2 py-0.5 rounded-full text-[11px] bg-emerald-50 text-emerald-700 font-semibold">
                          {s.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-xs text-slate-500 text-center py-6">No scans recorded yet.</p>
          )}
        </div>
      )}
    </div>
  );
}
