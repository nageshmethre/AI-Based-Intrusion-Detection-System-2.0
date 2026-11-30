import React, { useState, useEffect } from 'react';
import {
  Save,
  Play,
  Square,
  Shield,
  CheckCircle,
  Network,
  Sliders,
  Info
} from 'lucide-react';
import { fetchSettings, updateSettings } from '../services/api';

export default function SettingsPage({ onInterfaceChanged }) {
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saveMsg, setSaveMsg] = useState('');
  const [switchingIface, setSwitchingIface] = useState(false);
  const [formData, setFormData] = useState({
    network_interface: 'DEFAULT',
    flow_timeout: 5.0,
    ml_alert_confidence_threshold: 0.80,
    ml_probability_margin_threshold: 0.25,
    anomaly_threshold: 0.65,
    port_scan_threshold: 15,
  });

  const loadSettings = async () => {
    try {
      const res = await fetchSettings();
      setSettings(res);
      setFormData({
        network_interface: res.network_interface || 'DEFAULT',
        flow_timeout: res.flow_timeout || 5.0,
        ml_alert_confidence_threshold: res.ml_alert_confidence_threshold || 0.80,
        ml_probability_margin_threshold: res.ml_probability_margin_threshold || 0.25,
        anomaly_threshold: res.anomaly_threshold || 0.65,
        port_scan_threshold: res.port_scan_threshold || 15,
      });
      if (onInterfaceChanged && res.interface_display) {
        onInterfaceChanged(res.interface_display);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const handleSave = async (e) => {
    e?.preventDefault();
    try {
      await updateSettings(formData);
      setSaveMsg('Settings saved successfully!');
      await loadSettings();
      setTimeout(() => setSaveMsg(''), 4000);
    } catch (err) {
      console.error(err);
      alert('Failed to update settings');
    }
  };

  const handleQuickSwitch = async (targetIfaceId) => {
    setSwitchingIface(true);
    try {
      await updateSettings({ network_interface: targetIfaceId });
      setSaveMsg(`Switched adapter to ${targetIfaceId === 'DEFAULT' ? 'Default Wi-Fi/Ethernet' : targetIfaceId}`);
      await loadSettings();
      setTimeout(() => setSaveMsg(''), 4000);
    } catch (err) {
      console.error(err);
      alert('Failed to switch interface');
    } finally {
      setSwitchingIface(false);
    }
  };

  const handleToggleSniffer = async (start) => {
    try {
      await updateSettings({ sniffer_running: start });
      await loadSettings();
    } catch (err) {
      console.error(err);
      alert('Failed to toggle sniffer');
    }
  };

  if (loading && !settings) {
    return <div className="p-8 text-center text-slate-500">Loading settings...</div>;
  }

  const isSnifferRunning = settings?.sniffer_status?.is_running;
  const activeDisplay = settings?.interface_display || settings?.network_interface || 'DEFAULT';
  const availableInterfaces = settings?.available_interfaces || [];
  const loopbackIface = availableInterfaces.find((i) => i.is_loopback || i.id?.toLowerCase().includes('loopback') || i.name?.toLowerCase().includes('loopback'));
  const defaultIface = availableInterfaces.find((i) => i.is_default);

  return (
    <div className="max-w-4xl space-y-5">
      {/* Capture Engine Card */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-100">
          <div>
            <h3 className="text-base font-bold text-slate-900 flex items-center">
              <Shield className="w-5 h-5 text-blue-600 mr-2" />
              Packet Capture Service
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Controls the background network sniffer and flow inspector.
            </p>
          </div>

          <div className="flex items-center space-x-3">
            <span
              className={`px-3 py-1 rounded-full text-xs font-semibold ${
                isSnifferRunning
                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                  : 'bg-rose-50 text-rose-700 border border-rose-200'
              }`}
            >
              {isSnifferRunning ? 'Active' : 'Stopped'}
            </span>

            {isSnifferRunning ? (
              <button
                onClick={() => handleToggleSniffer(false)}
                className="flex items-center space-x-1.5 px-3.5 py-2 bg-rose-600 hover:bg-rose-700 text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer"
              >
                <Square className="w-3.5 h-3.5" />
                <span>Stop Monitor</span>
              </button>
            ) : (
              <button
                onClick={() => handleToggleSniffer(true)}
                className="flex items-center space-x-1.5 px-3.5 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl text-xs font-semibold transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Start Monitor</span>
              </button>
            )}
          </div>
        </div>

        {/* Active Adapter Box */}
        <div className="bg-slate-50 rounded-xl p-4 border border-slate-200 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-blue-50 rounded-lg text-blue-600 border border-blue-200">
              <Network className="w-5 h-5" />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-500">Active Adapter</div>
              <div className="text-sm font-bold text-slate-900 font-mono mt-0.5">
                {activeDisplay}
              </div>
            </div>
          </div>

          <div className="flex items-center space-x-2">
            <button
              type="button"
              disabled={switchingIface}
              onClick={() => handleQuickSwitch('DEFAULT')}
              className="px-3 py-1.5 bg-white hover:bg-slate-100 text-slate-700 rounded-lg text-xs font-semibold border border-slate-200 transition cursor-pointer"
            >
              Default Wi-Fi
            </button>
            {loopbackIface && (
              <button
                type="button"
                disabled={switchingIface}
                onClick={() => handleQuickSwitch(loopbackIface.id)}
                className="px-3 py-1.5 bg-amber-50 hover:bg-amber-100 text-amber-700 rounded-lg text-xs font-semibold border border-amber-200 transition cursor-pointer"
              >
                Loopback (Local)
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Configuration Form */}
      <form onSubmit={handleSave} className="bg-white border border-slate-200 rounded-2xl p-6 shadow-xs space-y-5">
        <div className="flex items-center justify-between border-b border-slate-100 pb-3">
          <h3 className="text-base font-bold text-slate-900 flex items-center">
            <Sliders className="w-4 h-4 text-blue-600 mr-2" />
            Detection Sensitivity & Adapter
          </h3>
        </div>

        <div className="space-y-2">
          <label className="block text-xs font-semibold text-slate-700">
            Network Interface
          </label>
          <select
            value={formData.network_interface}
            onChange={(e) => setFormData({ ...formData, network_interface: e.target.value })}
            className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500 font-mono"
          >
            <option value="DEFAULT">
              [DEFAULT] Primary Adapter {defaultIface ? `(${defaultIface.name} - ${defaultIface.ip})` : ''}
            </option>
            {availableInterfaces.map((iface) => (
              <option key={iface.id} value={iface.id}>
                {iface.name} - {iface.description} {iface.ip !== '0.0.0.0' ? `(${iface.ip})` : ''}
              </option>
            ))}
          </select>
          <p className="text-xs text-slate-500 flex items-start space-x-1.5">
            <Info className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
            <span>
              Use Default Adapter for Wi-Fi/internet monitoring, or Loopback for localhost testing.
            </span>
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
          <div className="space-y-2 bg-slate-50 p-4 rounded-xl border border-slate-200">
            <div className="flex justify-between text-xs">
              <span className="font-semibold text-slate-800">AI Alert Confidence</span>
              <span className="font-mono text-blue-600 font-bold">{formData.ml_alert_confidence_threshold.toFixed(2)}</span>
            </div>
            <input
              type="range"
              min="0.50"
              max="0.99"
              step="0.05"
              value={formData.ml_alert_confidence_threshold}
              onChange={(e) => setFormData({ ...formData, ml_alert_confidence_threshold: parseFloat(e.target.value) })}
              className="w-full accent-blue-600 cursor-pointer"
            />
            <p className="text-xs text-slate-500">
              Minimum AI confidence required to raise an alert (recommended &ge; 0.80).
            </p>
          </div>

          <div className="space-y-2 bg-slate-50 p-4 rounded-xl border border-slate-200">
            <div className="flex justify-between text-xs">
              <span className="font-semibold text-slate-800">Probability Margin</span>
              <span className="font-mono text-blue-600 font-bold">{formData.ml_probability_margin_threshold.toFixed(2)}</span>
            </div>
            <input
              type="range"
              min="0.05"
              max="0.50"
              step="0.05"
              value={formData.ml_probability_margin_threshold}
              onChange={(e) => setFormData({ ...formData, ml_probability_margin_threshold: parseFloat(e.target.value) })}
              className="w-full accent-blue-600 cursor-pointer"
            />
            <p className="text-xs text-slate-500">
              Difference needed between attack probability and normal traffic score.
            </p>
          </div>

          <div className="space-y-2 bg-slate-50 p-4 rounded-xl border border-slate-200">
            <div className="flex justify-between text-xs">
              <span className="font-semibold text-slate-800">Flow Timeout</span>
              <span className="font-mono text-blue-600 font-bold">{formData.flow_timeout}s</span>
            </div>
            <input
              type="range"
              min="1.0"
              max="30.0"
              step="0.5"
              value={formData.flow_timeout}
              onChange={(e) => setFormData({ ...formData, flow_timeout: parseFloat(e.target.value) })}
              className="w-full accent-blue-600 cursor-pointer"
            />
            <p className="text-xs text-slate-500">
              Idle seconds before an active flow is evaluated.
            </p>
          </div>

          <div className="space-y-2 bg-slate-50 p-4 rounded-xl border border-slate-200">
            <div className="flex justify-between text-xs">
              <span className="font-semibold text-slate-800">Port Scan Threshold</span>
              <span className="font-mono text-blue-600 font-bold">{formData.port_scan_threshold} ports</span>
            </div>
            <input
              type="range"
              min="5"
              max="50"
              step="1"
              value={formData.port_scan_threshold}
              onChange={(e) => setFormData({ ...formData, port_scan_threshold: parseInt(e.target.value) })}
              className="w-full accent-blue-600 cursor-pointer"
            />
            <p className="text-xs text-slate-500">
              Distinct ports probed in 5 seconds before flagging a scan.
            </p>
          </div>
        </div>

        <div className="flex items-center justify-between pt-3 border-t border-slate-100">
          {saveMsg && (
            <div className="flex items-center text-xs text-emerald-600 font-semibold">
              <CheckCircle className="w-4 h-4 mr-1.5" />
              <span>{saveMsg}</span>
            </div>
          )}
          <button
            type="submit"
            className="ml-auto flex items-center space-x-2 px-5 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-colors cursor-pointer"
          >
            <Save className="w-4 h-4" />
            <span>Save Changes</span>
          </button>
        </div>
      </form>
    </div>
  );
}
