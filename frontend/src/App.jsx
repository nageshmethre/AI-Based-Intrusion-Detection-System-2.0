import React, { useState, useEffect } from 'react';
import SimpleSidebar from './components/SimpleSidebar';
import SimpleHeader from './components/SimpleHeader';
import SecurityOverview from './pages/SecurityOverview';
import ThreatDetection from './pages/ThreatDetection';
import AttackSimulatorPage from './pages/AttackSimulatorPage';
import LMSPortal from './pages/lms/LMSPortal';
import SystemHub from './pages/SystemHub';
import HelpDrawer from './components/HelpDrawer';
import {
  createWebSocketSubscription,
  fetchOverview,
  fetchSettings,
  updateSettings
} from './services/api';

const SYSTEM_SUBTABS = ['monitoring', 'network-scanner', 'ai-model', 'logs', 'settings', 'guide'];

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [systemSubTab, setSystemSubTab] = useState('monitoring');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [wsStatus, setWsStatus] = useState('CONNECTING');
  const [pulseHistory, setPulseHistory] = useState(() => {
    const now = Date.now();
    return Array.from({ length: 15 }, (_, i) => {
      const t = new Date(now - (14 - i) * 1000);
      const base = 48 + Math.floor(Math.sin(i * 0.75) * 20);
      return {
        timestamp: t.toISOString(),
        packets_per_sec: base,
        bytes_per_sec: base * 1280
      };
    });
  });
  const [currentPps, setCurrentPps] = useState(45);
  const [currentInterface, setCurrentInterface] = useState('Detecting Adapter...');
  const [liveEvents, setLiveEvents] = useState([]);
  const [liveAlerts, setLiveAlerts] = useState([]);
  const [openAlertCount, setOpenAlertCount] = useState(0);
  const [toastAlert, setToastAlert] = useState(null);
  const [isHelpOpen, setIsHelpOpen] = useState(false);

  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterfaceId, setSelectedInterfaceId] = useState('DEFAULT');
  const [snifferRunning, setSnifferRunning] = useState(true);
  const [totalPackets, setTotalPackets] = useState(0);
  const [bandwidthMbps, setBandwidthMbps] = useState(0.0);

  useEffect(() => {
    fetchSettings().then((s) => {
      if (s?.available_interfaces) setInterfaces(s.available_interfaces);
      if (s?.network_interface) setSelectedInterfaceId(s.network_interface);
      if (s?.sniffer_status) {
        setSnifferRunning(s.sniffer_status.is_running !== false);
        if (s.sniffer_status.total_packets) setTotalPackets(s.sniffer_status.total_packets);
        if (s.sniffer_status.interface_display) setCurrentInterface(s.sniffer_status.interface_display);
      }
    }).catch(console.error);

    fetchOverview().then((res) => {
      if (res?.open_alerts !== undefined) setOpenAlertCount(res.open_alerts);
      if (res?.total_packets_or_flows) setTotalPackets(res.total_packets_or_flows);
    }).catch(console.error);
  }, []);

  const handleNavigate = (tabId) => {
    if (SYSTEM_SUBTABS.includes(tabId)) {
      setSystemSubTab(tabId);
      setActiveTab('system');
    } else {
      setActiveTab(tabId);
    }
  };

  const handleSelectInterface = async (ifaceId) => {
    setSelectedInterfaceId(ifaceId);
    try {
      const updated = await updateSettings({ network_interface: ifaceId });
      if (updated?.interface_display) setCurrentInterface(updated.interface_display);
    } catch (e) {
      console.error('Failed to change interface', e);
    }
  };

  const handleToggleSniffer = async (start) => {
    setSnifferRunning(start);
    try {
      await updateSettings({ sniffer_running: start });
    } catch (e) {
      console.error('Failed to toggle sniffer', e);
    }
  };

  useEffect(() => {
    const unsubscribe = createWebSocketSubscription(
      (message) => {
        const { type, data } = message;

        if (type === 'TRAFFIC_PULSE' && data) {
          if (data.packets_per_sec !== undefined) setCurrentPps(data.packets_per_sec);
          if (data.interface_display) setCurrentInterface(data.interface_display);
          if (data.bytes_per_sec) {
            setBandwidthMbps(Number(((data.bytes_per_sec * 8) / 1000000).toFixed(2)));
          }
          setPulseHistory((prev) => {
            const next = [...prev, {
              timestamp: data.timestamp,
              packets_per_sec: data.packets_per_sec,
              bytes_per_sec: data.bytes_per_sec
            }];
            return next.slice(-30);
          });
        } else if (type === 'NEW_EVENT' && data) {
          setLiveEvents((prev) => [data, ...prev.slice(0, 99)]);
          setTotalPackets((prev) => prev + 1);
        } else if (type === 'NEW_ALERT' && data) {
          setLiveAlerts((prev) => [data, ...prev.slice(0, 99)]);
          if (data.status !== 'RESOLVED' && data.status !== 'RESOLVED_BY_AI') {
            setOpenAlertCount((prev) => prev + 1);
          }
          setToastAlert(data);
          setTimeout(() => setToastAlert(null), 5000);
        }
      },
      (status) => {
        setWsStatus(status);
      }
    );

    return () => {
      if (unsubscribe) unsubscribe();
    };
  }, []);

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 font-sans antialiased">
      {/* Simple Clean Left Navigation Sidebar */}
      <SimpleSidebar
        activeTab={activeTab}
        setActiveTab={handleNavigate}
        alertCount={openAlertCount}
        snifferRunning={snifferRunning}
        currentInterface={currentInterface}
        isOpenMobile={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      {/* Right Workspace Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <SimpleHeader
          activeTab={activeTab}
          setActiveTab={handleNavigate}
          wsStatus={wsStatus}
          currentPps={currentPps}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenHelp={() => setIsHelpOpen(true)}
        />

        <main className={`flex-1 ${activeTab === 'lms-portal' ? 'p-0' : 'p-4 sm:p-6'}`}>
          {activeTab === 'overview' && (
            <SecurityOverview
              pulseHistory={pulseHistory}
              liveAlerts={liveAlerts}
              currentPps={currentPps}
              currentInterface={currentInterface}
              interfaces={interfaces}
              selectedInterface={selectedInterfaceId}
              onSelectInterface={handleSelectInterface}
              snifferRunning={snifferRunning}
              onToggleSniffer={handleToggleSniffer}
              totalPackets={totalPackets}
              bandwidthMbps={bandwidthMbps}
              onNavigateToThreats={() => handleNavigate('threats')}
              onNavigateToSimulator={() => handleNavigate('attack-simulator')}
              onNavigateToLMS={() => handleNavigate('lms-portal')}
            />
          )}

          {activeTab === 'lms-portal' && (
            <LMSPortal onSwitchToSOC={() => handleNavigate('overview')} />
          )}

          {activeTab === 'threats' && (
            <ThreatDetection liveAlerts={liveAlerts} />
          )}

          {activeTab === 'attack-simulator' && (
            <AttackSimulatorPage onNavigateToThreats={() => handleNavigate('threats')} />
          )}

          {activeTab === 'system' && (
            <SystemHub
              initialSubTab={systemSubTab}
              liveEvents={liveEvents}
              onInterfaceChanged={(iface) => setCurrentInterface(iface)}
              onNavigateTab={handleNavigate}
            />
          )}
        </main>
      </div>

      {/* Help Drawer */}
      <HelpDrawer
        isOpen={isHelpOpen}
        onClose={() => setIsHelpOpen(false)}
        onNavigateTab={handleNavigate}
      />

      {/* Calm Non-Overlapping Alert Notification Toast */}
      {toastAlert && (
        <div className="fixed bottom-5 right-5 z-50 max-w-sm bg-white border border-slate-200 rounded-2xl p-4 shadow-xl animate-in slide-in-from-bottom-4 duration-200">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
                Threat Mitigated by AI
              </div>
              <h5 className="text-xs font-bold text-slate-900">{toastAlert.title}</h5>
              <p className="text-xs text-slate-600 line-clamp-2">{toastAlert.description}</p>
              <div className="text-[11px] font-mono text-slate-500">
                Source: {toastAlert.src_ip}
              </div>
            </div>
            <button
              onClick={() => setToastAlert(null)}
              className="text-slate-400 hover:text-slate-700 text-xs p-1 cursor-pointer"
              aria-label="Dismiss notification"
            >
              ✕
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
