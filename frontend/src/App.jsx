import React, { useState, useEffect, useRef } from 'react';
import SimpleSidebar from './components/SimpleSidebar';
import SimpleHeader from './components/SimpleHeader';
import SecurityOverview from './pages/SecurityOverview';
import ThreatDetection from './pages/ThreatDetection';
import AttackSimulatorPage from './pages/AttackSimulatorPage';
import TestReportsPage from './pages/TestReportsPage';
import WebAttackScanner from './pages/WebAttackScanner';
import SecurityToolkit from './pages/SecurityToolkit';
import SystemHub from './pages/SystemHub';
import HelpDrawer from './components/HelpDrawer';
import AiSocChatbot from './components/AiSocChatbot';
import {
  createWebSocketSubscription,
  fetchOverview,
  fetchSettings,
  updateSettings,
  triggerTestDesktopNotification
} from './services/api';

const SYSTEM_SUBTABS = ['monitoring', 'network-scanner', 'ai-model', 'logs', 'settings', 'guide'];

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [systemSubTab, setSystemSubTab] = useState('monitoring');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [wsStatus, setWsStatus] = useState('CONNECTING');
  const [pulseHistory, setPulseHistory] = useState([]);
  const [currentPps, setCurrentPps] = useState(0);
  const [currentInterface, setCurrentInterface] = useState('Detecting Adapter...');
  const [liveEvents, setLiveEvents] = useState([]);
  const [liveSecurityEvents, setLiveSecurityEvents] = useState([]);
  const [liveAlerts, setLiveAlerts] = useState([]);
  const [liveTestUpdates, setLiveTestUpdates] = useState([]);
  const [liveScanProgress, setLiveScanProgress] = useState(null);
  const [liveScanPorts, setLiveScanPorts] = useState([]);
  const [liveWebsiteProgress, setLiveWebsiteProgress] = useState(null);
  const [lastDatasetReload, setLastDatasetReload] = useState(null);
  const [liveResolutionReports, setLiveResolutionReports] = useState([]);
  const [desktopNotifPermission, setDesktopNotifPermission] = useState(
    typeof window !== 'undefined' && typeof Notification !== 'undefined'
      ? Notification.permission
      : 'unsupported'
  );
  const [openAlertCount, setOpenAlertCount] = useState(0);
  const [toastAlert, setToastAlert] = useState(null);
  const [desktopToast, setDesktopToast] = useState(null);
  const [isHelpOpen, setIsHelpOpen] = useState(false);
  const [isChatOpen, setIsChatOpen] = useState(false);

  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterfaceId, setSelectedInterfaceId] = useState('DEFAULT');
  const [snifferRunning, setSnifferRunning] = useState(true);
  const [totalPackets, setTotalPackets] = useState(0);
  const [bandwidthMbps, setBandwidthMbps] = useState(0.0);
  const [aiModelLoaded, setAiModelLoaded] = useState(true);
  const [aiAutoResolveEnabled, setAiAutoResolveEnabled] = useState(true);
  const toastTimerRef = useRef(null);
  const desktopToastTimerRef = useRef(null);

  const syncOverviewSnapshot = () => {
    fetchOverview().then((res) => {
      if (res?.open_alerts !== undefined) setOpenAlertCount(res.open_alerts);
      if (res?.total_monitored_events !== undefined) {
        setTotalPackets(res.total_monitored_events);
      } else if (res?.total_packets_or_flows !== undefined) {
        setTotalPackets(res.total_packets_or_flows);
      }
      if (res?.system_health) {
        setSnifferRunning(Boolean(res.system_health.network_monitoring_running));
        setAiModelLoaded(Boolean(res.system_health.ai_model_loaded));
      }
    }).catch(console.error);
  };

  useEffect(() => {
    fetchSettings().then((s) => {
      if (s?.available_interfaces) setInterfaces(s.available_interfaces);
      if (s?.network_interface) setSelectedInterfaceId(s.network_interface);
      if (s?.ai_auto_resolve !== undefined) setAiAutoResolveEnabled(Boolean(s.ai_auto_resolve));
      if (s?.sniffer_status) {
        setSnifferRunning(Boolean(s.sniffer_status.is_running));
        if (s.sniffer_status.total_packets !== undefined) setTotalPackets(s.sniffer_status.total_packets);
        if (s.sniffer_status.interface_display) setCurrentInterface(s.sniffer_status.interface_display);
      }
    }).catch(console.error);

    syncOverviewSnapshot();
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

  const handleEnableDesktopAlerts = async () => {
    try {
      if (typeof window !== 'undefined' && typeof Notification !== 'undefined') {
        if (Notification.permission === 'default') {
          const perm = await Notification.requestPermission();
          setDesktopNotifPermission(perm);
        } else {
          setDesktopNotifPermission(Notification.permission);
        }
      }
      await triggerTestDesktopNotification({
        target_ip: '127.0.0.1',
        open_ports_count: 1,
        safety_score: 92,
      });
    } catch (e) {
      console.error('Desktop alert trigger failed', e);
    }
  };

  useEffect(() => {
    const unsubscribe = createWebSocketSubscription(
      (message) => {
        const { type, data } = message;

        if (type === 'TRAFFIC_PULSE' && data) {
          if (data.packets_per_sec !== undefined) setCurrentPps(data.packets_per_sec);
          if (data.interface_display) setCurrentInterface(data.interface_display);
          if (data.is_running !== undefined) setSnifferRunning(Boolean(data.is_running));
          if (data.total_packets !== undefined) setTotalPackets(data.total_packets);
          if (data.bytes_per_sec !== undefined) {
            setBandwidthMbps(Number(((data.bytes_per_sec * 8) / 1000000).toFixed(2)));
          }
          setPulseHistory((prev) => {
            const next = [...prev, {
              timestamp: data.timestamp || new Date().toISOString(),
              packets_per_sec: data.packets_per_sec || 0,
              bytes_per_sec: data.bytes_per_sec || 0
            }];
            return next.slice(-30);
          });
        } else if (type === 'NEW_EVENT' && data) {
          setLiveEvents((prev) => [data, ...prev.slice(0, 99)]);
          setTotalPackets((prev) => prev + 1);
        } else if (type === 'NEW_SECURITY_EVENT' && data) {
          setLiveSecurityEvents((prev) => [data, ...prev.slice(0, 99)]);
          setTotalPackets((prev) => prev + 1);
        } else if (type === 'NEW_ALERT' && data) {
          setLiveAlerts((prev) => {
            if (data.id && prev.some((a) => a.id === data.id)) return prev;
            return [data, ...prev.slice(0, 99)];
          });
          if (!['RESOLVED', 'RESOLVED_BY_AI', 'FALSE_POSITIVE', 'MITIGATION_VERIFIED'].includes(data.status)) {
            setOpenAlertCount((prev) => prev + 1);
          }
          setToastAlert(data);
          if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
          toastTimerRef.current = setTimeout(() => setToastAlert(null), 5000);
        } else if (type === 'ALERT_UPDATED' && data) {
          const targetId = data.id ?? data.alert_id;
          setLiveAlerts((prev) =>
            prev.map((a) => (a.id === targetId ? { ...a, ...data, id: targetId } : a))
          );
          syncOverviewSnapshot();
        } else if (type === 'TEST_LIFECYCLE' && data) {
          setLiveTestUpdates((prev) => [data, ...prev.slice(0, 49)]);
        } else if (type === 'SCAN_PROGRESS' && data) {
          setLiveScanProgress(data);
          if (data.status === 'RUNNING' && data.scanned_ports === 0) {
            setLiveScanPorts([]);
          } else if (data.latest_port) {
            setLiveScanPorts((prev) => [data.latest_port, ...prev.slice(0, 79)]);
          }
        } else if (type === 'WEBSITE_SCAN_PROGRESS' && data) {
          setLiveWebsiteProgress(data);
        } else if (type === 'DATASET_RELOADED' && data) {
          setLastDatasetReload(data);
        } else if (type === 'DESKTOP_NOTIFICATION' && data) {
          setDesktopToast(data);
          if (desktopToastTimerRef.current) clearTimeout(desktopToastTimerRef.current);
          desktopToastTimerRef.current = setTimeout(() => setDesktopToast(null), 8000);
          if (typeof window !== 'undefined' && typeof Notification !== 'undefined' && Notification.permission === 'granted') {
            try {
              new window.Notification(data.title || 'CyberShield AI Security Alert', {
                body: data.message,
                tag: data.id || 'cybershield-alert',
              });
            } catch {
              // In-app desktop toast still displays immediately
            }
          }
        } else if (type === 'THREAT_AUTO_RESOLVED' && data) {
          syncOverviewSnapshot();
        } else if (type === 'RESOLUTION_REPORT_CREATED' && data) {
          setLiveResolutionReports((prev) => [data, ...prev.slice(0, 49)]);
        }
      },
      (status) => {
        setWsStatus(status);
      }
    );

    return () => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      if (desktopToastTimerRef.current) clearTimeout(desktopToastTimerRef.current);
      if (unsubscribe) unsubscribe();
    };
  }, []);

  const toastBadge = toastAlert?.mitigation_status === 'MITIGATION_VERIFIED'
    ? { label: 'Firewall Block Verified', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' }
    : toastAlert?.mitigation_status === 'SIMULATED_MITIGATION'
    ? { label: 'Simulated Lab Defense', cls: 'bg-fuchsia-50 text-fuchsia-700 border-fuchsia-200' }
    : toastAlert?.event_source === 'WEB_APPLICATION'
    ? { label: 'Web IDS Alert Detected', cls: 'bg-amber-50 text-amber-700 border-amber-200' }
    : { label: 'Threat Detected', cls: 'bg-rose-50 text-rose-700 border-rose-200' };

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 font-sans antialiased">
      {/* Simple Clean Left Navigation Sidebar */}
      <SimpleSidebar
        activeTab={activeTab}
        setActiveTab={handleNavigate}
        alertCount={openAlertCount}
        snifferRunning={snifferRunning}
        currentInterface={currentInterface}
        wsStatus={wsStatus}
        aiModelLoaded={aiModelLoaded}
        aiAutoResolveEnabled={aiAutoResolveEnabled}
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
          snifferRunning={snifferRunning}
          desktopNotifPermission={desktopNotifPermission}
          onEnableDesktopAlerts={handleEnableDesktopAlerts}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenHelp={() => setIsHelpOpen(true)}
        />

        <main className="flex-1 p-4 sm:p-6">
          {activeTab === 'overview' && (
            <SecurityOverview
              pulseHistory={pulseHistory}
              liveAlerts={liveAlerts}
              wsStatus={wsStatus}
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
              onNavigateToReports={() => handleNavigate('test-reports')}
              onNavigateToScanner={() => handleNavigate('network-scanner')}
            />
          )}

          {activeTab === 'threats' && (
            <ThreatDetection liveAlerts={liveAlerts} />
          )}

          {activeTab === 'web-scanner' && (
            <WebAttackScanner
              liveWebsiteProgress={liveWebsiteProgress}
              onNavigateToThreats={() => handleNavigate('threats')}
            />
          )}

          {activeTab === 'security-tools' && <SecurityToolkit />}

          {activeTab === 'attack-simulator' && (
            <AttackSimulatorPage
              liveTestUpdates={liveTestUpdates}
              onNavigateToThreats={() => handleNavigate('threats')}
              onNavigateToReports={() => handleNavigate('test-reports')}
            />
          )}

          {activeTab === 'test-reports' && (
            <TestReportsPage
              liveTestUpdates={liveTestUpdates}
              liveResolutionReports={liveResolutionReports}
            />
          )}

          {activeTab === 'system' && (
            <SystemHub
              initialSubTab={systemSubTab}
              liveEvents={liveEvents}
              liveSecurityEvents={liveSecurityEvents}
              liveScanProgress={liveScanProgress}
              liveScanPorts={liveScanPorts}
              liveWebsiteProgress={liveWebsiteProgress}
              lastDatasetReload={lastDatasetReload}
              onInterfaceChanged={(iface) => setCurrentInterface(iface)}
              onAiAutoResolveChanged={(val) => setAiAutoResolveEnabled(Boolean(val))}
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

      {/* Live Real-Time Laptop / Desktop Notification Popup Banner */}
      {desktopToast && (
        <div className="fixed top-20 right-5 z-50 max-w-sm bg-white border-2 border-blue-200 rounded-2xl p-4 shadow-2xl animate-toast-in">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-bold border ${
                  desktopToast.severity === 'HIGH' || desktopToast.severity === 'CRITICAL' || String(desktopToast.title || '').includes('DANGER')
                    ? 'bg-rose-50 text-rose-700 border-rose-200'
                    : desktopToast.category === 'AI_THREAT_SOLVED' || String(desktopToast.title || '').includes('SAFE')
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-blue-50 text-blue-700 border-blue-200'
                }`}>
                  Desktop Security Alert
                </span>
                {desktopToast.safety_score !== null && desktopToast.safety_score !== undefined && (
                  <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-700">
                    Safety {desktopToast.safety_score}/100
                  </span>
                )}
              </div>
              <h5 className="text-xs font-bold text-slate-900">{desktopToast.title}</h5>
              <p className="text-xs text-slate-600">{desktopToast.message}</p>
              <div className="flex items-center justify-between pt-1">
                <span className="text-[11px] font-mono text-slate-400">
                  {desktopToast.report_id ? `Report: ${desktopToast.report_id}` : `OS: ${desktopToast.os_platform || 'Host'}`}
                </span>
                <button
                  onClick={() => {
                    setDesktopToast(null);
                    handleNavigate('test-reports');
                  }}
                  className="text-[11px] font-semibold text-blue-600 hover:text-blue-700 cursor-pointer"
                >
                  Open Reports &rarr;
                </button>
              </div>
            </div>
            <button
              onClick={() => setDesktopToast(null)}
              className="text-slate-400 hover:text-slate-700 text-xs p-1 cursor-pointer"
              aria-label="Dismiss desktop alert"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Calm Non-Overlapping Alert Notification Toast */}
      {toastAlert && (
        <div className="fixed bottom-24 right-5 z-50 max-w-sm bg-white border border-slate-200 rounded-2xl p-4 shadow-xl animate-toast-in">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold border ${toastBadge.cls}`}>
                {toastBadge.label}
              </div>
              <h5 className="text-xs font-bold text-slate-900">{toastAlert.title}</h5>
              <p className="text-xs text-slate-600 line-clamp-2">{toastAlert.description}</p>
              <div className="text-[11px] font-mono text-slate-500">
                Source: {toastAlert.src_ip} ({toastAlert.event_source || 'LIVE_NETWORK'})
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

      {/* Floating AI Real-Time Activity & SOC Help Chatbot */}
      <AiSocChatbot
        isOpen={isChatOpen}
        onToggleOpen={setIsChatOpen}
        activeTab={activeTab}
        currentPps={currentPps}
        snifferRunning={snifferRunning}
        openAlertCount={openAlertCount}
        onNavigateTab={handleNavigate}
      />
    </div>
  );
}
