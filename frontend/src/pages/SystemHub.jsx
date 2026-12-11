import React, { useState, useEffect } from 'react';
import {
  Activity,
  Cpu,
  Crosshair,
  Globe,
  Wrench,
  FileText,
  Settings,
  BookOpen
} from 'lucide-react';
import LiveMonitoring from './LiveMonitoring';
import ModelPerformance from './ModelPerformance';
import NetworkScanner from './NetworkScanner';
import WebAttackScanner from './WebAttackScanner';
import SecurityToolkit from './SecurityToolkit';
import SecurityLogs from './SecurityLogs';
import SettingsPage from './SettingsPage';
import GuideHelpCenter from './GuideHelpCenter';

export default function SystemHub({
  initialSubTab = 'monitoring',
  liveEvents = [],
  liveSecurityEvents = [],
  liveScanProgress = null,
  liveScanPorts = [],
  liveWebsiteProgress = null,
  lastDatasetReload = null,
  onInterfaceChanged,
  onAiAutoResolveChanged,
  onNavigateTab
}) {
  const [subTab, setSubTab] = useState(initialSubTab);

  useEffect(() => {
    if (initialSubTab) {
      setSubTab(initialSubTab);
    }
  }, [initialSubTab]);

  const tabs = [
    { id: 'monitoring', label: 'Live Traffic', icon: Activity },
    { id: 'ai-model', label: 'AI Model', icon: Cpu },
    { id: 'network-scanner', label: 'Port Scanner', icon: Crosshair },
    { id: 'web-scanner', label: 'Website Scanner', icon: Globe },
    { id: 'security-tools', label: 'Security Tools', icon: Wrench },
    { id: 'logs', label: 'Security Logs', icon: FileText },
    { id: 'settings', label: 'Settings', icon: Settings },
    { id: 'guide', label: 'Help & Guide', icon: BookOpen },
  ];

  return (
    <div className="space-y-5 max-w-7xl mx-auto pb-8">
      {/* Clean Sub-Navigation Tabs Bar */}
      <div className="bg-white border border-slate-200 rounded-2xl p-2 shadow-xs flex flex-wrap items-center gap-1.5">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = subTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setSubTab(tab.id)}
              className={`flex items-center space-x-2 px-3.5 py-2 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                isActive
                  ? 'bg-blue-600 text-white shadow-2xs'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <Icon className={`w-4 h-4 ${isActive ? 'text-white' : 'text-slate-400'}`} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Sub-Page Content */}
      <div>
        {subTab === 'monitoring' && <LiveMonitoring liveEvents={liveEvents} />}
        {subTab === 'ai-model' && <ModelPerformance onNavigateTab={onNavigateTab} />}
        {subTab === 'network-scanner' && (
          <NetworkScanner
            liveScanProgress={liveScanProgress}
            liveScanPorts={liveScanPorts}
            lastDatasetReload={lastDatasetReload}
          />
        )}
        {subTab === 'web-scanner' && (
          <WebAttackScanner
            liveWebsiteProgress={liveWebsiteProgress}
            onNavigateToThreats={() => onNavigateTab && onNavigateTab('threats')}
          />
        )}
        {subTab === 'security-tools' && <SecurityToolkit />}
        {subTab === 'logs' && <SecurityLogs liveSecurityEvents={liveSecurityEvents} />}
        {subTab === 'settings' && (
          <SettingsPage
            onInterfaceChanged={onInterfaceChanged}
            onAiAutoResolveChanged={onAiAutoResolveChanged}
          />
        )}
        {subTab === 'guide' && <GuideHelpCenter onNavigateTab={onNavigateTab} />}
      </div>
    </div>
  );
}
