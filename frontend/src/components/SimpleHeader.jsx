import React from 'react';
import {
  Menu,
  HelpCircle,
  Zap,
  Crosshair,
  Wifi,
  Bell,
  BellRing
} from 'lucide-react';

const PAGE_TITLES = {
  overview: { title: 'Security Dashboard', desc: 'Real-time network, port exposure, and AI intrusion protection summary' },
  threats: { title: 'Threat Alerts & Defense', desc: 'Detected attacks, verification status, triage actions, and explainable reasoning' },
  'attack-simulator': { title: 'Attack Demo Lab', desc: 'Safely simulate cyberattacks to verify real-time AI and rule detection' },
  'test-reports': { title: 'Security Test Reports', desc: 'Persistent lab execution records, timelines, and CSV/PDF evidence exports' },
  system: { title: 'System & Tools', desc: 'Network stream, AI model performance, authorized port scanner, logs, and settings' },
  monitoring: { title: 'System & Tools', desc: 'Live network packet telemetry' },
  'network-scanner': { title: 'System & Tools', desc: 'Real-time port scanner, IP safety AI & dataset reload' },
  'web-scanner': { title: 'Website Security & Threat Scanner', desc: 'Scan any website for IPs, open ports, threats, past attacks & upcoming attack predictions' },
  'security-tools': { title: 'Security Scanning & Detection Tools', desc: 'Live host sockets, payload/FIM, logs, ARP/DNS audit & Web Auth Shield' },
  'ai-model': { title: 'System & Tools', desc: 'Random Forest & Isolation Forest metrics' },
  logs: { title: 'System & Tools', desc: 'Security & HTTP event audit logs' },
  settings: { title: 'System & Tools', desc: 'Adapter & detection thresholds' },
  guide: { title: 'System & Tools', desc: 'Documentation & project viva guide' },
};

export default function SimpleHeader({
  activeTab,
  setActiveTab,
  wsStatus,
  currentPps = 0,
  snifferRunning = true,
  desktopNotifPermission = 'default',
  onEnableDesktopAlerts,
  onOpenMobileMenu,
  onOpenHelp
}) {
  const pageInfo = PAGE_TITLES[activeTab] || PAGE_TITLES.overview;
  const isStreamLive = wsStatus === 'CONNECTED' || wsStatus === 'SSE_CONNECTED';

  return (
    <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between sticky top-0 z-30">
      {/* Left: Mobile Menu Button + Current Page Title */}
      <div className="flex items-center space-x-3 min-w-0">
        <button
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 -ml-2 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg cursor-pointer"
          aria-label="Open menu"
        >
          <Menu className="w-5 h-5" />
        </button>
        <div className="min-w-0">
          <h2 className="text-base sm:text-lg font-bold text-slate-900 truncate">
            {pageInfo.title}
          </h2>
          <p className="text-xs text-slate-500 hidden sm:block truncate">
            {pageInfo.desc}
          </p>
        </div>
      </div>

      {/* Right: Simple Calm Indicators & Quick Jump Buttons */}
      <div className="flex items-center space-x-2.5 flex-shrink-0">
        {/* Live Connection Pill */}
        <div
          className={`hidden md:flex items-center justify-center space-x-1.5 px-3 py-1.5 rounded-full text-xs font-medium border tabular-nums min-w-[148px] ${
            isStreamLive
              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
              : wsStatus === 'RECONNECTING'
              ? 'bg-amber-50 text-amber-700 border-amber-200'
              : 'bg-slate-100 text-slate-600 border-slate-200'
          }`}
          title={`Stream: ${wsStatus} | Network Monitor: ${snifferRunning ? 'Running' : 'Paused'}`}
        >
          <Wifi className="w-3.5 h-3.5" />
          <span>
            {isStreamLive
              ? `${wsStatus === 'SSE_CONNECTED' ? 'SSE Live' : 'WS Live'} • ${currentPps} pkt/s`
              : wsStatus === 'RECONNECTING'
              ? 'Reconnecting...'
              : 'Connecting...'}
          </span>
        </div>

        {/* Live Desktop Notification Toggle / Test */}
        <button
          onClick={onEnableDesktopAlerts}
          className={`hidden sm:inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
            desktopNotifPermission === 'granted'
              ? 'bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border-emerald-200'
              : 'bg-amber-50 hover:bg-amber-100 text-amber-800 border-amber-200'
          }`}
          title="Click to enable or test real-time laptop/desktop security popups"
        >
          {desktopNotifPermission === 'granted' ? (
            <BellRing className="w-3.5 h-3.5" />
          ) : (
            <Bell className="w-3.5 h-3.5" />
          )}
          <span>{desktopNotifPermission === 'granted' ? 'Desktop Alerts On' : 'Enable Desktop Alerts'}</span>
        </button>

        {/* Quick Jump to Port Scanner */}
        <button
          onClick={() => setActiveTab('network-scanner')}
          className="hidden sm:inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold transition-colors cursor-pointer"
        >
          <Crosshair className="w-4 h-4 text-blue-600" />
          <span>Port Scanner</span>
        </button>

        {/* Quick Jump to Attack Demo */}
        {activeTab !== 'attack-simulator' && (
          <button
            onClick={() => setActiveTab('attack-simulator')}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold shadow-xs transition-colors cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Test Attack</span>
          </button>
        )}

        {/* Simple Help Drawer Toggle */}
        <button
          onClick={onOpenHelp}
          className="p-2 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
          title="Help & Quick Guide"
        >
          <HelpCircle className="w-5 h-5" />
        </button>
      </div>
    </header>
  );
}
