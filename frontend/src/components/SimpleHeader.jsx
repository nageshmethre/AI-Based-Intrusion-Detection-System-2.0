import React from 'react';
import {
  Menu,
  HelpCircle,
  GraduationCap,
  Zap,
  ShieldCheck,
  Wifi
} from 'lucide-react';

const PAGE_TITLES = {
  overview: { title: 'Security Dashboard', desc: 'Real-time protection summary for your network and e-learning site' },
  'lms-portal': { title: 'CyberShield E-Learning Portal', desc: 'Interactive courses, video lessons, and quizzes monitored live by AI' },
  threats: { title: 'Threat Alerts & Defense', desc: 'Detected attacks, automatic AI mitigations, and explainable reasoning' },
  'attack-simulator': { title: 'Attack Demo Lab', desc: 'Safely simulate cyberattacks to verify real-time AI detection' },
  system: { title: 'System & Tools', desc: 'Network stream, AI model performance, security scanners, logs, and settings' },
  monitoring: { title: 'System & Tools', desc: 'Live network packet telemetry' },
  'network-scanner': { title: 'System & Tools', desc: 'Network & web security scanners' },
  'web-scanner': { title: 'System & Tools', desc: 'Web vulnerability verification' },
  'ai-model': { title: 'System & Tools', desc: 'Random Forest & Isolation Forest metrics' },
  logs: { title: 'System & Tools', desc: 'Security audit logs' },
  settings: { title: 'System & Tools', desc: 'Adapter & detection thresholds' },
  guide: { title: 'System & Tools', desc: 'Documentation & project viva guide' },
};

export default function SimpleHeader({
  activeTab,
  setActiveTab,
  wsStatus,
  currentPps = 0,
  onOpenMobileMenu,
  onOpenHelp
}) {
  const pageInfo = PAGE_TITLES[activeTab] || PAGE_TITLES.overview;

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
          className={`hidden md:flex items-center space-x-1.5 px-3 py-1.5 rounded-full text-xs font-medium border ${
            wsStatus === 'CONNECTED'
              ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
              : 'bg-amber-50 text-amber-700 border-amber-200'
          }`}
          title="Real-time WebSocket stream status"
        >
          <Wifi className="w-3.5 h-3.5" />
          <span>{wsStatus === 'CONNECTED' ? `Live • ${currentPps} pkt/s` : 'Connecting...'}</span>
        </div>

        {/* Quick Jump to LMS or Dashboard */}
        {activeTab !== 'lms-portal' ? (
          <button
            onClick={() => setActiveTab('lms-portal')}
            className="hidden sm:inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold transition-colors cursor-pointer"
          >
            <GraduationCap className="w-4 h-4 text-blue-600" />
            <span>Open LMS</span>
          </button>
        ) : (
          <button
            onClick={() => setActiveTab('overview')}
            className="hidden sm:inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-semibold transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 text-emerald-600" />
            <span>SOC Dashboard</span>
          </button>
        )}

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
