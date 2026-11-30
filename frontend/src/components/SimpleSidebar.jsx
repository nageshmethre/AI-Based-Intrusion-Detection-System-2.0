import React from 'react';
import {
  LayoutDashboard,
  GraduationCap,
  ShieldAlert,
  Zap,
  Sliders,
  ShieldCheck,
  X
} from 'lucide-react';

export default function SimpleSidebar({
  activeTab,
  setActiveTab,
  alertCount = 0,
  snifferRunning = true,
  currentInterface = 'Default Adapter',
  isOpenMobile = false,
  onCloseMobile
}) {
  const navItems = [
    {
      id: 'overview',
      label: 'Dashboard',
      subtitle: 'Security Overview',
      icon: LayoutDashboard,
    },
    {
      id: 'lms-portal',
      label: 'E-Learning LMS',
      subtitle: 'Courses & Quizzes',
      icon: GraduationCap,
    },
    {
      id: 'threats',
      label: 'Threat Alerts',
      subtitle: 'AI Defense & Incidents',
      icon: ShieldAlert,
      badge: alertCount,
    },
    {
      id: 'attack-simulator',
      label: 'Attack Demo Lab',
      subtitle: 'Test Live Detection',
      icon: Zap,
    },
    {
      id: 'system',
      label: 'System & Tools',
      subtitle: 'AI Model, Logs & Settings',
      icon: Sliders,
    },
  ];

  const handleNavClick = (id) => {
    setActiveTab(id);
    if (onCloseMobile) onCloseMobile();
  };

  return (
    <>
      {/* Mobile Backdrop */}
      {isOpenMobile && (
        <div
          className="fixed inset-0 bg-slate-900/40 backdrop-blur-xs z-40 lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={`fixed lg:sticky top-0 left-0 z-50 h-screen w-64 bg-white border-r border-slate-200 flex flex-col justify-between transition-transform duration-200 ease-in-out select-none flex-shrink-0 ${
          isOpenMobile ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div>
          {/* Brand Logo */}
          <div className="h-16 px-5 flex items-center justify-between border-b border-slate-100">
            <div
              className="flex items-center space-x-3 cursor-pointer"
              onClick={() => handleNavClick('overview')}
            >
              <div className="w-9 h-9 rounded-xl bg-blue-600 flex items-center justify-center text-white shadow-sm">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <h1 className="text-base font-bold text-slate-900 leading-tight">
                  CyberShield AI
                </h1>
                <p className="text-xs text-slate-500 font-medium">
                  IDS & Learning SOC
                </p>
              </div>
            </div>
            {onCloseMobile && (
              <button
                onClick={onCloseMobile}
                className="lg:hidden p-1.5 text-slate-400 hover:text-slate-600 rounded-lg"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            )}
          </div>

          {/* Primary Navigation Links */}
          <nav className="p-3.5 space-y-1.5">
            <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Main Menu
            </div>
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive =
                activeTab === item.id ||
                (item.id === 'system' &&
                  ['monitoring', 'network-scanner', 'web-scanner', 'ai-model', 'logs', 'settings', 'guide'].includes(activeTab));

              return (
                <button
                  key={item.id}
                  onClick={() => handleNavClick(item.id)}
                  className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-left transition-all cursor-pointer ${
                    isActive
                      ? 'bg-blue-50 text-blue-700 font-semibold shadow-2xs ring-1 ring-blue-100'
                      : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900 font-medium'
                  }`}
                >
                  <div className="flex items-center space-x-3 min-w-0">
                    <Icon
                      className={`w-5 h-5 flex-shrink-0 ${
                        isActive ? 'text-blue-600' : 'text-slate-400'
                      }`}
                    />
                    <div className="truncate">
                      <div className="text-sm leading-tight truncate">{item.label}</div>
                      <div
                        className={`text-[11px] truncate ${
                          isActive ? 'text-blue-500 font-normal' : 'text-slate-400 font-normal'
                        }`}
                      >
                        {item.subtitle}
                      </div>
                    </div>
                  </div>

                  {item.badge > 0 && (
                    <span className="ml-2 px-2 py-0.5 rounded-full text-xs font-semibold bg-red-100 text-red-700">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Clean System Status Card */}
        <div className="p-4 border-t border-slate-100">
          <div className="bg-slate-50 rounded-xl p-3.5 border border-slate-200/80 space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700">AI Auto-Defense</span>
              <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 mr-1.5 animate-pulse"></span>
                Active
              </span>
            </div>
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Network Monitor</span>
              <span className={snifferRunning ? 'text-emerald-600 font-medium' : 'text-amber-600 font-medium'}>
                {snifferRunning ? 'Running' : 'Paused'}
              </span>
            </div>
            <div className="text-[11px] text-slate-400 truncate pt-1 border-t border-slate-200/60" title={currentInterface}>
              {currentInterface}
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
